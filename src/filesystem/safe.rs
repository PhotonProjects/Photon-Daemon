//! Sandboxed path resolution primitives.
//!
//! Every path is resolved relative to a descriptor of the server root:
//!
//! * with `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` when the kernel
//!   supports it (Linux >= 5.6): the kernel refuses any resolution leaving the
//!   root (`..`, absolute symlinks, symlinks pointing above the root) with
//!   `EXDEV`, while symlinks staying inside the root keep working;
//! * otherwise with a userspace walk that opens one component at a time with
//!   `O_PATH | O_NOFOLLOW`, expands symlinks manually (at most
//!   [`MAX_SYMLINK_HOPS`]) and refuses absolute targets or `..` above the root.
//!
//! Operations acting on a directory entry itself (unlink, rename, mkdir,
//! symlink...) resolve the *parent* directory this way and then act on the
//! final component with an `*at` syscall, so a final symlink is never
//! followed.
//!
//! Regular files are opened in two steps: an `O_PATH` handle is resolved and
//! checked with `fstat` (no device driver is ever invoked by an `O_PATH`
//! open), then that exact inode is re-opened with the requested access mode
//! through `/proc/self/fd`. This guarantees that a FIFO or a device node
//! planted in the server directory is never opened by the daemon.

use std::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::OnceLock;

use rustix::fs::{self as rfs, AtFlags, FileType, Gid, Mode, OFlags, ResolveFlags, Stat, Uid};
use rustix::io::Errno;
use rustix::path::DecInt;

use super::{FsError, Result};

/// Maximum number of symlinks expanded while resolving one path (same limit
/// as the kernel).
pub(crate) const MAX_SYMLINK_HOPS: usize = 40;

/// `openat2` may return `EAGAIN` when a concurrent rename makes the `..`
/// safety check inconclusive; the lookup is then simply retried.
const OPENAT2_RETRIES: usize = 16;

/// `RESOLVE_BENEATH` confines the lookup below the starting descriptor;
/// `RESOLVE_NO_MAGICLINKS` refuses procfs "magic" links (`/proc/<pid>/fd/*`,
/// `/proc/<pid>/root`...), which the kernel would otherwise follow to any
/// file regardless of where they point.
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_MAGICLINKS);

/// Returns whether `openat2` with the resolve flags used here works on this
/// system. Probed once with a harmless lookup: kernels older than 5.6 return
/// `ENOSYS`, some seccomp profiles return `EPERM`.
fn openat2_available(probe_dir: BorrowedFd<'_>) -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        match rfs::openat2(probe_dir, ".", OFlags::PATH | OFlags::CLOEXEC, Mode::empty(), RESOLVE) {
            Err(Errno::NOSYS | Errno::PERM) => {
                tracing::info!("openat2 is not available, using the userspace path resolver");
                false
            }
            _ => true,
        }
    })
}

/// Opens `rel` (a clean relative path, `""` meaning `dir` itself) beneath
/// `dir`. `O_CLOEXEC` is always added. Symlinks are followed only while they
/// stay beneath `dir`; the final component is not followed when `flags`
/// contains `O_NOFOLLOW`. `userspace` forces the fallback resolver.
///
/// An escape attempt fails with `EXDEV` (`ELOOP` for too many links or a
/// magic link), both reported as [`FsError::PathResolution`].
pub(crate) fn resolve_beneath(
    dir: BorrowedFd<'_>,
    rel: &str,
    flags: OFlags,
    mode: Mode,
    userspace: bool,
) -> rustix::io::Result<OwnedFd> {
    let flags = flags | OFlags::CLOEXEC;
    if !userspace && openat2_available(dir) {
        let path = if rel.is_empty() { "." } else { rel };
        let mut attempts = 0;
        loop {
            match rfs::openat2(dir, path, flags, mode, RESOLVE) {
                Err(Errno::AGAIN) if attempts < OPENAT2_RETRIES => attempts += 1,
                result => return result,
            }
        }
    }
    resolve_userspace(dir, rel, flags, mode)
}

/// Userspace equivalent of `openat2(RESOLVE_BENEATH)`.
///
/// Every component is opened with `O_PATH | O_NOFOLLOW` relative to the
/// previous one, so the kernel never follows a symlink on our behalf: links
/// are read with `readlinkat` and their target is spliced into the remaining
/// components. A stack of directory descriptors tracks the position below the
/// root so that `..` can never climb above it.
pub(crate) fn resolve_userspace(
    root: BorrowedFd<'_>,
    rel: &str,
    flags: OFlags,
    mode: Mode,
) -> rustix::io::Result<OwnedFd> {
    let flags = flags | OFlags::CLOEXEC;
    let follow_last = !flags.contains(OFlags::NOFOLLOW);
    let mut pending: Vec<Vec<u8>> = Vec::new();
    push_components(&mut pending, rel.as_bytes());
    let mut stack: Vec<OwnedFd> = Vec::new();
    let mut hops = 0usize;

    loop {
        // Every component consumed (empty path, or one ending with `..`):
        // the target is the current directory itself.
        let Some(comp) = pending.pop() else {
            let cur = stack.last().map_or(root, |fd| fd.as_fd());
            return rfs::openat(cur, ".", flags, mode);
        };
        if comp == b".." {
            if stack.pop().is_none() {
                return Err(Errno::XDEV);
            }
            continue;
        }
        let cur = stack.last().map_or(root, |fd| fd.as_fd());
        if pending.is_empty() {
            // Final component: opened with the caller's flags, but always
            // with `O_NOFOLLOW` so that a symlink is expanded here rather
            // than by the kernel. This also covers `O_CREAT` through a final
            // dangling link: the link is spliced and the creation happens at
            // its (confined) target.
            match rfs::openat(cur, comp.as_slice(), flags | OFlags::NOFOLLOW, mode) {
                Ok(fd) => {
                    // `O_PATH | O_NOFOLLOW` opens the link itself.
                    if follow_last && flags.contains(OFlags::PATH) && is_symlink(&rfs::fstat(&fd)?) {
                        let target = rfs::readlinkat(&fd, c"", Vec::new())?;
                        splice_symlink(&mut pending, &mut hops, target.as_bytes())?;
                        continue;
                    }
                    return Ok(fd);
                }
                // A final symlink makes `O_NOFOLLOW` fail with ELOOP (or
                // ENOTDIR when `O_DIRECTORY` is requested).
                Err(err @ (Errno::LOOP | Errno::NOTDIR)) if follow_last => {
                    match rfs::readlinkat(cur, comp.as_slice(), Vec::new()) {
                        Ok(target) => splice_symlink(&mut pending, &mut hops, target.as_bytes())?,
                        Err(_) => return Err(err),
                    }
                }
                Err(err) => return Err(err),
            }
        } else {
            // Intermediate component: must be a directory (pushed on the
            // stack) or a symlink (expanded); anything else is `ENOTDIR`.
            let fd =
                rfs::openat(cur, comp.as_slice(), OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?;
            let st = rfs::fstat(&fd)?;
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory => stack.push(fd),
                FileType::Symlink => {
                    let target = rfs::readlinkat(&fd, c"", Vec::new())?;
                    splice_symlink(&mut pending, &mut hops, target.as_bytes())?;
                }
                _ => return Err(Errno::NOTDIR),
            }
        }
    }
}

/// Pushes the components of `path` so that `pop` yields them in order.
fn push_components(pending: &mut Vec<Vec<u8>>, path: &[u8]) {
    for comp in path.rsplit(|b| *b == b'/') {
        if !comp.is_empty() && comp != b"." {
            pending.push(comp.to_vec());
        }
    }
}

/// Replaces a symlink just read with the components of its `target`. A
/// relative target is resolved from the directory containing the link, which
/// is the current top of the stack; absolute targets are refused, and the hop
/// counter bounds link loops.
fn splice_symlink(pending: &mut Vec<Vec<u8>>, hops: &mut usize, target: &[u8]) -> rustix::io::Result<()> {
    *hops += 1;
    if *hops > MAX_SYMLINK_HOPS {
        return Err(Errno::LOOP);
    }
    match target.first() {
        None => Err(Errno::NOENT),
        // Absolute targets always leave the root.
        Some(b'/') => Err(Errno::XDEV),
        Some(_) => {
            push_components(pending, target);
            Ok(())
        }
    }
}

fn is_symlink(st: &Stat) -> bool {
    FileType::from_raw_mode(st.st_mode) == FileType::Symlink
}

/// Splits a clean relative path into (parent, final component).
pub(crate) fn split_parent(rel: &str) -> (&str, &str) {
    match rel.rfind('/') {
        Some(idx) => (&rel[..idx], &rel[idx + 1..]),
        None => ("", rel),
    }
}

/// Joins two clean relative paths.
pub(crate) fn join(base: &str, name: &str) -> String {
    match (base.is_empty(), name.is_empty()) {
        (true, _) => name.to_owned(),
        (_, true) => base.to_owned(),
        _ => {
            let mut out = String::with_capacity(base.len() + name.len() + 1);
            out.push_str(base);
            out.push('/');
            out.push_str(name);
            out
        }
    }
}

/// Descriptor of a server root directory.
pub(crate) struct Root {
    /// `O_PATH` descriptor every lookup starts from.
    fd: OwnedFd,
    /// Forces the userspace resolver even when `openat2` is available.
    userspace: bool,
}

impl Root {
    /// Opens the root directory. It is re-opened for every operation so that
    /// a deleted and recreated root (reinstall) is always picked up.
    ///
    /// `path` comes from the host configuration and is trusted: it is opened
    /// with a plain `open`, so symlinks in it are followed.
    pub(crate) fn open(path: &Path, userspace: bool) -> Result<Self> {
        let fd = rfs::open(path, OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;
        Ok(Self { fd, userspace })
    }

    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Opens `rel` beneath the root (see [`resolve_beneath`]).
    pub(crate) fn resolve(&self, rel: &str, flags: OFlags, mode: Mode) -> rustix::io::Result<OwnedFd> {
        resolve_beneath(self.fd.as_fd(), rel, flags, mode, self.userspace)
    }

    /// Opens a directory for reading (listing, walking, `*at` calls).
    pub(crate) fn open_dir(&self, rel: &str) -> Result<OwnedFd> {
        Ok(self.resolve(rel, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?)
    }

    /// Resolves the parent directory of `rel` (which must not be the root)
    /// and returns it with the final component.
    pub(crate) fn parent<'a>(&self, rel: &'a str) -> Result<(OwnedFd, &'a str)> {
        let (parent, name) = split_parent(rel);
        if name.is_empty() {
            return Err(FsError::BadRequest("invalid path".into()));
        }
        let fd = self.resolve(parent, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())?;
        Ok((fd, name))
    }

    /// `mkdir -p` beneath the root. New directories get mode `0755` and the
    /// configured owner. Existing symlinks are followed while they stay
    /// inside the root. Returns a read-only descriptor of the directory.
    pub(crate) fn mkdir_all(&self, rel: &str, owner: Owner) -> Result<OwnedFd> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY;
        match self.resolve(rel, flags, Mode::empty()) {
            Ok(fd) => return Ok(fd),
            // Walk component by component to create what is missing and to
            // report precisely which component is not a directory.
            Err(Errno::NOENT | Errno::NOTDIR) => {}
            Err(err) => return Err(err.into()),
        }
        let mut cur = self.resolve("", flags, Mode::empty())?;
        // `end` tracks the byte offset of the end of `comp` in `rel`, so that
        // `prefix` is the path up to and including the current component.
        let mut end = 0;
        for comp in rel.split('/') {
            end += comp.len();
            let prefix = &rel[..end];
            let is_last = end == rel.len();
            end += 1;
            match rfs::mkdirat(&cur, comp, Mode::from_raw_mode(0o755)) {
                Ok(()) => {
                    // `O_NOFOLLOW`: the entry could have been swapped for a
                    // symlink right after `mkdirat`.
                    let fd = rfs::openat(&cur, comp, flags | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?;
                    // Not affected by the process umask.
                    rfs::fchmod(&fd, Mode::from_raw_mode(0o755))?;
                    owner.apply_fd(fd.as_fd());
                    cur = fd;
                }
                // Existing entry (or created concurrently): resolve it from the
                // root so that a symlink is followed only inside the root.
                Err(Errno::EXIST) => {
                    cur = match self.resolve(prefix, flags, Mode::empty()) {
                        Ok(fd) => fd,
                        Err(Errno::NOTDIR) if is_last => return Err(FsError::Exists),
                        Err(err) => return Err(err.into()),
                    };
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(cur)
    }
}

/// Owner applied to every file created by the daemon.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Owner {
    uid: Uid,
    gid: Gid,
}

impl Owner {
    /// Reads the configured uid/gid (`system.user`, resolved at boot by
    /// `system::ensure_user`).
    pub(crate) fn from_config() -> Self {
        let cfg = crate::config::get();
        Self { uid: Uid::from_raw_unchecked(cfg.system.user.uid), gid: Gid::from_raw_unchecked(cfg.system.user.gid) }
    }

    /// Changes the owner of an open file (any descriptor type, including
    /// `O_PATH`). Failures are logged, never fatal.
    pub(crate) fn apply_fd(&self, fd: BorrowedFd<'_>) {
        let res = rfs::chownat(fd, c"", Some(self.uid), Some(self.gid), AtFlags::EMPTY_PATH);
        if let Err(err) = tolerate_eperm(res) {
            tracing::warn!(error = %err, "unable to change file ownership");
        }
    }

    /// Changes the owner of a directory entry without following symlinks.
    pub(crate) fn apply_entry(&self, dir: BorrowedFd<'_>, name: &CStr) -> rustix::io::Result<()> {
        tolerate_eperm(rfs::chownat(dir, name, Some(self.uid), Some(self.gid), AtFlags::SYMLINK_NOFOLLOW))
    }
}

/// Ownership changes are expected to fail with `EPERM` when the daemon does
/// not run as root (tests, development): ignore those.
fn tolerate_eperm(res: rustix::io::Result<()>) -> rustix::io::Result<()> {
    match res {
        Err(Errno::PERM) if !rustix::process::geteuid().is_root() => {
            tracing::debug!("not running as root, skipping ownership change");
            Ok(())
        }
        other => other,
    }
}

/// Descriptor of `/proc/self/fd`, if procfs is mounted. Opened once and
/// cached for the life of the process.
///
/// The filesystem type is checked because re-opening through this directory
/// is only safe if its entries are the kernel's magic links to our own
/// descriptors; anything else mounted on `/proc` could redirect the re-open
/// to an arbitrary file.
fn proc_self_fd() -> Option<BorrowedFd<'static>> {
    static PROC: OnceLock<Option<OwnedFd>> = OnceLock::new();
    PROC.get_or_init(|| {
        let fd = rfs::open("/proc/self/fd", OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).ok()?;
        let fs = rfs::fstatfs(&fd).ok()?;
        if fs.f_type != rfs::PROC_SUPER_MAGIC {
            tracing::warn!("/proc is not a procfs mount, using the fallback file opener");
            return None;
        }
        Some(fd)
    })
    .as_ref()
    .map(AsFd::as_fd)
}

/// How the final component of a path is looked up.
#[derive(Clone, Copy)]
pub(crate) enum Lookup<'a> {
    /// Resolve a path beneath the root, following symlinks inside it.
    Follow(&'a Root, &'a str),
    /// A directory entry, never following a final symlink.
    Entry(BorrowedFd<'a>, &'a CStr),
}

impl Lookup<'_> {
    fn open(&self, flags: OFlags) -> rustix::io::Result<OwnedFd> {
        match *self {
            Lookup::Follow(root, rel) => root.resolve(rel, flags, Mode::empty()),
            Lookup::Entry(dir, name) => {
                rfs::openat(dir, name, flags | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())
            }
        }
    }
}

/// Opens an existing regular file with the given access mode (`O_RDONLY`,
/// `O_WRONLY`, `O_RDWR`, optionally `O_APPEND`/`O_TRUNC`). Directories are
/// refused with [`FsError::IsDirectory`], other non regular files with
/// [`FsError::BadRequest`]. Returns the descriptor and the `fstat` result.
pub(crate) fn open_regular(lookup: Lookup<'_>, access: OFlags) -> Result<(OwnedFd, Stat)> {
    let handle = lookup.open(OFlags::PATH)?;
    let st = rfs::fstat(&handle)?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => {}
        FileType::Directory => return Err(FsError::IsDirectory),
        _ => return Err(FsError::BadRequest("not a regular file".into())),
    }
    let flags = access | OFlags::CLOEXEC | OFlags::NOCTTY;
    if let Some(proc_fd) = proc_self_fd() {
        // Opening `/proc/self/fd/<n>` follows the magic link to the inode
        // behind `handle`, so the file checked above is the one opened even if
        // the path was changed in the meantime.
        let fd = rfs::openat(proc_fd, DecInt::from_fd(&handle), flags, Mode::empty())?;
        return Ok((fd, st));
    }
    // Without procfs: open again by name without blocking (FIFOs) and make
    // sure the very same inode was opened.
    let fd = lookup.open(flags | OFlags::NONBLOCK)?;
    let check = rfs::fstat(&fd)?;
    if check.st_dev != st.st_dev || check.st_ino != st.st_ino {
        return Err(FsError::BadRequest("file changed while being opened".into()));
    }
    let fl = rfs::fcntl_getfl(&fd)?;
    rfs::fcntl_setfl(&fd, fl.difference(OFlags::NONBLOCK))?;
    Ok((fd, st))
}

/// Changes the permission bits of the inode behind an `O_PATH` handle
/// without opening it (works for every file type, never follows symlinks).
/// `fchmod` is not used because it fails with `EBADF` on `O_PATH`
/// descriptors. Without procfs, only directories can be handled (they are
/// safe to open for real).
pub(crate) fn chmod_handle(handle: BorrowedFd<'_>, st: &Stat, mode: Mode) -> Result<()> {
    if let Some(proc_fd) = proc_self_fd() {
        return Ok(rfs::chmodat(proc_fd, DecInt::from_fd(handle), mode, AtFlags::empty())?);
    }
    match FileType::from_raw_mode(st.st_mode) {
        FileType::Directory => {
            let fd = rfs::openat(handle, ".", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;
            Ok(rfs::fchmod(&fd, mode)?)
        }
        _ => Err(FsError::BadRequest("cannot change permissions of this file type without procfs".into())),
    }
}

/// Creates a new regular file (`O_CREAT | O_EXCL`, which never follows or
/// opens an existing entry).
pub(crate) fn create_new(dir: BorrowedFd<'_>, name: &str, access: OFlags, mode: u32) -> Result<OwnedFd> {
    let flags = access | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(rfs::openat(dir, name, flags, Mode::from_raw_mode(mode))?)
}
