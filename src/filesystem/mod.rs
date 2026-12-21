//! Sandboxed access to a server's data directory.
//!
//! SECURITY: every path handled here comes from an untrusted user (API, SFTP,
//! archives...). A path must never resolve outside of the server root, even
//! through symlinks created by the user inside the container. All operations
//! therefore resolve paths relative to the root with the kernel's `openat2`
//! (`RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`), with a careful userspace
//! fallback for older kernels (see [`safe`]).
//!
//! "Server paths" are strings relative to the root. A leading `/` is allowed
//! and refers to the root itself (what users see in the file manager).
//!
//! Public async methods normalise the path with [`clean`] (which also rejects
//! lexical `..` escapes), check the egg denylist for operations that modify
//! files and then run the actual work on the blocking pool through [`Inner`].
//! The root directory is re-opened for every operation, so a root deleted
//! and recreated by a reinstall is picked up without any cached descriptor
//! going stale.
//!
//! Disk usage is tracked in a cached counter (bytes): a full tree walk sets
//! it (see [`Filesystem::disk_usage`]) and every write or delete performed by
//! the daemon adjusts it in between, so quota checks never need a walk on the
//! hot path. Changes made by the server process itself are only seen by the
//! next walk.
//!
//! The denylist protects files from modification by users. It is matched
//! against the requested server path and, for every entry an operation
//! creates, writes, renames, removes or chmods, against the path it actually
//! reaches once symlinks are expanded (see [`Guard`]): neither a link to a
//! denied file nor a link to a denied directory gives write access to them.
//! Reading is not restricted (the daemon itself reads denied egg
//! configuration files). Hard links are not seen through: the names of an
//! inode are only matched one by one, as named by the user.

pub mod archive;
mod error;
mod mime;
mod safe;
mod stat;
mod walk;

#[cfg(test)]
mod tests;

pub use error::FsError;
pub use stat::FileStat;

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{DirBuilderExt, FileExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use rustix::fs::{self as rfs, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use safe::{Lookup, Owner, Root, create_new, join, open_regular, open_regular_checked, split_parent};
use stat::{RawStat, stat_at, stat_fd};
use walk::{Visitor, walk};

pub type Result<T, E = FsError> = std::result::Result<T, E>;

/// Buffer size used when streaming file contents.
const IO_BUFFER_SIZE: usize = 128 * 1024;

/// Maximum number of `name copy N.ext` candidates tried by [`Filesystem::copy`].
const MAX_COPY_ATTEMPTS: usize = 1000;

/// Options for [`Filesystem::open`], modelled on [`std::fs::OpenOptions`].
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenOptions {
    pub read: bool,
    pub write: bool,
    /// Creates the file when missing. Ignored unless `write` or `append` is set.
    pub create: bool,
    /// Fails with [`FsError::Exists`] when the entry already exists (even a
    /// symlink). Ignored unless `write` or `append` is set.
    pub create_new: bool,
    /// Empties an existing file. Done with `ftruncate` after the open (not
    /// `O_TRUNC`) so the freed bytes can be subtracted from the cached usage.
    pub truncate: bool,
    pub append: bool,
    /// Permission bits applied when the file is created (masked with `0o777`
    /// and set with `fchmod`, so the umask does not apply). When `None`, the
    /// file is created with `0o644` minus the process umask.
    pub mode: Option<u32>,
}

/// Handle on a server data directory. Cloning is cheap: clones share the
/// same state (quota, cached usage, denylist).
#[derive(Clone)]
pub struct Filesystem {
    inner: Arc<Inner>,
}

/// Shared state; blocking operations are implemented on it so that they can
/// run in `spawn_blocking` closures owning an `Arc<Inner>`.
pub(crate) struct Inner {
    /// Absolute host path of the server root (trusted, may be a symlink).
    root: PathBuf,
    /// Quota in bytes; `0` or a negative value means unlimited.
    disk_limit: AtomicI64,
    /// Cached usage in bytes: replaced by each usage walk and adjusted with
    /// [`Inner::add_usage`] in between. Never negative.
    disk_used: AtomicI64,
    /// Monotonic time (see [`monotonic_ns`]) of the last completed usage walk,
    /// `0` when usage was never computed.
    usage_checked: AtomicU64,
    /// Held while a usage walk runs so that only one runs at a time.
    usage_lock: Arc<tokio::sync::Mutex<()>>,
    /// Compiled egg denylist, `None` when the egg defines no pattern.
    denylist: RwLock<Option<Arc<Gitignore>>>,
    /// Forces the userspace resolver (used by tests to cover the fallback).
    userspace_resolver: AtomicBool,
}

impl Filesystem {
    /// Creates a filesystem rooted at `root` (absolute path of the server data
    /// directory). `disk_limit` is in bytes, `0` means unlimited. `denylist`
    /// contains gitignore-like patterns of files users may not modify.
    pub fn new(root: PathBuf, disk_limit: i64, denylist: &[String]) -> Self {
        Self {
            inner: Arc::new(Inner {
                root,
                disk_limit: AtomicI64::new(disk_limit),
                disk_used: AtomicI64::new(0),
                usage_checked: AtomicU64::new(0),
                usage_lock: Arc::new(tokio::sync::Mutex::new(())),
                denylist: RwLock::new(build_denylist(denylist)),
                userspace_resolver: AtomicBool::new(false),
            }),
        }
    }

    /// Absolute path of the root on the host.
    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    /// Creates the root directory (owned by the configured uid/gid) if missing.
    pub async fn ensure_root(&self) -> Result<()> {
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.ensure_root()).await
    }

    /// Changes the quota (bytes, `0` or negative means unlimited). Takes effect
    /// on the next quota check, including writes already in progress.
    pub fn set_disk_limit(&self, bytes: i64) {
        self.inner.disk_limit.store(bytes, Ordering::Relaxed);
    }

    /// Current quota in bytes (`0` or negative means unlimited).
    pub fn disk_limit(&self) -> i64 {
        self.inner.disk_limit.load(Ordering::Relaxed)
    }

    /// Replaces the denylist patterns (e.g. after the Panel changed the egg).
    /// Invalid patterns are logged and skipped.
    pub fn set_denylist(&self, patterns: &[String]) {
        let list = build_denylist(patterns);
        *self.inner.denylist.write().unwrap_or_else(|e| e.into_inner()) = list;
    }

    /// Returns true when the path matches the egg file denylist.
    pub fn is_denied(&self, path: &str) -> bool {
        clean(path).is_ok_and(|rel| self.inner.is_denied(&rel))
    }

    /// Last computed disk usage in bytes (never blocks).
    pub fn cached_usage(&self) -> i64 {
        self.inner.disk_used.load(Ordering::Relaxed)
    }

    /// Disk usage in bytes. Recomputed (in a blocking thread, at most one walk
    /// at a time) when the cached value is older than
    /// `system.disk_check_interval`, unless `allow_stale` is set and a value
    /// is already known.
    pub async fn disk_usage(&self, allow_stale: bool) -> Result<i64> {
        let interval = Duration::from_secs(crate::config::get().system.disk_check_interval);
        if let Some(used) = self.inner.fresh_usage(allow_stale, interval) {
            return Ok(used);
        }
        let waiting_since = monotonic_ns();
        let guard = Arc::clone(&self.inner.usage_lock).lock_owned().await;
        // A walk may have completed while we were waiting for the lock.
        if self.inner.usage_checked.load(Ordering::Acquire) >= waiting_since {
            return Ok(self.cached_usage());
        }
        let inner = Arc::clone(&self.inner);
        // The guard moves into the blocking task: even if this future is
        // cancelled, no second walk can start before this one completes.
        blocking(move || {
            let _guard = guard;
            let used = inner.compute_usage()?;
            inner.disk_used.store(used, Ordering::Relaxed);
            inner.usage_checked.store(monotonic_ns(), Ordering::Release);
            Ok(used)
        })
        .await
    }

    /// Returns `Err(FsError::DiskSpace)` when the usage has reached the quota.
    /// A coarse pre-check for operations whose final size is unknown
    /// (uploads, compress, decompress...); the bytes are then checked as they
    /// are written.
    pub async fn has_space_available(&self, allow_stale: bool) -> Result<()> {
        let limit = self.disk_limit();
        if limit <= 0 {
            return Ok(());
        }
        if self.disk_usage(allow_stale).await? >= limit { Err(FsError::DiskSpace) } else { Ok(()) }
    }

    /// Returns `Err(FsError::DiskSpace)` when `extra` bytes would not fit.
    /// Only compares against the cached usage (never walks the tree), so
    /// callers that need an accurate answer refresh it with
    /// [`Filesystem::disk_usage`] first.
    pub fn has_space_for(&self, extra: i64) -> Result<()> {
        self.inner.has_space_for(extra)
    }

    /// Adjusts the cached usage after a write/delete performed by the daemon.
    /// `delta` is in bytes (negative when space is freed); the result is
    /// clamped at `0`.
    pub fn add_usage(&self, delta: i64) {
        self.inner.add_usage(delta);
    }

    /// Normalises a server path (`/a/../b` -> `b`). Errors when it would
    /// escape the root lexically.
    pub fn clean_path(&self, path: &str) -> Result<String> {
        clean(path)
    }

    /// Metadata of a path. A final symlink is described itself (`lstat`),
    /// with `directory`/`file` reflecting its target when the target resolves
    /// inside the root.
    pub async fn stat(&self, path: &str) -> Result<FileStat> {
        let rel = clean(path)?;
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.stat(&rel)).await
    }

    /// Lists a directory: directories first, then files, both sorted by name.
    pub async fn list_directory(&self, path: &str) -> Result<Vec<FileStat>> {
        let rel = clean(path)?;
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.list(&rel)).await
    }

    /// Opens a regular file for reading. Symlinks are followed while they stay
    /// inside the root; the returned stat describes the opened file.
    pub async fn open_read(&self, path: &str) -> Result<(tokio::fs::File, FileStat)> {
        let rel = clean(path)?;
        let inner = Arc::clone(&self.inner);
        let (file, stat) = blocking(move || inner.open_read(&rel)).await?;
        Ok((tokio::fs::File::from_std(file), stat))
    }

    /// Writes (create or truncate) a file from a stream, creating parent
    /// directories, enforcing the disk quota while writing and the denylist,
    /// and fixing ownership. Returns the number of bytes written.
    ///
    /// The write is not atomic: an existing file is truncated before the new
    /// content is streamed, and left empty if the stream or the quota check
    /// fails. A file created by the call is removed on failure.
    pub async fn write_file<R: AsyncRead + Unpin + Send>(&self, path: &str, reader: R) -> Result<u64> {
        self.write_file_impl(path, reader, true).await
    }

    /// Same as [`Filesystem::write_file`] (sandboxed, quota enforced,
    /// ownership fixed) but ignores the egg denylist. Reserved to the daemon
    /// itself (e.g. rewriting egg configuration files before boot).
    pub async fn write_file_trusted<R: AsyncRead + Unpin + Send>(&self, path: &str, reader: R) -> Result<u64> {
        self.write_file_impl(path, reader, false).await
    }

    async fn write_file_impl<R: AsyncRead + Unpin + Send>(
        &self,
        path: &str,
        mut reader: R,
        check_denylist: bool,
    ) -> Result<u64> {
        let rel = clean(path)?;
        if rel.is_empty() {
            return Err(FsError::IsDirectory);
        }
        if check_denylist && self.inner.is_denied(&rel) {
            return Err(FsError::Denylisted);
        }
        if self.disk_limit() > 0 {
            // Make sure the quota checks below work on a known usage.
            self.disk_usage(true).await?;
        }
        let inner = Arc::clone(&self.inner);
        let target = rel.clone();
        let guard = if check_denylist { self.inner.guard() } else { Guard::trusted() };
        let (file, created) = blocking(move || inner.open_for_write(&target, &guard)).await?;
        let mut file = tokio::fs::File::from_std(file);
        let mut buf = vec![0u8; IO_BUFFER_SIZE];
        let mut written = 0u64;
        let res: Result<()> = async {
            loop {
                let n = reader.read(&mut buf).await.map_err(FsError::from_io)?;
                if n == 0 {
                    break;
                }
                let len = to_i64(n as u64);
                // Checked before every chunk against the shared cached usage,
                // so concurrent writers to the same server cannot overshoot
                // the quota by more than one buffer each.
                self.inner.has_space_for(len)?;
                file.write_all(&buf[..n]).await.map_err(FsError::from_io)?;
                self.inner.add_usage(len);
                written += n as u64;
            }
            file.flush().await.map_err(FsError::from_io)
        }
        .await;
        if let Err(err) = res {
            // Waits for in-flight writes before cleaning up.
            let file = file.into_std().await;
            let inner = Arc::clone(&self.inner);
            let cleanup = blocking(move || {
                inner.abort_write(&rel, &file, created);
                Ok(())
            });
            let _ = cleanup.await;
            // Every byte written by this call is gone (file removed or
            // emptied). The previous size of a truncated file was already
            // subtracted by `open_for_write`.
            self.inner.add_usage(-to_i64(written));
            return Err(err);
        }
        Ok(written)
    }

    /// Creates directory `name` inside `parent` (recursively).
    pub async fn create_directory(&self, name: &str, parent: &str) -> Result<()> {
        let rel = clean(&format!("{parent}/{name}"))?;
        if rel.is_empty() {
            return Ok(());
        }
        if self.inner.is_denied(&rel) {
            return Err(FsError::Denylisted);
        }
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.create_directory(&rel)).await
    }

    /// Renames/moves a file or directory. Parent directories of `to` are
    /// created. Fails with `FsError::Exists` if `to` already exists.
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        let from = clean(from)?;
        let to = clean(to)?;
        if from.is_empty() || to.is_empty() {
            return Err(FsError::BadRequest("cannot rename the server root".into()));
        }
        if self.inner.is_denied(&from) || self.inner.is_denied(&to) {
            return Err(FsError::Denylisted);
        }
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.rename(&from, &to)).await
    }

    /// Copies a file next to itself (`name copy.ext`, `name copy 1.ext`...).
    /// A symlink is followed (inside the root) and its target's content is
    /// copied. The whole size must fit in the quota before copying starts.
    pub async fn copy(&self, path: &str) -> Result<()> {
        let rel = clean(path)?;
        if rel.is_empty() {
            return Err(FsError::IsDirectory);
        }
        if self.disk_limit() > 0 {
            self.disk_usage(true).await?;
        }
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.copy(&rel)).await
    }

    /// Deletes a file or a directory recursively. Refuses to delete the root.
    /// A final symlink is removed itself, never its target.
    pub async fn delete(&self, path: &str) -> Result<()> {
        let rel = clean(path)?;
        if rel.is_empty() {
            return Err(FsError::BadRequest("cannot delete the server root".into()));
        }
        if self.inner.is_denied(&rel) {
            return Err(FsError::Denylisted);
        }
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.delete(&rel)).await
    }

    /// Removes an empty directory (synchronous). The emptiness check and the
    /// removal are one syscall, so an entry created meanwhile makes it fail
    /// instead of being deleted with the directory (SFTP `RMDIR` semantics).
    pub fn remove_empty_dir(&self, path: &str) -> Result<()> {
        let rel = clean(path)?;
        if rel.is_empty() {
            return Err(FsError::BadRequest("cannot delete the server root".into()));
        }
        if self.inner.is_denied(&rel) {
            return Err(FsError::Denylisted);
        }
        self.inner.remove_empty_dir(&rel)
    }

    /// Changes the permission bits of a file or directory. `mode` is masked
    /// with `0o7777`. A final symlink is left untouched (no-op).
    pub async fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        let rel = clean(path)?;
        if self.inner.is_denied(&rel) {
            return Err(FsError::Denylisted);
        }
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.chmod(&rel, mode)).await
    }

    /// Recursively changes ownership to the configured uid/gid, never
    /// following symlinks (links themselves are re-owned).
    pub async fn chown_recursive(&self, path: &str) -> Result<()> {
        let rel = clean(path)?;
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.chown_recursive(&rel)).await
    }

    /// Removes everything inside the root, keeping the root itself, and resets
    /// the cached usage to `0`. The denylist is not applied. A missing root is
    /// not an error.
    pub async fn truncate_root(&self) -> Result<()> {
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.truncate_root()).await
    }

    /// Creates `archive-<date>.tar.gz` in `dir` containing `files` (relative
    /// to `dir`; the whole of `dir` when empty) and returns its stat. The
    /// archive counts against the quota as it is written and is removed if
    /// the operation fails.
    pub async fn compress(&self, dir: &str, files: &[String]) -> Result<FileStat> {
        let dir = clean(dir)?;
        self.has_space_available(true).await?;
        let inner = Arc::clone(&self.inner);
        let files = files.to_vec();
        blocking(move || archive::compress(&inner, &dir, &files)).await
    }

    /// Extracts the archive `file` (zip, tar, tar.gz, tar.bz2, tar.xz,
    /// tar.zst, gz, ...) located in `dir` into `dir`.
    ///
    /// Unsafe, denylisted or conflicting entries are skipped; a quota or I/O
    /// error aborts the extraction and leaves the entries already extracted
    /// in place.
    pub async fn decompress(&self, dir: &str, file: &str) -> Result<()> {
        let dir = clean(dir)?;
        let file = clean(&format!("{dir}/{file}"))?;
        if file.is_empty() {
            return Err(FsError::IsDirectory);
        }
        self.has_space_available(true).await?;
        let inner = Arc::clone(&self.inner);
        blocking(move || archive::decompress(&inner, &dir, &file)).await
    }

    /// Low level, synchronous, sandboxed open used by SFTP and archives.
    /// Symlinks are followed only while they resolve inside the root.
    ///
    /// Opening for writing honours the denylist; truncating an existing file
    /// updates the cached usage (callers account for the bytes they write).
    pub fn open(&self, path: &str, opts: OpenOptions) -> Result<std::fs::File> {
        self.inner.open_file(&clean(path)?, opts)
    }

    /// Raw metadata of a path (synchronous). `follow = false` behaves like
    /// `lstat` (the final symlink itself is described).
    pub fn metadata(&self, path: &str, follow: bool) -> Result<std::fs::Metadata> {
        self.inner.metadata(&clean(path)?, follow)
    }

    /// Raw directory listing (synchronous): entry names with their `lstat`
    /// metadata, `.` and `..` excluded, unsorted.
    pub fn read_dir_raw(&self, path: &str) -> Result<Vec<(String, std::fs::Metadata)>> {
        self.inner.read_dir_raw(&clean(path)?)
    }

    /// Target of a symlink, as stored (synchronous).
    pub fn read_link(&self, path: &str) -> Result<String> {
        self.inner.read_link(&clean(path)?)
    }

    /// Creates a symlink at `link` pointing to `target` (synchronous). The
    /// target, interpreted as a server path, must stay inside the root; it is
    /// stored as a relative link.
    pub fn symlink(&self, target: &str, link: &str) -> Result<()> {
        let link = clean(link)?;
        if link.is_empty() {
            return Err(FsError::Exists);
        }
        if self.inner.is_denied(&link) {
            return Err(FsError::Denylisted);
        }
        self.inner.symlink(target, &link)
    }

    /// Forces the userspace path resolver instead of `openat2`.
    #[cfg(test)]
    pub(crate) fn force_userspace_resolver(&self) {
        self.inner.userspace_resolver.store(true, Ordering::Relaxed);
    }
}

impl Inner {
    /// Opens a fresh descriptor of the root. Fails with
    /// [`FsError::NotFound`] when the server directory does not exist.
    fn open_root(&self) -> Result<Root> {
        Root::open(&self.root, self.userspace_resolver.load(Ordering::Relaxed))
    }

    /// See [`Filesystem::has_space_for`].
    pub(crate) fn has_space_for(&self, extra: i64) -> Result<()> {
        let limit = self.disk_limit.load(Ordering::Relaxed);
        if limit <= 0 {
            return Ok(());
        }
        let used = self.disk_used.load(Ordering::Relaxed);
        if used.saturating_add(extra) > limit { Err(FsError::DiskSpace) } else { Ok(()) }
    }

    /// See [`Filesystem::add_usage`]. A compare-and-swap loop rather than
    /// `fetch_add` so that the value saturates and never drops below `0`
    /// (deltas computed before a usage walk may be applied after it).
    pub(crate) fn add_usage(&self, delta: i64) {
        let mut current = self.disk_used.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(delta).max(0);
            match self.disk_used.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    /// Returns the cached usage when it can be served without a walk: it was
    /// computed at least once and is either younger than `interval` or
    /// `allow_stale` is set.
    fn fresh_usage(&self, allow_stale: bool, interval: Duration) -> Option<i64> {
        let checked = self.usage_checked.load(Ordering::Acquire);
        if checked == 0 {
            return None;
        }
        let age = monotonic_ns().saturating_sub(checked);
        let interval = u64::try_from(interval.as_nanos()).unwrap_or(u64::MAX);
        (allow_stale || age < interval).then(|| self.disk_used.load(Ordering::Relaxed))
    }

    /// Denylist check on a clean relative path (the path itself or any of
    /// its parents).
    pub(crate) fn is_denied(&self, rel: &str) -> bool {
        let guard = self.denylist.read().unwrap_or_else(|e| e.into_inner());
        guard.as_deref().is_some_and(|list| denied_by(list, rel))
    }

    /// Denylist enforcement for one user operation (a snapshot of the
    /// current list).
    pub(crate) fn guard(&self) -> Guard {
        Guard(self.denylist.read().unwrap_or_else(|e| e.into_inner()).clone())
    }

    fn ensure_root(&self) -> Result<()> {
        // The root path itself is trusted (host configuration): an
        // administrator may have made it a symlink.
        match std::fs::metadata(&self.root) {
            Ok(meta) if meta.is_dir() => return Ok(()),
            Ok(_) => return Err(FsError::NotDirectory),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(FsError::from_io(err)),
        }
        if let Some(parent) = self.root.parent() {
            std::fs::create_dir_all(parent).map_err(FsError::from_io)?;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(&self.root) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(FsError::from_io(err)),
        }
        // `O_NOFOLLOW`: if something replaced the new directory with a
        // symlink in the meantime, fail instead of re-owning its target. The
        // explicit `fchmod` makes the mode independent of the umask; only the
        // configured owner may enter a server root.
        let fd = rfs::open(
            &self.root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        rfs::fchmod(&fd, Mode::from_raw_mode(0o700))?;
        Owner::from_config().apply_fd(fd.as_fd());
        Ok(())
    }

    /// Walks the whole tree and sums the apparent size (`st_size`, not
    /// allocated blocks) of regular files and symlinks. Hard links are counted
    /// once per name. A missing root counts as empty.
    fn compute_usage(&self) -> Result<i64> {
        let root = match self.open_root() {
            Ok(root) => root,
            Err(FsError::NotFound) => return Ok(0),
            Err(err) => return Err(err),
        };
        let mut counter = UsageCounter { total: 0 };
        walk(root.open_dir("")?, &mut Vec::new(), &mut counter)?;
        Ok(to_i64(counter.total))
    }

    fn stat(&self, rel: &str) -> Result<FileStat> {
        let root = self.open_root()?;
        if rel.is_empty() {
            let st = stat_fd(root.fd())?;
            return Ok(FileStat::build("/".to_owned(), &st, None, mime::DIRECTORY.to_owned()));
        }
        let (dir, name) = root.parent(rel)?;
        let st = stat_at(dir.as_fd(), name, false)?;
        let cname = cstring(name)?;
        Ok(describe(&root, dir.as_fd(), &cname, name.to_owned(), rel, &st))
    }

    fn list(&self, rel: &str) -> Result<Vec<FileStat>> {
        let root = self.open_root()?;
        let mut dir = Dir::new(root.open_dir(rel)?)?;
        let mut out = Vec::new();
        let mut path = String::with_capacity(rel.len() + 64);
        while let Some(entry) = dir.read() {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let dirfd = dir.fd()?;
            let st = match stat_at(dirfd, name, false) {
                Ok(st) => st,
                // Removed between `getdents` and `statx` (running server).
                Err(Errno::NOENT) => continue,
                Err(err) => return Err(err.into()),
            };
            let display = name.to_string_lossy().into_owned();
            path.clear();
            path.push_str(rel);
            if !rel.is_empty() {
                path.push('/');
            }
            path.push_str(&display);
            out.push(describe(&root, dirfd, name, display, &path, &st));
        }
        out.sort_unstable_by(|a, b| b.directory.cmp(&a.directory).then_with(|| a.name.cmp(&b.name)));
        Ok(out)
    }

    fn open_read(&self, rel: &str) -> Result<(File, FileStat)> {
        if rel.is_empty() {
            return Err(FsError::IsDirectory);
        }
        let root = self.open_root()?;
        let (fd, _) = open_regular(Lookup::Follow(&root, rel), OFlags::RDONLY)?;
        let st = stat_fd(fd.as_fd())?;
        let file = File::from(fd);
        let name = split_parent(rel).1.to_owned();
        let mime = if st.size == 0 { mime::EMPTY.to_owned() } else { sniff_file(&file, &name) };
        let stat = FileStat::build(name, &st, None, mime);
        Ok((file, stat))
    }

    /// Opens (truncating) or creates the file written by `write_file`.
    /// Returns the file and whether it was created.
    ///
    /// An existing file is opened through its path (a final symlink is
    /// followed inside the root), a missing one is created with `O_EXCL` in
    /// the parent directory. Truncation subtracts the old size from the
    /// cached usage. `guard` is checked on the file really opened or created
    /// and on the parent directories created.
    fn open_for_write(&self, rel: &str, guard: &Guard) -> Result<(File, bool)> {
        let root = self.open_root()?;
        let owner = Owner::from_config();
        let (parent, name) = split_parent(rel);
        let dir = root.mkdir_all(parent, owner, guard)?;
        // Open and create race with other writers: retry a few times when the
        // entry appears or disappears between the two steps.
        for _ in 0..3 {
            match open_regular_checked(Lookup::Follow(&root, rel), OFlags::WRONLY, |handle| {
                guard.check_fd(&root, rel, handle)
            }) {
                Ok((fd, st)) => {
                    rfs::ftruncate(&fd, 0)?;
                    self.add_usage(-to_i64(stat_size(&st)));
                    owner.apply_fd(fd.as_fd());
                    return Ok((File::from(fd), false));
                }
                Err(FsError::NotFound) => match guard
                    .check_entry(&root, parent, dir.as_fd(), name)
                    .and_then(|()| create_new(dir.as_fd(), name, OFlags::WRONLY, 0o644))
                {
                    Ok(fd) => {
                        rfs::fchmod(&fd, Mode::from_raw_mode(0o644))?;
                        owner.apply_fd(fd.as_fd());
                        return Ok((File::from(fd), true));
                    }
                    // Created concurrently (retry) or dangling symlink.
                    Err(FsError::Exists) => continue,
                    Err(err) => return Err(err),
                },
                Err(err) => return Err(err),
            }
        }
        Err(FsError::NotFound)
    }

    /// Cleanup after a failed `write_file`: removes a file we created,
    /// empties a file we truncated.
    fn abort_write(&self, rel: &str, file: &File, created: bool) {
        if !created {
            let _ = file.set_len(0);
            return;
        }
        let Ok(root) = self.open_root() else { return };
        let Ok((dir, name)) = root.parent(rel) else { return };
        // Only unlink the entry if it is still the inode we created: it may
        // have been replaced since.
        if let (Ok(ours), Ok(entry)) = (stat_fd(file.as_fd()), stat_at(dir.as_fd(), name, false))
            && ours.dev == entry.dev
            && ours.ino == entry.ino
        {
            let _ = rfs::unlinkat(&dir, name, AtFlags::empty());
        }
    }

    fn create_directory(&self, rel: &str) -> Result<()> {
        let root = self.open_root()?;
        root.mkdir_all(rel, Owner::from_config(), &self.guard()).map(drop)
    }

    fn rename(&self, from: &str, to: &str) -> Result<()> {
        let root = self.open_root()?;
        let guard = self.guard();
        let (from_dir, from_name) = root.parent(from)?;
        stat_at(from_dir.as_fd(), from_name, false)?;
        guard.check_entry(&root, split_parent(from).0, from_dir.as_fd(), from_name)?;
        if from == to {
            return Ok(());
        }
        // Lexical check for a clear error message; a move into a subdirectory
        // reached through a symlink is refused by the kernel (`EINVAL`).
        if to.strip_prefix(from).is_some_and(|rest| rest.starts_with('/')) {
            return Err(FsError::BadRequest("cannot move a directory inside itself".into()));
        }
        let (to_parent, to_name) = split_parent(to);
        let to_dir = root.mkdir_all(to_parent, Owner::from_config(), &guard)?;
        guard.check_entry(&root, to_parent, to_dir.as_fd(), to_name)?;
        // Both sides are `*at` calls on resolved parents: a final symlink is
        // moved itself, never followed.
        match rfs::renameat_with(&from_dir, from_name, &to_dir, to_name, RenameFlags::NOREPLACE) {
            Ok(()) => Ok(()),
            // Filesystems without RENAME_NOREPLACE support. The existence
            // check below is not atomic with the rename, so an entry created
            // concurrently at `to` may be replaced.
            Err(Errno::INVAL | Errno::NOSYS) => {
                if stat_at(to_dir.as_fd(), to_name, false).is_ok() {
                    return Err(FsError::Exists);
                }
                Ok(rfs::renameat(&from_dir, from_name, &to_dir, to_name)?)
            }
            Err(err) => Err(err.into()),
        }
    }

    fn copy(&self, rel: &str) -> Result<()> {
        let root = self.open_root()?;
        let (dir, name) = root.parent(rel)?;
        let (src_fd, st) = open_regular(Lookup::Follow(&root, rel), OFlags::RDONLY)?;
        let size = stat_size(&st);
        self.has_space_for(to_i64(size))?;
        let parent = split_parent(rel).0;
        // Copies land next to the source entry, in a directory that may have
        // been reached through a symlink: their real path is checked too.
        let guard = self.guard();
        let real_parent = if guard.is_active() { root.real_path(parent, dir.as_fd())? } else { String::new() };
        let mut created = None;
        for attempt in 0..MAX_COPY_ATTEMPTS {
            let candidate = copy_name(name, attempt);
            if guard.denies(&join(parent, &candidate)) || guard.denies(&join(&real_parent, &candidate)) {
                return Err(FsError::Denylisted);
            }
            match create_new(dir.as_fd(), &candidate, OFlags::WRONLY, 0o644) {
                Ok(fd) => {
                    created = Some((candidate, fd));
                    break;
                }
                Err(FsError::Exists) => continue,
                Err(err) => return Err(err),
            }
        }
        let Some((dst_name, dst_fd)) = created else {
            return Err(FsError::BadRequest("too many copies of this file already exist".into()));
        };
        let mut src = File::from(src_fd);
        let mut dst = File::from(dst_fd);
        // Uses copy_file_range (reflinks on supporting filesystems).
        match io::copy(&mut src, &mut dst) {
            Ok(copied) => {
                self.add_usage(to_i64(copied));
                // Permission bits only: setuid/setgid/sticky are not copied.
                rfs::fchmod(&dst, Mode::from_raw_mode(st.st_mode & 0o777))?;
                Owner::from_config().apply_fd(dst.as_fd());
                Ok(())
            }
            Err(err) => {
                let _ = rfs::unlinkat(&dir, dst_name.as_str(), AtFlags::empty());
                Err(FsError::from_io(err))
            }
        }
    }

    fn delete(&self, rel: &str) -> Result<()> {
        let root = self.open_root()?;
        let (dir, name) = root.parent(rel)?;
        let st = stat_at(dir.as_fd(), name, false)?;
        self.guard().check_entry(&root, split_parent(rel).0, dir.as_fd(), name)?;
        let freed = match st.kind() {
            FileType::Directory => remove_tree(dir.as_fd(), name)?,
            kind => {
                // Only regular files and symlinks are counted by the usage
                // walk, so only they free accounted bytes.
                rfs::unlinkat(&dir, name, AtFlags::empty())?;
                if matches!(kind, FileType::RegularFile | FileType::Symlink) { st.size } else { 0 }
            }
        };
        self.add_usage(-to_i64(freed));
        Ok(())
    }

    fn remove_empty_dir(&self, rel: &str) -> Result<()> {
        let root = self.open_root()?;
        let (dir, name) = root.parent(rel)?;
        self.guard().check_entry(&root, split_parent(rel).0, dir.as_fd(), name)?;
        // An empty directory holds no accounted bytes: the usage is unchanged.
        match rfs::unlinkat(&dir, name, AtFlags::REMOVEDIR) {
            Ok(()) => Ok(()),
            Err(Errno::NOTEMPTY) | Err(Errno::EXIST) => Err(FsError::BadRequest("directory not empty".into())),
            Err(e) => Err(e.into()),
        }
    }

    fn chmod(&self, rel: &str, mode: u32) -> Result<()> {
        let root = self.open_root()?;
        // An `O_PATH | O_NOFOLLOW` handle on the entry itself: nothing is
        // opened for real (FIFOs, devices) and a final symlink is not followed.
        let handle = if rel.is_empty() {
            root.resolve("", OFlags::PATH | OFlags::DIRECTORY, Mode::empty())?
        } else {
            let (dir, name) = root.parent(rel)?;
            let handle = rfs::openat(&dir, name, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?;
            self.guard().check_entry(&root, split_parent(rel).0, dir.as_fd(), name)?;
            handle
        };
        let st = rfs::fstat(&handle)?;
        if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
            // Symlink permissions are meaningless on Linux; never follow it.
            return Ok(());
        }
        safe::chmod_handle(handle.as_fd(), &st, Mode::from_raw_mode(mode & 0o7777))
    }

    fn chown_recursive(&self, rel: &str) -> Result<()> {
        let root = self.open_root()?;
        let owner = Owner::from_config();
        let start = if rel.is_empty() {
            let fd = root.open_dir("")?;
            owner.apply_fd(fd.as_fd());
            fd
        } else {
            let (dir, name) = root.parent(rel)?;
            owner.apply_entry(dir.as_fd(), &cstring(name)?)?;
            match rfs::openat(
                &dir,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                // A file or a symlink: nothing below it.
                Err(Errno::NOTDIR | Errno::LOOP) => return Ok(()),
                Err(err) => return Err(err.into()),
            }
        };
        walk(start, &mut Vec::new(), &mut Chowner { owner })
    }

    fn truncate_root(&self) -> Result<()> {
        let root = match self.open_root() {
            Ok(root) => root,
            Err(FsError::NotFound) => return Ok(()),
            Err(err) => return Err(err),
        };
        walk(root.open_dir("")?, &mut Vec::new(), &mut Remover { freed: 0 })?;
        self.disk_used.store(0, Ordering::Relaxed);
        Ok(())
    }

    fn open_file(&self, rel: &str, opts: OpenOptions) -> Result<File> {
        if rel.is_empty() {
            return Err(FsError::IsDirectory);
        }
        let write = opts.write || opts.append;
        let modifies = write || opts.create || opts.create_new || opts.truncate;
        if modifies && self.is_denied(rel) {
            return Err(FsError::Denylisted);
        }
        let guard = if modifies { self.guard() } else { Guard::trusted() };
        let mut access = match (opts.read, write) {
            (true, true) => OFlags::RDWR,
            (false, true) => OFlags::WRONLY,
            _ => OFlags::RDONLY,
        };
        if opts.append {
            access |= OFlags::APPEND;
        }
        let create = write && (opts.create || opts.create_new);
        let mode = opts.mode.unwrap_or(0o644) & 0o777;
        let root = self.open_root()?;
        let parent = split_parent(rel).0;
        let (dir, name) = root.parent(rel)?;
        let owner = Owner::from_config();
        // Applied to newly created files only: an explicit mode bypasses the
        // umask, and the file is given to the configured owner.
        let created = |fd: rustix::fd::OwnedFd| -> Result<File> {
            if opts.mode.is_some() {
                rfs::fchmod(&fd, Mode::from_raw_mode(mode))?;
            }
            owner.apply_fd(fd.as_fd());
            Ok(File::from(fd))
        };
        if create && opts.create_new {
            guard.check_entry(&root, parent, dir.as_fd(), name)?;
            return created(create_new(dir.as_fd(), name, access, mode)?);
        }
        // Same open-or-create race handling as `open_for_write`.
        for _ in 0..3 {
            match open_regular_checked(Lookup::Follow(&root, rel), access, |handle| guard.check_fd(&root, rel, handle))
            {
                Ok((fd, st)) => {
                    if opts.truncate && write && st.st_size > 0 {
                        rfs::ftruncate(&fd, 0)?;
                        self.add_usage(-to_i64(stat_size(&st)));
                    }
                    return Ok(File::from(fd));
                }
                Err(FsError::NotFound) if create => match guard
                    .check_entry(&root, parent, dir.as_fd(), name)
                    .and_then(|()| create_new(dir.as_fd(), name, access, mode))
                {
                    Ok(fd) => return created(fd),
                    Err(FsError::Exists) => continue,
                    Err(err) => return Err(err),
                },
                Err(err) => return Err(err),
            }
        }
        Err(FsError::NotFound)
    }

    fn metadata(&self, rel: &str, follow: bool) -> Result<std::fs::Metadata> {
        let root = self.open_root()?;
        let handle = if rel.is_empty() || follow {
            root.resolve(rel, OFlags::PATH, Mode::empty())?
        } else {
            let (dir, name) = root.parent(rel)?;
            rfs::openat(&dir, name, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?
        };
        File::from(handle).metadata().map_err(FsError::from_io)
    }

    fn read_dir_raw(&self, rel: &str) -> Result<Vec<(String, std::fs::Metadata)>> {
        let root = self.open_root()?;
        let mut dir = Dir::new(root.open_dir(rel)?)?;
        let mut out = Vec::new();
        while let Some(entry) = dir.read() {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let handle =
                match rfs::openat(dir.fd()?, name, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => continue,
                    Err(err) => return Err(err.into()),
                };
            let meta = File::from(handle).metadata().map_err(FsError::from_io)?;
            out.push((name.to_string_lossy().into_owned(), meta));
        }
        Ok(out)
    }

    fn read_link(&self, rel: &str) -> Result<String> {
        if rel.is_empty() {
            return Err(FsError::BadRequest("not a symbolic link".into()));
        }
        let root = self.open_root()?;
        let (dir, name) = root.parent(rel)?;
        match rfs::readlinkat(&dir, name, Vec::new()) {
            Ok(target) => Ok(target.to_string_lossy().into_owned()),
            Err(Errno::INVAL) => Err(FsError::BadRequest("not a symbolic link".into())),
            Err(err) => Err(err.into()),
        }
    }

    fn symlink(&self, target: &str, link: &str) -> Result<()> {
        // The target is normalised as a server path (rejecting lexical escapes)
        // and stored relative to the link's directory, so the link resolves to
        // the same file on the host and inside the container, where the root
        // is mounted elsewhere.
        let (link_dir, link_name) = split_parent(link);
        let absolute = if target.starts_with('/') { clean(target)? } else { clean(&format!("{link_dir}/{target}"))? };
        let relative = relative_path(link_dir, &absolute);
        let root = self.open_root()?;
        let (dir, _) = root.parent(link)?;
        self.guard().check_entry(&root, link_dir, dir.as_fd(), link_name)?;
        rfs::symlinkat(relative.as_str(), &dir, link_name)?;
        Owner::from_config().apply_entry(dir.as_fd(), &cstring(link_name)?)?;
        Ok(())
    }
}

/// Egg denylist applied by one user operation to what it really reaches.
///
/// Public methods check the requested path lexically. That is not enough:
/// a symlink named `free.txt` may point to a denied `config.yml`, and a link
/// to a denied directory makes `link/file` land inside it. Operations
/// therefore also check the real path ([`Root::real_path`]) of every entry
/// they create, write, rename, remove or chmod, so that a change is refused
/// when either the requested path or the path reached is denied.
#[derive(Clone)]
pub(crate) struct Guard(Option<Arc<Gitignore>>);

impl Guard {
    /// No check: the daemon's own writes and backup restores.
    pub(crate) fn trusted() -> Self {
        Self(None)
    }

    /// Whether anything can be denied. Real paths cost an extra lookup and
    /// are only computed when this is true.
    pub(crate) fn is_active(&self) -> bool {
        self.0.is_some()
    }

    /// Whether the clean relative path `rel` is denied.
    pub(crate) fn denies(&self, rel: &str) -> bool {
        self.0.as_deref().is_some_and(|list| denied_by(list, rel))
    }

    /// Fails with [`FsError::Denylisted`] when `rel` is denied.
    pub(crate) fn check(&self, rel: &str) -> Result<()> {
        if self.denies(rel) { Err(FsError::Denylisted) } else { Ok(()) }
    }

    /// Checks the file behind `fd`, obtained by resolving `rel` beneath
    /// `root` (a final symlink followed).
    pub(crate) fn check_fd(&self, root: &Root, rel: &str, fd: BorrowedFd<'_>) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }
        self.check(&root.real_path(rel, fd)?)
    }

    /// Checks the entry `name` of directory `dir`, obtained by resolving
    /// `dir_rel` beneath `root`. For operations acting on the entry itself
    /// (never following it): only the directory may have been reached
    /// through symlinks.
    pub(crate) fn check_entry(&self, root: &Root, dir_rel: &str, dir: BorrowedFd<'_>, name: &str) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }
        self.check(&join(&root.real_path(dir_rel, dir)?, name))
    }
}

/// Matches a clean relative path (the path itself or any of its parents)
/// against a compiled denylist. The root itself is never denied.
fn denied_by(list: &Gitignore, rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    let path = Path::new(rel);
    let matched = list.matched_path_or_any_parents(path, false);
    if matched.is_ignore() {
        return true;
    }
    // The type of the path is unknown here: also honour directory-only
    // patterns (`config/`), unless the path is explicitly whitelisted.
    !matched.is_whitelist() && list.matched(path, true).is_ignore()
}

/// Builds the [`FileStat`] of a directory entry. `rel` is the server path of
/// the entry (used to resolve symlink targets inside the root).
fn describe(root: &Root, dir: BorrowedFd<'_>, name: &CStr, display: String, rel: &str, st: &RawStat) -> FileStat {
    let kind = st.kind();
    let (target, mime) = match kind {
        FileType::Symlink => {
            let target = root.resolve(rel, OFlags::PATH, Mode::empty()).ok().and_then(|fd| stat_fd(fd.as_fd()).ok());
            (target.map(|t| t.kind()), mime::SYMLINK.to_owned())
        }
        FileType::RegularFile if st.size == 0 => (None, mime::EMPTY.to_owned()),
        FileType::RegularFile => {
            let mime = match open_regular(Lookup::Entry(dir, name), OFlags::RDONLY) {
                Ok((fd, _)) => sniff_file(&File::from(fd), &display),
                Err(_) => mime::BINARY.to_owned(),
            };
            (None, mime)
        }
        other => (None, mime::special(other).to_owned()),
    };
    FileStat::build(display, st, target, mime)
}

/// MIME type of an open file from its first bytes (read with `pread`, the
/// file offset is left untouched).
fn sniff_file(file: &File, name: &str) -> String {
    let mut buf = [0u8; mime::SAMPLE_SIZE];
    let mut len = 0;
    while len < buf.len() {
        match file.read_at(&mut buf[len..], len as u64) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    mime::detect(name, &buf[..len])
}

/// Removes the directory `name` inside `parent` and everything below it,
/// never following symlinks. Returns the number of bytes freed.
fn remove_tree(parent: BorrowedFd<'_>, name: &str) -> Result<u64> {
    let mut remover = Remover { freed: 0 };
    let mut attempts = 0;
    loop {
        match rfs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => walk(fd, &mut Vec::new(), &mut remover)?,
            Err(Errno::NOENT) => return Ok(remover.freed),
            Err(err) => return Err(err.into()),
        }
        match rfs::unlinkat(parent, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => return Ok(remover.freed),
            // Files were created while deleting (running server): retry.
            Err(Errno::NOTEMPTY) if attempts < 3 => attempts += 1,
            Err(err) => return Err(err.into()),
        }
    }
}

/// `rm -rf` visitor.
struct Remover {
    freed: u64,
}

impl Visitor for Remover {
    fn visit(&mut self, dir: BorrowedFd<'_>, name: &CStr, kind: FileType, _rel: &[u8]) -> Result<bool> {
        if kind == FileType::Directory {
            return Ok(true);
        }
        if matches!(kind, FileType::RegularFile | FileType::Symlink)
            && let Ok(st) = rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
        {
            self.freed += u64::try_from(st.st_size).unwrap_or(0);
        }
        match rfs::unlinkat(dir, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    fn leave(&mut self, parent: BorrowedFd<'_>, name: &CStr, _rel: &[u8]) -> Result<()> {
        match rfs::unlinkat(parent, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

/// Sums the size of regular files and symlinks.
struct UsageCounter {
    total: u64,
}

impl Visitor for UsageCounter {
    fn visit(&mut self, dir: BorrowedFd<'_>, name: &CStr, kind: FileType, _rel: &[u8]) -> Result<bool> {
        match kind {
            FileType::Directory => Ok(true),
            FileType::RegularFile | FileType::Symlink => {
                // The entry may have been replaced since `getdents` reported
                // its type: only count it if it still is a file or a link.
                match rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st)
                        if matches!(FileType::from_raw_mode(st.st_mode), FileType::RegularFile | FileType::Symlink) =>
                    {
                        self.total += u64::try_from(st.st_size).unwrap_or(0);
                    }
                    Ok(_) | Err(Errno::NOENT) => {}
                    Err(err) => return Err(err.into()),
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }
}

/// `chown -R` visitor (never follows symlinks).
struct Chowner {
    owner: Owner,
}

impl Visitor for Chowner {
    fn visit(&mut self, dir: BorrowedFd<'_>, name: &CStr, kind: FileType, _rel: &[u8]) -> Result<bool> {
        match self.owner.apply_entry(dir, name) {
            Ok(()) | Err(Errno::NOENT) => Ok(kind == FileType::Directory),
            Err(err) => Err(err.into()),
        }
    }
}

/// Runs a blocking closure on the blocking thread pool. A panic in the
/// closure is reported as an I/O error instead of being propagated.
async fn blocking<T, F>(f: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(res) => res,
        Err(err) => Err(FsError::Io(io::Error::other(format!("filesystem task failed: {err}")))),
    }
}

/// Lexical normalisation of a server path: leading `/`, `.` and empty
/// components are dropped and `..` is resolved. Fails when `..` would climb
/// above the root or when the path contains a NUL byte.
pub(crate) fn clean(path: &str) -> Result<String> {
    if path.contains('\0') {
        return Err(FsError::BadRequest("path contains a NUL byte".into()));
    }
    let mut out = String::with_capacity(path.len());
    let mut starts: Vec<usize> = Vec::new();
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => match starts.pop() {
                Some(start) => out.truncate(start),
                None => return Err(FsError::PathResolution),
            },
            comp => {
                starts.push(out.len());
                if !out.is_empty() {
                    out.push('/');
                }
                out.push_str(comp);
            }
        }
    }
    Ok(out)
}

/// Compiles the egg denylist. Each element may hold several newline separated
/// gitignore patterns, matched against server paths relative to the root.
/// Returns `None` when there is no pattern at all, so that `is_denied` can
/// skip matching; invalid patterns are logged and ignored.
fn build_denylist(patterns: &[String]) -> Option<Arc<Gitignore>> {
    if patterns.iter().all(|p| p.trim().is_empty()) {
        return None;
    }
    let mut builder = GitignoreBuilder::new(".");
    for line in patterns.iter().flat_map(|p| p.lines()) {
        if let Err(err) = builder.add_line(None, line) {
            tracing::warn!(pattern = line, error = %err, "ignoring invalid denylist pattern");
        }
    }
    match builder.build() {
        Ok(list) => Some(Arc::new(list)),
        Err(err) => {
            tracing::warn!(error = %err, "unable to build the file denylist");
            None
        }
    }
}

/// Name of the n-th copy of `name`: `name copy.ext`, `name copy 1.ext`...
/// Compound `.tar.*` extensions are kept intact.
fn copy_name(name: &str, attempt: usize) -> String {
    let (stem, ext) = split_extension(name);
    if attempt == 0 { format!("{stem} copy{ext}") } else { format!("{stem} copy {attempt}{ext}") }
}

/// Splits `name` into its stem and its extension (dot included, empty when
/// there is none), keeping compound `.tar.*` extensions together.
fn split_extension(name: &str) -> (&str, &str) {
    // A leading dot marks a hidden file, not an extension.
    let skip = usize::from(name.starts_with('.'));
    let Some(dot) = name[skip..].rfind('.').map(|i| i + skip) else {
        return (name, "");
    };
    let stem = &name[..dot];
    if stem.len() > 4 && stem.as_bytes()[stem.len() - 4..].eq_ignore_ascii_case(b".tar") {
        let split = dot - 4;
        return (&name[..split], &name[split..]);
    }
    (stem, &name[dot..])
}

/// Relative path from directory `from` to `to` (both clean server paths).
fn relative_path(from: &str, to: &str) -> String {
    let from_parts: Vec<&str> = from.split('/').filter(|s| !s.is_empty()).collect();
    let to_parts: Vec<&str> = to.split('/').filter(|s| !s.is_empty()).collect();
    let common = from_parts.iter().zip(&to_parts).take_while(|(a, b)| a == b).count();
    let mut parts: Vec<&str> = vec![".."; from_parts.len() - common];
    parts.extend_from_slice(&to_parts[common..]);
    if parts.is_empty() { ".".to_owned() } else { parts.join("/") }
}

fn cstring(name: &str) -> Result<CString> {
    CString::new(name).map_err(|_| FsError::BadRequest("path contains a NUL byte".into()))
}

fn stat_size(st: &rfs::Stat) -> u64 {
    u64::try_from(st.st_size).unwrap_or(0)
}

/// Converts a byte count to the signed type used by the usage counters,
/// saturating at `i64::MAX`.
pub(crate) fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Monotonic clock in nanoseconds. Values start far above `0` so that `0`
/// (never computed) and small values always look older than any interval.
fn monotonic_ns() -> u64 {
    const OFFSET: u64 = u64::MAX / 4;
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let elapsed = u64::try_from(EPOCH.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(OFFSET);
    OFFSET.saturating_add(elapsed)
}
