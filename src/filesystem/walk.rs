//! Iterative directory tree walker that never follows symlinks.
//!
//! Directories are opened with `O_NOFOLLOW | O_DIRECTORY` relative to their
//! parent descriptor, so the walk cannot leave the tree it started in, even if
//! entries are concurrently replaced by symlinks. Entries are streamed with
//! `getdents`; to keep the number of open descriptors bounded on very deep
//! trees, the oldest directories are "evicted" (their remaining entries are
//! buffered and the descriptor closed) and re-opened by name when needed.
//!
//! A re-open goes through each name from the closest open ancestor with
//! `O_NOFOLLOW`, so it stays inside the tree; if a directory was renamed or
//! replaced meanwhile, the walk may resume in a different directory or skip
//! the rest of that subtree, which is acceptable for its users (usage
//! accounting, archiving, recursive chown and delete).
//!
//! Entries that vanish during the walk are skipped silently; other errors
//! abort it.

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{self as rfs, AtFlags, Dir, DirEntry, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::Result;

/// Maximum number of directory descriptors kept open by a single walk.
const MAX_OPEN_DIRS: usize = 64;

/// Callbacks of [`walk`].
pub(crate) trait Visitor {
    /// Called for every entry (pre-order). `dir` is the directory containing
    /// the entry, `rel` the entry path relative to the walk base. Returning
    /// `true` for a directory descends into it.
    ///
    /// `kind` comes from `getdents` (or `fstatat` when the filesystem does not
    /// report types) and may be stale by the time it is used; visitors acting
    /// on the type re-check it or rely on `*at` calls failing safely.
    fn visit(&mut self, dir: BorrowedFd<'_>, name: &CStr, kind: FileType, rel: &[u8]) -> Result<bool>;

    /// Called once the content of a directory has been visited. `parent` is
    /// the directory containing it. Never called for the walk base itself,
    /// which lets `rm -rf` style visitors empty a directory while keeping it.
    fn leave(&mut self, _parent: BorrowedFd<'_>, _name: &CStr, _rel: &[u8]) -> Result<()> {
        Ok(())
    }
}

/// Where the remaining entries of a directory come from.
enum Source {
    /// Directory still open and read incrementally with `getdents`.
    Stream(Dir),
    /// Evicted directory: its remaining entries were read into memory. `fd`
    /// is `None` while evicted and set again once re-opened.
    Buffered { fd: Option<OwnedFd>, entries: std::vec::IntoIter<(CString, FileType)> },
}

/// A directory entry, borrowed from the stream or taken from the buffer.
enum Item {
    Live(DirEntry),
    Saved(CString, FileType),
}

impl Item {
    fn name(&self) -> &CStr {
        match self {
            Item::Live(entry) => entry.file_name(),
            Item::Saved(name, _) => name,
        }
    }

    fn kind(&self) -> FileType {
        match self {
            Item::Live(entry) => entry.file_type(),
            Item::Saved(_, kind) => *kind,
        }
    }
}

/// One directory on the current path of the walk.
struct Frame {
    /// Name of the directory inside its parent (empty for the base).
    name: CString,
    /// Length of the relative path of this directory.
    rel_len: usize,
    src: Source,
}

impl Frame {
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        match &self.src {
            Source::Stream(dir) => dir.fd().ok(),
            Source::Buffered { fd, .. } => fd.as_ref().map(AsFd::as_fd),
        }
    }

    fn is_open(&self) -> bool {
        self.fd().is_some()
    }

    fn next_item(&mut self) -> Option<rustix::io::Result<Item>> {
        match &mut self.src {
            Source::Stream(dir) => dir.read().map(|res| res.map(Item::Live)),
            Source::Buffered { entries, .. } => entries.next().map(|(name, kind)| Ok(Item::Saved(name, kind))),
        }
    }

    /// Closes the descriptor, keeping the remaining entries in memory.
    fn evict(&mut self) -> rustix::io::Result<()> {
        match &mut self.src {
            Source::Stream(dir) => {
                let mut saved = Vec::new();
                while let Some(entry) = dir.read() {
                    let entry = entry?;
                    if !is_dot(entry.file_name()) {
                        saved.push((entry.file_name().to_owned(), entry.file_type()));
                    }
                }
                self.src = Source::Buffered { fd: None, entries: saved.into_iter() };
            }
            Source::Buffered { fd, .. } => *fd = None,
        }
        Ok(())
    }
}

fn is_dot(name: &CStr) -> bool {
    matches!(name.to_bytes(), b"." | b"..")
}

/// Errors meaning that an entry vanished or was replaced while walking.
fn is_gone(err: Errno) -> bool {
    matches!(err, Errno::NOENT | Errno::NOTDIR | Errno::LOOP)
}

fn open_subdir(parent: BorrowedFd<'_>, name: &CStr) -> rustix::io::Result<OwnedFd> {
    rfs::openat(parent, name, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())
}

/// Re-opens an evicted frame from its closest open ancestor (the base frame
/// is never evicted).
fn reopen(frames: &mut [Frame], idx: usize) -> rustix::io::Result<()> {
    let mut base = idx;
    while base > 0 && !frames[base].is_open() {
        base -= 1;
    }
    let mut fd: Option<OwnedFd> = None;
    for k in base + 1..=idx {
        let next = {
            let parent = match &fd {
                Some(fd) => fd.as_fd(),
                None => frames[base].fd().ok_or(Errno::BADF)?,
            };
            open_subdir(parent, &frames[k].name)?
        };
        fd = Some(next);
    }
    if let Source::Buffered { fd: slot, .. } = &mut frames[idx].src {
        *slot = fd;
    }
    Ok(())
}

/// Walks the tree below the directory `start` (opened with
/// `O_RDONLY | O_DIRECTORY`). `rel` holds the relative path of `start` and is
/// used as a scratch buffer for the paths given to the visitor.
pub(crate) fn walk<V: Visitor + ?Sized>(start: OwnedFd, rel: &mut Vec<u8>, visitor: &mut V) -> Result<()> {
    let mut frames =
        vec![Frame { name: CString::default(), rel_len: rel.len(), src: Source::Stream(Dir::new(start)?) }];
    // Number of frames currently holding a descriptor (bounded by
    // `MAX_OPEN_DIRS`, plus the temporary ones used by `reopen`).
    let mut open = 1usize;

    while let Some(top) = frames.len().checked_sub(1) {
        if !frames[top].is_open() {
            match reopen(&mut frames, top) {
                Ok(()) => open += 1,
                Err(err) if is_gone(err) => {
                    frames.pop();
                    continue;
                }
                Err(err) => return Err(err.into()),
            }
        }

        let item = match frames[top].next_item() {
            Some(Ok(item)) => item,
            Some(Err(err)) => return Err(err.into()),
            // Directory exhausted: pop it and call `leave` from its parent,
            // which may need to be re-opened first.
            None => {
                let Some(Frame { name, rel_len, src }) = frames.pop() else { break };
                let was_open = match &src {
                    Source::Stream(_) => true,
                    Source::Buffered { fd, .. } => fd.is_some(),
                };
                drop(src);
                if was_open {
                    open -= 1;
                }
                let Some(parent) = frames.len().checked_sub(1) else { break };
                if !frames[parent].is_open() {
                    match reopen(&mut frames, parent) {
                        Ok(()) => open += 1,
                        Err(err) if is_gone(err) => continue,
                        Err(err) => return Err(err.into()),
                    }
                }
                rel.truncate(rel_len);
                if let Some(parent_fd) = frames[parent].fd() {
                    visitor.leave(parent_fd, &name, rel)?;
                }
                continue;
            }
        };

        let name = item.name();
        if is_dot(name) {
            continue;
        }
        let rel_len = frames[top].rel_len;
        rel.truncate(rel_len);
        if !rel.is_empty() {
            rel.push(b'/');
        }
        rel.extend_from_slice(name.to_bytes());

        let child = {
            let Some(dir) = frames[top].fd() else { continue };
            let mut kind = item.kind();
            // Some filesystems do not fill `d_type` (`DT_UNKNOWN`).
            if kind == FileType::Unknown {
                match rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => kind = FileType::from_raw_mode(st.st_mode),
                    Err(Errno::NOENT) => continue,
                    Err(err) => return Err(err.into()),
                }
            }
            if !visitor.visit(dir, name, kind, rel)? || kind != FileType::Directory {
                continue;
            }
            match open_subdir(dir, name) {
                Ok(fd) => fd,
                Err(err) if is_gone(err) => continue,
                Err(err) => return Err(err.into()),
            }
        };

        // Evict the shallowest open frame, never the base (index 0, the
        // anchor of every re-open) nor the current directory (`top`).
        if open >= MAX_OPEN_DIRS
            && let Some(victim) = (1..top).find(|&i| frames[i].is_open())
        {
            frames[victim].evict()?;
            open -= 1;
        }
        frames.push(Frame { name: name.to_owned(), rel_len: rel.len(), src: Source::Stream(Dir::new(child)?) });
        open += 1;
    }
    Ok(())
}
