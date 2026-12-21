//! File metadata as exposed through the API.

use std::os::fd::BorrowedFd;

use chrono::{DateTime, Utc};
use rustix::fs::{self as rfs, AtFlags, FileType, Statx, StatxFlags};
use rustix::io::Errno;
use serde::Serialize;

/// JSON representation of a file used by the file manager. Field names are
/// part of the Panel protocol.
#[derive(Debug, Clone, Serialize)]
pub struct FileStat {
    /// Entry name (lossy UTF-8), or `/` for the server root.
    pub name: String,
    /// Birth time when the filesystem reports it, change time otherwise.
    pub created: DateTime<Utc>,
    pub modified: DateTime<Utc>,
    /// `ls -l` style mode string, e.g. `-rw-r--r--`.
    pub mode: String,
    /// Octal permission bits, e.g. `644`.
    pub mode_bits: String,
    /// Size in bytes of the entry itself (for a symlink, the length of its
    /// target path).
    pub size: u64,
    /// Whether the entry is a directory. For a symlink, whether its target
    /// (resolved inside the root) is one: `false` when the link is dangling
    /// or points outside the root.
    pub directory: bool,
    /// Same as `directory`, for regular files.
    pub file: bool,
    pub symlink: bool,
    /// MIME type used by the Panel to decide how to open the file (see the
    /// `mime` module); `inode/*` types for directories and special files.
    pub mime: String,
}

impl FileStat {
    /// Builds the API representation of `st`. For symlinks, `target` is the
    /// type of the link target when it resolves inside the server root.
    pub(crate) fn build(name: String, st: &RawStat, target: Option<FileType>, mime: String) -> Self {
        let kind = st.kind();
        let effective = if kind == FileType::Symlink { target } else { Some(kind) };
        Self {
            name,
            created: timestamp(st.created),
            modified: timestamp(st.modified),
            mode: mode_string(st.mode),
            mode_bits: format!("{:o}", st.mode & 0o7777),
            size: st.size,
            directory: effective == Some(FileType::Directory),
            file: effective == Some(FileType::RegularFile),
            symlink: kind == FileType::Symlink,
            mime,
        }
    }
}

/// Converts `(seconds, nanoseconds)` since the Unix epoch; out of range
/// values become the epoch.
fn timestamp((secs, nanos): (i64, u32)) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, nanos).unwrap_or_default()
}

/// The subset of `statx` used by the filesystem module.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawStat {
    /// Full `st_mode` (file type and permission bits).
    pub mode: u32,
    /// Apparent size in bytes.
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    /// `(dev, ino)` identifies an inode, used to detect that an entry was
    /// replaced between two calls.
    pub dev: u64,
    pub ino: u64,
    /// `(seconds, nanoseconds)` since the Unix epoch.
    pub modified: (i64, u32),
    /// Birth time when the filesystem reports it, change time otherwise.
    pub created: (i64, u32),
}

impl RawStat {
    pub(crate) fn kind(&self) -> FileType {
        FileType::from_raw_mode(self.mode)
    }

    fn from_statx(stx: &Statx) -> Self {
        let created = if StatxFlags::from_bits_retain(stx.stx_mask).contains(StatxFlags::BTIME) {
            stx.stx_btime
        } else {
            stx.stx_ctime
        };
        Self {
            mode: u32::from(stx.stx_mode),
            size: stx.stx_size,
            uid: stx.stx_uid,
            gid: stx.stx_gid,
            dev: rfs::makedev(stx.stx_dev_major, stx.stx_dev_minor),
            ino: stx.stx_ino,
            modified: (stx.stx_mtime.tv_sec, stx.stx_mtime.tv_nsec),
            created: (created.tv_sec, created.tv_nsec),
        }
    }

    #[allow(clippy::unnecessary_cast)] // field types differ between architectures
    fn from_stat(st: &rfs::Stat) -> Self {
        Self {
            mode: st.st_mode as u32,
            size: st.st_size.max(0) as u64,
            uid: st.st_uid as u32,
            gid: st.st_gid as u32,
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            modified: (st.st_mtime as i64, st.st_mtime_nsec as u32),
            created: (st.st_ctime as i64, st.st_ctime_nsec as u32),
        }
    }
}

/// `statx` of a directory entry (`follow = false` describes a final symlink
/// itself), falling back to `fstatat` on kernels without `statx`.
pub(crate) fn stat_at<P: rustix::path::Arg + Copy>(
    dir: BorrowedFd<'_>,
    name: P,
    follow: bool,
) -> rustix::io::Result<RawStat> {
    let flags = if follow { AtFlags::empty() } else { AtFlags::SYMLINK_NOFOLLOW };
    stat_with_flags(dir, name, flags)
}

/// `statx` of an open descriptor (any type, including `O_PATH`).
pub(crate) fn stat_fd(fd: BorrowedFd<'_>) -> rustix::io::Result<RawStat> {
    stat_with_flags(fd, c"", AtFlags::EMPTY_PATH)
}

fn stat_with_flags<P: rustix::path::Arg + Copy>(
    dir: BorrowedFd<'_>,
    name: P,
    flags: AtFlags,
) -> rustix::io::Result<RawStat> {
    match rfs::statx(dir, name, flags, StatxFlags::BASIC_STATS | StatxFlags::BTIME) {
        Ok(stx) => Ok(RawStat::from_statx(&stx)),
        Err(Errno::NOSYS) => rfs::statat(dir, name, flags).map(|st| RawStat::from_stat(&st)),
        Err(err) => Err(err),
    }
}

/// `ls -l` style representation of a `st_mode`.
pub(crate) fn mode_string(mode: u32) -> String {
    let mut out = String::with_capacity(10);
    out.push(match FileType::from_raw_mode(mode) {
        FileType::Directory => 'd',
        FileType::Symlink => 'l',
        FileType::Fifo => 'p',
        FileType::Socket => 's',
        FileType::CharacterDevice => 'c',
        FileType::BlockDevice => 'b',
        _ => '-',
    });
    let triplet = |out: &mut String, bits: u32, special: bool, set: char, unset: char| {
        out.push(if bits & 0o4 != 0 { 'r' } else { '-' });
        out.push(if bits & 0o2 != 0 { 'w' } else { '-' });
        out.push(match (bits & 0o1 != 0, special) {
            (true, true) => set,
            (false, true) => unset,
            (true, false) => 'x',
            (false, false) => '-',
        });
    };
    triplet(&mut out, (mode >> 6) & 0o7, mode & 0o4000 != 0, 's', 'S');
    triplet(&mut out, (mode >> 3) & 0o7, mode & 0o2000 != 0, 's', 'S');
    triplet(&mut out, mode & 0o7, mode & 0o1000 != 0, 't', 'T');
    out
}
