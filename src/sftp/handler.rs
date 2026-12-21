//! SFTP (v3) protocol handler.
//!
//! The user sees the server root as `/`. Every path is normalised lexically
//! (`..` cannot climb above `/`) then handed to the sandboxed
//! [`Filesystem`] of the server, which resolves it beneath the server root.
//! Blocking filesystem calls run on the blocking thread pool.
//!
//! russh-sftp runs one handler per channel and awaits each request before
//! reading the next one, so the requests of a channel are processed in order
//! and the handler state (open handles) needs no locking. File handles hold
//! descriptors (directory handles only a path and a listing); everything
//! still open is closed when the handler is dropped at the end of the
//! channel.
//!
//! Requests are checked against the permissions granted at login (see
//! [`Permission`]). Every modifying request also honours the global
//! `system.sftp.read_only` switch and the egg denylist, and writes are
//! accounted against the disk quota.

use std::collections::HashMap;
use std::fs::{File as StdFile, FileTimes, Metadata};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use russh_sftp::extensions::{self, FsyncExtension, LimitsExtension, Statvfs, StatvfsExtension};
use russh_sftp::protocol::{
    Attrs, Data, ExtendedReply, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, Status, StatusCode,
    Version,
};
use russh_sftp::server::StatusReply;
use serde_json::json;

use super::auth::{Permission, SessionContext};
use crate::activity::{self, Activity};
use crate::config;
use crate::filesystem::{Filesystem, FsError, OpenOptions};

/// Maximum open file/directory handles per SFTP session.
pub(crate) const MAX_HANDLES: usize = 256;
/// Maximum packet accepted from clients (also advertised through
/// `limits@openssh.com`).
const MAX_PACKET_LEN: u32 = 256 * 1024;
/// Maximum payload of a single read or write. The margin below
/// `MAX_PACKET_LEN` leaves room for the packet header (type, request id,
/// handle, offset, length). Larger reads are answered with fewer bytes, which
/// the protocol allows.
pub(crate) const MAX_IO_LEN: u32 = MAX_PACKET_LEN - 1024;
/// Directory entries returned per `SSH_FXP_READDIR`.
const READDIR_BATCH: usize = 128;
/// Mode of created files when the client does not provide one.
const DEFAULT_FILE_MODE: u32 = 0o644;
/// Block size reported by `statvfs@openssh.com`.
const STATVFS_BLOCK: u64 = 4096;
/// `ST_RDONLY` flag of `statvfs`.
const ST_RDONLY: u64 = 1;

/// Result of a request: the error becomes the `SSH_FXP_STATUS` reply.
type Reply<T> = Result<T, StatusReply>;

struct FileHandle {
    /// Shared with the blocking tasks performing reads and writes.
    file: Arc<StdFile>,
    /// Normalised path the handle was opened with, used for the checks of
    /// `FSETSTAT`.
    path: String,
    /// Access granted at open time; `READ` and `WRITE` on the handle are
    /// checked against these flags.
    read: bool,
    write: bool,
    /// Writes go to the end of the file whatever their offset (`O_APPEND`).
    append: bool,
}

struct DirHandle {
    path: String,
    /// Loaded on the first `READDIR`, then drained in batches: the listing is
    /// a snapshot taken at that moment.
    entries: Option<std::vec::IntoIter<(String, Metadata)>>,
}

enum OpenHandle {
    File(FileHandle),
    Dir(DirHandle),
}

pub(crate) struct SftpHandler {
    ctx: Arc<SessionContext>,
    /// Open handles by id. Clients see the id as a hexadecimal string.
    handles: HashMap<u32, OpenHandle>,
    /// Next id to try. It wraps around and skips ids still in use.
    next_handle: u32,
    /// Set by `SSH_FXP_INIT`; a second `INIT` is rejected.
    initialized: bool,
}

/// Attribute changes requested by `SETSTAT`/`FSETSTAT` that are applied
/// (ownership is ignored: files always belong to the server user).
#[derive(Clone, Copy)]
struct Changes {
    size: Option<u64>,
    mode: Option<u32>,
    times: Option<FileTimes>,
}

impl Changes {
    /// `None` when nothing applicable was requested (for instance only
    /// ownership), in which case the request succeeds without effect.
    fn from_attrs(attrs: &FileAttributes) -> Option<Self> {
        // SFTP v3 carries times as 32-bit seconds since the Unix epoch.
        let mut times = None;
        if attrs.atime.is_some() || attrs.mtime.is_some() {
            let mut t = FileTimes::new();
            if let Some(a) = attrs.atime {
                t = t.set_accessed(UNIX_EPOCH + Duration::from_secs(a.into()));
            }
            if let Some(m) = attrs.mtime {
                t = t.set_modified(UNIX_EPOCH + Duration::from_secs(m.into()));
            }
            times = Some(t);
        }
        // Special bits (setuid, setgid, sticky) are never applied.
        let c = Changes { size: attrs.size, mode: attrs.permissions.map(|m| m & 0o777), times };
        (c.size.is_some() || c.mode.is_some() || c.times.is_some()).then_some(c)
    }
}

/// Normalises a client supplied path into an absolute server path where `/`
/// is the server root. Relative paths are relative to `/`. This is purely
/// lexical: symlinks are resolved later, beneath the root, by the filesystem.
pub(crate) fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    if parts.is_empty() {
        return "/".to_string();
    }
    let mut out = String::with_capacity(path.len() + 1);
    for p in parts {
        out.push('/');
        out.push_str(p);
    }
    out
}

/// Normalises a client path, rejecting NUL bytes (they cannot appear in a
/// Unix path and would truncate it in system calls).
fn resolve(path: &str) -> Reply<String> {
    if path.contains('\0') {
        return Err(StatusCode::BadMessage.with_message("invalid path"));
    }
    Ok(normalize(path))
}

/// Parent directory of a normalised path.
fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

/// Last component of a normalised path.
fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}

fn ok(id: u32) -> Status {
    Status { id, status_code: StatusCode::Ok, error_message: "Success".to_string(), language_tag: "en-US".to_string() }
}

fn denied() -> StatusReply {
    StatusCode::PermissionDenied.into()
}

fn not_regular() -> StatusReply {
    StatusCode::Failure.with_message("not a regular file")
}

fn invalid_handle() -> StatusReply {
    StatusCode::Failure.with_message("invalid handle")
}

/// Maps sandbox errors to SFTP v3 status codes. v3 only defines a handful of
/// codes, so most errors become `SSH_FX_FAILURE` with a message.
fn fs_error(e: FsError) -> StatusReply {
    match e {
        FsError::NotFound => StatusCode::NoSuchFile.into(),
        FsError::Exists => StatusCode::Failure.with_message("file already exists"),
        FsError::PathResolution | FsError::Denylisted => StatusCode::PermissionDenied.with_message(e.to_string()),
        FsError::IsDirectory => StatusCode::Failure.with_message("is a directory"),
        FsError::NotDirectory => StatusCode::Failure.with_message("not a directory"),
        FsError::DiskSpace => StatusCode::Failure.with_message("not enough disk space"),
        FsError::BadRequest(msg) => StatusCode::Failure.with_message(msg),
        FsError::UnknownArchive => StatusCode::Failure.into(),
        FsError::Io(e) => io_error(&e),
    }
}

fn io_error(e: &std::io::Error) -> StatusReply {
    match e.kind() {
        ErrorKind::NotFound => StatusCode::NoSuchFile.into(),
        ErrorKind::PermissionDenied => StatusCode::PermissionDenied.into(),
        ErrorKind::AlreadyExists => StatusCode::Failure.with_message("file already exists"),
        ErrorKind::IsADirectory => StatusCode::Failure.with_message("is a directory"),
        ErrorKind::NotADirectory => StatusCode::Failure.with_message("not a directory"),
        ErrorKind::DirectoryNotEmpty => StatusCode::Failure.with_message("directory not empty"),
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => StatusCode::Failure.with_message("not enough disk space"),
        // Symlink loops and attempts to resolve outside of the root.
        _ if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::EXDEV)) => StatusCode::PermissionDenied.into(),
        _ => {
            tracing::debug!(error = %e, "sftp filesystem error");
            StatusCode::Failure.with_message(e.to_string())
        }
    }
}

/// Metadata of `path`, `None` when it does not exist.
fn lookup(fs: &Filesystem, path: &str, follow: bool) -> Result<Option<Metadata>, FsError> {
    match fs.metadata(path, follow) {
        Ok(m) => Ok(Some(m)),
        Err(FsError::NotFound) => Ok(None),
        Err(FsError::Io(e)) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Changes the size of an open file, enforcing the quota and tracking usage.
fn resize(fs: &Filesystem, file: &StdFile, size: u64) -> Result<(), FsError> {
    let current = file.metadata()?.len();
    if size > current {
        fs.has_space_for(to_i64(size - current))?;
    }
    file.set_len(size)?;
    if size >= current {
        fs.add_usage(to_i64(size - current));
    } else {
        fs.add_usage(-to_i64(current - size));
    }
    Ok(())
}

impl SftpHandler {
    pub fn new(ctx: Arc<SessionContext>) -> Self {
        Self { ctx, handles: HashMap::new(), next_handle: 1, initialized: false }
    }

    pub fn config() -> russh_sftp::server::Config {
        russh_sftp::server::Config { max_client_packet_len: MAX_PACKET_LEN }
    }

    fn fs(&self) -> &Filesystem {
        self.ctx.server.filesystem()
    }

    /// Runs a blocking filesystem operation on the blocking thread pool.
    async fn blocking<T, F>(&self, f: F) -> Reply<T>
    where
        T: Send + 'static,
        F: FnOnce(&Filesystem) -> Result<T, FsError> + Send + 'static,
    {
        let server = self.ctx.server.clone();
        match tokio::task::spawn_blocking(move || f(server.filesystem())).await {
            Ok(r) => r.map_err(fs_error),
            Err(e) => {
                tracing::warn!(error = %e, "sftp blocking task failed");
                Err(StatusCode::Failure.into())
            }
        }
    }

    fn require(&self, p: Permission) -> Reply<()> {
        if self.ctx.permissions.has(p) { Ok(()) } else { Err(denied()) }
    }

    /// Checks that `path` may be modified: global read only mode and egg
    /// denylist. The configuration is read on every call, so toggling
    /// `read_only` also applies to sessions already open.
    fn check_writable(&self, path: &str) -> Reply<()> {
        if config::get().system.sftp.read_only {
            return Err(StatusCode::PermissionDenied.with_message("sftp access is read only"));
        }
        if self.fs().is_denied(path) {
            return Err(fs_error(FsError::Denylisted));
        }
        Ok(())
    }

    fn require_write(&self, p: Permission, path: &str) -> Reply<()> {
        self.check_writable(path)?;
        self.require(p)
    }

    /// Refuses when the server is already over its quota (possibly stale
    /// usage). Failing to compute the usage does not block writes; it is
    /// only logged.
    async fn check_disk_space(&self) -> Reply<()> {
        match self.fs().has_space_available(true).await {
            Ok(()) => Ok(()),
            Err(FsError::DiskSpace) => Err(fs_error(FsError::DiskSpace)),
            Err(e) => {
                tracing::warn!(server = %self.ctx.server_uuid(), error = %e, "unable to check disk usage");
                Ok(())
            }
        }
    }

    /// Records an activity event for this session (SFTP events are aggregated
    /// by the activity module before being sent to the Panel).
    fn record(&self, event: &str, metadata: serde_json::Value) {
        activity::record(
            Activity::new(self.ctx.server_uuid(), event)
                .user(Some(self.ctx.user_uuid.as_str()))
                .ip(self.ctx.ip.as_str())
                .metadata(metadata),
        );
    }

    /// Stores an open handle and returns its id, hex encoded.
    fn insert_handle(&mut self, h: OpenHandle) -> Reply<SftpHandle> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure.with_message("too many open handles"));
        }
        // Terminates quickly: at most `MAX_HANDLES` ids are in use.
        loop {
            let id = self.next_handle;
            self.next_handle = self.next_handle.wrapping_add(1);
            if let std::collections::hash_map::Entry::Vacant(e) = self.handles.entry(id) {
                e.insert(h);
                return Ok(SftpHandle::from(format!("{id:x}")));
            }
        }
    }

    fn handle_id(handle: &SftpHandle) -> Reply<u32> {
        std::str::from_utf8(handle.as_bytes())
            .ok()
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .ok_or_else(invalid_handle)
    }

    fn file_handle(&self, handle: &SftpHandle) -> Reply<&FileHandle> {
        match self.handles.get(&Self::handle_id(handle)?) {
            Some(OpenHandle::File(f)) => Ok(f),
            _ => Err(invalid_handle()),
        }
    }

    async fn stat_path(&self, id: u32, path: &str, follow: bool) -> Reply<Attrs> {
        self.require(Permission::Read)?;
        let p = resolve(path)?;
        let meta = self.blocking(move |fs| fs.metadata(&p, follow)).await?;
        Ok(Attrs { id, attrs: FileAttributes::from(&meta) })
    }

    /// Path based attribute change, shared by `SETSTAT` and by `FSETSTAT` on
    /// directory handles. Requires `file.update`.
    async fn setstat_path(&self, id: u32, path: String, changes: Changes) -> Reply<Status> {
        self.require_write(Permission::Update, &path)?;
        let p = path.clone();
        let meta = self.blocking(move |fs| fs.metadata(&p, true)).await?;
        if let Some(size) = changes.size {
            if meta.is_dir() {
                return Err(fs_error(FsError::IsDirectory));
            }
            let p = path.clone();
            self.blocking(move |fs| {
                let f = fs.open(&p, OpenOptions { write: true, ..Default::default() })?;
                resize(fs, &f, size)
            })
            .await?;
        }
        if let Some(mode) = changes.mode {
            self.fs().chmod(&path, mode).await.map_err(fs_error)?;
        }
        if let Some(times) = changes.times {
            // Best effort, applied through a file descriptor. `open` refuses
            // directories and other non regular files, whose times are then
            // left unchanged without reporting an error.
            let p = path.clone();
            let res = self
                .blocking(move |fs| {
                    let f = fs.open(&p, OpenOptions { read: true, ..Default::default() })?;
                    f.set_times(times)?;
                    Ok(())
                })
                .await;
            if let Err(e) = res {
                tracing::debug!(path, error = ?e.error_message, "unable to set file times");
            }
        }
        Ok(ok(id))
    }

    /// `statvfs@openssh.com` (used by `df` in the OpenSSH client). The path
    /// only has to exist in the sandbox: the figures are the same for every
    /// path of the server.
    async fn ext_statvfs(&self, id: u32, data: Vec<u8>) -> Reply<Packet> {
        self.require(Permission::Read)?;
        let req: StatvfsExtension =
            russh_sftp::de::from_bytes(&mut Bytes::from(data)).map_err(|_| StatusReply::new(StatusCode::BadMessage))?;
        let p = resolve(&req.path)?;
        let host = self
            .blocking(move |fs| {
                fs.metadata(&p, true)?;
                rustix::fs::statvfs(fs.root()).map_err(|e| FsError::Io(e.into()))
            })
            .await?;
        let fs = self.fs();
        let frsize = host.f_frsize.max(1);
        let limit = u64::try_from(fs.disk_limit()).unwrap_or(0);
        // With a disk limit, sizes describe the quota (total = limit,
        // free = limit - usage) so clients see the space they may actually
        // use. Inode counts always come from the host filesystem. Sizes are in
        // bytes here and reported in `STATVFS_BLOCK` units below.
        let (total, free, avail) = if limit > 0 {
            let used = fs.disk_usage(true).await.unwrap_or_else(|_| fs.cached_usage());
            let free = limit.saturating_sub(u64::try_from(used).unwrap_or(0));
            (limit, free, free)
        } else {
            (
                host.f_blocks.saturating_mul(frsize),
                host.f_bfree.saturating_mul(frsize),
                host.f_bavail.saturating_mul(frsize),
            )
        };
        // Read only when this session cannot write at all.
        let read_only = config::get().system.sftp.read_only
            || !(self.ctx.permissions.has(Permission::Create) || self.ctx.permissions.has(Permission::Update));
        let st = Statvfs {
            block_size: STATVFS_BLOCK,
            fragment_size: STATVFS_BLOCK,
            blocks: total / STATVFS_BLOCK,
            blocks_free: free / STATVFS_BLOCK,
            blocks_avail: avail / STATVFS_BLOCK,
            inodes: host.f_files,
            inodes_free: host.f_ffree,
            inodes_avail: host.f_favail,
            fs_id: 0,
            flags: if read_only { ST_RDONLY } else { 0 },
            name_max: host.f_namemax,
        };
        let data = russh_sftp::ser::to_bytes(&st).map_err(|_| StatusReply::new(StatusCode::Failure))?.to_vec();
        Ok(Packet::ExtendedReply(ExtendedReply { id, data }))
    }

    /// `fsync@openssh.com`. No permission check: it only flushes a handle the
    /// session already opened.
    async fn ext_fsync(&self, id: u32, data: Vec<u8>) -> Reply<Packet> {
        let req: FsyncExtension =
            russh_sftp::de::from_bytes(&mut Bytes::from(data)).map_err(|_| StatusReply::new(StatusCode::BadMessage))?;
        let file = self.file_handle(&req.handle)?.file.clone();
        self.blocking(move |_| Ok(file.sync_all()?)).await?;
        Ok(Packet::Status(ok(id)))
    }

    /// `limits@openssh.com`: lets clients size their requests to what this
    /// server accepts.
    fn ext_limits(id: u32) -> Reply<Packet> {
        let limits = LimitsExtension {
            max_packet_len: MAX_PACKET_LEN.into(),
            max_read_len: MAX_IO_LEN.into(),
            max_write_len: MAX_IO_LEN.into(),
            max_open_handles: MAX_HANDLES as u64,
        };
        let data = russh_sftp::ser::to_bytes(&limits).map_err(|_| StatusReply::new(StatusCode::Failure))?.to_vec();
        Ok(Packet::ExtendedReply(ExtendedReply { id, data }))
    }
}

impl russh_sftp::server::Handler for SftpHandler {
    type Error = StatusReply;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported.into()
    }

    async fn init(&mut self, _version: u32, _extensions: HashMap<String, String>) -> Reply<Version> {
        if std::mem::replace(&mut self.initialized, true) {
            return Err(StatusCode::Failure.with_message("duplicate init"));
        }
        // Version 3 is answered whatever the client asks, like OpenSSH. The
        // extensions are advertised with the versions OpenSSH uses.
        let mut v = Version::new();
        v.extensions.insert(extensions::STATVFS.to_string(), "2".to_string());
        v.extensions.insert(extensions::FSYNC.to_string(), "1".to_string());
        v.extensions.insert(extensions::LIMITS.to_string(), "1".to_string());
        Ok(v)
    }

    async fn open(&mut self, id: u32, filename: String, pflags: OpenFlags, attrs: FileAttributes) -> Reply<Handle> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure.with_message("too many open handles"));
        }
        let path = resolve(&filename)?;
        // Any flag implying a modification makes this a write open. A request
        // with neither read nor write flags is treated as a read.
        let write = pflags.intersects(OpenFlags::WRITE | OpenFlags::APPEND | OpenFlags::CREATE | OpenFlags::TRUNCATE);
        let read = pflags.contains(OpenFlags::READ) || !write;
        let append = pflags.contains(OpenFlags::APPEND);
        if read {
            self.require(Permission::ReadContent)?;
        }

        let file = if write {
            self.check_writable(&path)?;
            // Early refusal without touching the disk; the exact permission
            // (`create` for a new file, `update` for an existing one) is
            // checked below once the file has been looked up.
            if !(self.ctx.permissions.has(Permission::Create) || self.ctx.permissions.has(Permission::Update)) {
                return Err(denied());
            }
            let p = path.clone();
            let existing = self.blocking(move |fs| lookup(fs, &p, true)).await?;
            let truncate = pflags.contains(OpenFlags::TRUNCATE);
            let opts = match &existing {
                Some(m) if m.is_dir() => return Err(fs_error(FsError::IsDirectory)),
                Some(m) if !m.is_file() => return Err(not_regular()),
                Some(_) if pflags.contains(OpenFlags::CREATE | OpenFlags::EXCLUDE) => {
                    return Err(fs_error(FsError::Exists));
                }
                Some(_) => {
                    self.require(Permission::Update)?;
                    // `create` stays off: a user allowed to update files must
                    // not be able to create one through a race.
                    OpenOptions { read, write: true, truncate, append, ..Default::default() }
                }
                None if !pflags.contains(OpenFlags::CREATE) => return Err(StatusCode::NoSuchFile.into()),
                None => {
                    self.require(Permission::Create)?;
                    // `create_new` guarantees an existing file is never
                    // touched by a user only allowed to create files.
                    let mode = attrs.permissions.map(|m| m & 0o777).filter(|m| *m != 0).unwrap_or(DEFAULT_FILE_MODE);
                    OpenOptions { read, write: true, create_new: true, append, mode: Some(mode), ..Default::default() }
                }
            };
            // No new write handle once the quota is exceeded; each write is
            // checked again against the quota.
            self.check_disk_space().await?;
            let p = path.clone();
            let file = self.blocking(move |fs| fs.open(&p, opts)).await?;
            match &existing {
                None => {
                    tracing::debug!(user = %self.ctx.username, server = %self.ctx.server_uuid(), path, "sftp file created");
                    self.record("server:sftp.create", json!({ "files": [path] }));
                }
                Some(m) => {
                    if truncate && m.len() > 0 {
                        self.fs().add_usage(-to_i64(m.len()));
                    }
                    self.record("server:sftp.write", json!({ "files": [path] }));
                }
            }
            file
        } else {
            let p = path.clone();
            self.blocking(move |fs| {
                // Opening a FIFO would block a thread until a writer shows
                // up: only regular files (or symlinks to them) are opened.
                let meta = fs.metadata(&p, true)?;
                if meta.is_dir() {
                    return Err(FsError::IsDirectory);
                }
                if !meta.is_file() {
                    return Err(FsError::BadRequest("not a regular file".to_string()));
                }
                let f = fs.open(&p, OpenOptions { read: true, ..Default::default() })?;
                if !f.metadata()?.is_file() {
                    return Err(FsError::BadRequest("not a regular file".to_string()));
                }
                Ok(f)
            })
            .await?
        };

        let handle =
            self.insert_handle(OpenHandle::File(FileHandle { file: Arc::new(file), path, read, write, append }))?;
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Reply<Status> {
        // Dropping the handle closes the descriptor (once no blocking task
        // still holds a clone of it).
        match self.handles.remove(&Self::handle_id(&handle)?) {
            Some(_) => Ok(ok(id)),
            None => Err(invalid_handle()),
        }
    }

    async fn read(&mut self, id: u32, handle: SftpHandle, offset: u64, len: u32) -> Reply<Data> {
        let h = self.file_handle(&handle)?;
        if !h.read {
            return Err(denied());
        }
        let file = h.file.clone();
        let len = len.min(MAX_IO_LEN) as usize;
        // Positional reads: the handle has no cursor, every request carries
        // its own offset. The loop only stops early at end of file.
        let data = self
            .blocking(move |_| {
                let mut buf = vec![0u8; len];
                let mut filled = 0;
                while filled < len {
                    match file.read_at(&mut buf[filled..], offset.saturating_add(filled as u64)) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == ErrorKind::Interrupted => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                buf.truncate(filled);
                Ok(buf)
            })
            .await?;
        // `SSH_FX_EOF` tells the client nothing is left at this offset.
        if data.is_empty() && len > 0 {
            return Err(StatusCode::Eof.into());
        }
        Ok(Data { id, data })
    }

    async fn write(&mut self, id: u32, handle: SftpHandle, offset: u64, data: Vec<u8>) -> Reply<Status> {
        let h = self.file_handle(&handle)?;
        if !h.write {
            return Err(denied());
        }
        let (file, append) = (h.file.clone(), h.append);
        let end = offset.checked_add(data.len() as u64).ok_or_else(|| StatusReply::new(StatusCode::BadMessage))?;
        self.blocking(move |fs| {
            let before = file.metadata()?.len();
            // Only bytes extending the file count towards the quota (all of
            // them in append mode, where the offset is ignored). The size is
            // sampled before writing, so concurrent writers to the same file
            // can skew the cached usage until the next full disk scan.
            let grow = if append { data.len() as u64 } else { end.saturating_sub(before) };
            if grow > 0 {
                fs.has_space_for(to_i64(grow))?;
            }
            if append {
                (&*file).write_all(&data)?;
            } else {
                file.write_all_at(&data, offset)?;
            }
            if grow > 0 {
                fs.add_usage(to_i64(grow));
            }
            Ok(())
        })
        .await?;
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Reply<Attrs> {
        self.stat_path(id, &path, false).await
    }

    async fn stat(&mut self, id: u32, path: String) -> Reply<Attrs> {
        self.stat_path(id, &path, true).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Reply<Attrs> {
        // No permission check: the handle already passed those of
        // `open`/`opendir`.
        let meta = match self.handles.get(&Self::handle_id(&handle)?) {
            Some(OpenHandle::File(f)) => {
                let file = f.file.clone();
                self.blocking(move |_| Ok(file.metadata()?)).await?
            }
            Some(OpenHandle::Dir(d)) => {
                let p = d.path.clone();
                self.blocking(move |fs| fs.metadata(&p, true)).await?
            }
            None => return Err(invalid_handle()),
        };
        Ok(Attrs { id, attrs: FileAttributes::from(&meta) })
    }

    async fn setstat(&mut self, id: u32, path: String, attrs: FileAttributes) -> Reply<Status> {
        let path = resolve(&path)?;
        match Changes::from_attrs(&attrs) {
            Some(changes) => self.setstat_path(id, path, changes).await,
            // Only ownership was requested: nothing to apply.
            None => Ok(ok(id)),
        }
    }

    async fn fsetstat(&mut self, id: u32, handle: SftpHandle, attrs: FileAttributes) -> Reply<Status> {
        let Some(changes) = Changes::from_attrs(&attrs) else { return Ok(ok(id)) };
        let (file, path, writable) = match self.handles.get(&Self::handle_id(&handle)?) {
            Some(OpenHandle::File(f)) => (f.file.clone(), f.path.clone(), f.write),
            Some(OpenHandle::Dir(d)) => {
                let path = d.path.clone();
                return self.setstat_path(id, path, changes).await;
            }
            None => return Err(invalid_handle()),
        };
        // The write permission (create or update) was checked when the handle
        // was opened for writing: its attributes may be changed too.
        if writable {
            self.check_writable(&path)?;
        } else {
            self.require_write(Permission::Update, &path)?;
        }
        // Mode and times go through the handle's descriptor, which works
        // whatever its access mode. A size change needs a writable descriptor:
        // a read only handle reopens the file by path for writing.
        self.blocking(move |fs| {
            if let Some(size) = changes.size {
                if writable {
                    resize(fs, &file, size)?;
                } else {
                    let f = fs.open(&path, OpenOptions { write: true, ..Default::default() })?;
                    resize(fs, &f, size)?;
                }
            }
            if let Some(mode) = changes.mode {
                file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            }
            if let Some(times) = changes.times
                && let Err(e) = file.set_times(times)
            {
                tracing::debug!(path, error = %e, "unable to set file times");
            }
            Ok(())
        })
        .await?;
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Reply<Handle> {
        self.require(Permission::Read)?;
        if self.handles.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure.with_message("too many open handles"));
        }
        let path = resolve(&path)?;
        let p = path.clone();
        let meta = self.blocking(move |fs| fs.metadata(&p, true)).await?;
        if !meta.is_dir() {
            return Err(fs_error(FsError::NotDirectory));
        }
        let handle = self.insert_handle(OpenHandle::Dir(DirHandle { path, entries: None }))?;
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Reply<Name> {
        let hid = Self::handle_id(&handle)?;
        let load = match self.handles.get(&hid) {
            Some(OpenHandle::Dir(d)) => d.entries.is_none().then(|| d.path.clone()),
            _ => return Err(invalid_handle()),
        };
        if let Some(path) = load {
            let entries = self.blocking(move |fs| fs.read_dir_raw(&path)).await?;
            if let Some(OpenHandle::Dir(d)) = self.handles.get_mut(&hid) {
                d.entries = Some(entries.into_iter());
            }
        }
        let Some(OpenHandle::Dir(d)) = self.handles.get_mut(&hid) else { return Err(invalid_handle()) };
        // Entries carry `lstat` metadata: symlinks are listed as links.
        let files: Vec<File> = d
            .entries
            .as_mut()
            .map(|it| it.take(READDIR_BATCH).map(|(name, meta)| File::new(name, FileAttributes::from(&meta))).collect())
            .unwrap_or_default();
        if files.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Reply<Status> {
        let path = resolve(&filename)?;
        self.require_write(Permission::Delete, &path)?;
        let p = path.clone();
        // `lstat`: a symlink to a directory is removed as a link. Directories
        // themselves must go through `RMDIR`.
        let meta = self.blocking(move |fs| fs.metadata(&p, false)).await?;
        if meta.is_dir() {
            return Err(fs_error(FsError::IsDirectory));
        }
        self.fs().delete(&path).await.map_err(fs_error)?;
        tracing::debug!(user = %self.ctx.username, server = %self.ctx.server_uuid(), path, "sftp file deleted");
        self.record("server:sftp.delete", json!({ "files": [path] }));
        Ok(ok(id))
    }

    async fn mkdir(&mut self, id: u32, path: String, _attrs: FileAttributes) -> Reply<Status> {
        let path = resolve(&path)?;
        self.require_write(Permission::Create, &path)?;
        if path == "/" {
            return Err(fs_error(FsError::Exists));
        }
        // `create_directory` behaves like `mkdir -p` (creates missing parents,
        // accepts an existing directory); SFTP `MKDIR` must do neither, so both
        // cases are checked first. Client supplied attributes are ignored: new
        // directories get the filesystem default mode (`0755`).
        let (p, par) = (path.clone(), parent(&path).to_string());
        self.blocking(move |fs| {
            if lookup(fs, &p, false)?.is_some() {
                return Err(FsError::Exists);
            }
            match lookup(fs, &par, true)? {
                Some(m) if m.is_dir() => Ok(()),
                Some(_) => Err(FsError::NotDirectory),
                None => Err(FsError::NotFound),
            }
        })
        .await?;
        self.fs().create_directory(file_name(&path), parent(&path)).await.map_err(fs_error)?;
        tracing::debug!(user = %self.ctx.username, server = %self.ctx.server_uuid(), path, "sftp directory created");
        self.record("server:sftp.create-directory", json!({ "files": [path] }));
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Reply<Status> {
        let path = resolve(&path)?;
        if path == "/" {
            return Err(denied());
        }
        self.require_write(Permission::Delete, &path)?;
        let p = path.clone();
        // `Filesystem::delete` is recursive, so emptiness is checked first to
        // keep the SFTP `RMDIR` semantics. An entry created between this check
        // and the delete is removed with the directory.
        self.blocking(move |fs| {
            if !fs.metadata(&p, false)?.is_dir() {
                return Err(FsError::NotDirectory);
            }
            if !fs.read_dir_raw(&p)?.is_empty() {
                return Err(FsError::BadRequest("directory not empty".to_string()));
            }
            Ok(())
        })
        .await?;
        self.fs().delete(&path).await.map_err(fs_error)?;
        tracing::debug!(user = %self.ctx.username, server = %self.ctx.server_uuid(), path, "sftp directory deleted");
        self.record("server:sftp.delete", json!({ "files": [path] }));
        Ok(ok(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Reply<Name> {
        // Lexical only: symlinks are not resolved and the path does not have
        // to exist. Clients call `realpath(".")` to find their start
        // directory, which is `/`.
        self.require(Permission::Read)?;
        Ok(Name { id, files: vec![File::dummy(resolve(&path)?)] })
    }

    async fn rename(&mut self, id: u32, oldpath: String, newpath: String) -> Reply<Status> {
        let (from, to) = (resolve(&oldpath)?, resolve(&newpath)?);
        if from == "/" || to == "/" {
            return Err(denied());
        }
        // `Filesystem::rename` refuses to replace an existing target (it fails
        // with `Exists`, the SFTP v3 semantics), so only `file.update` is
        // required, not `file.delete`. Missing parent directories of `to` are
        // created by the filesystem.
        self.require_write(Permission::Update, &from)?;
        self.check_writable(&to)?;
        self.fs().rename(&from, &to).await.map_err(fs_error)?;
        tracing::debug!(user = %self.ctx.username, server = %self.ctx.server_uuid(), from, to, "sftp rename");
        self.record("server:sftp.rename", json!({ "files": [{ "from": from, "to": to }] }));
        Ok(ok(id))
    }

    async fn readlink(&mut self, id: u32, path: String) -> Reply<Name> {
        self.require(Permission::Read)?;
        let p = resolve(&path)?;
        // The target is returned as stored (links created through SFTP are
        // stored relative to their directory).
        let target = self.blocking(move |fs| fs.read_link(&p)).await?;
        Ok(Name {
            id,
            files: vec![File { filename: target, longname: String::new(), attrs: FileAttributes::default() }],
        })
    }

    /// `SSH_FXP_SYMLINK`. OpenSSH (and therefore nearly every client) sends
    /// the target first and the link path second, the reverse of the draft;
    /// that de facto order is used here.
    async fn symlink(&mut self, id: u32, linkpath: String, targetpath: String) -> Reply<Status> {
        let (target, link) = (linkpath, resolve(&targetpath)?);
        if target.is_empty() || target.contains('\0') {
            return Err(StatusCode::BadMessage.with_message("invalid symlink target"));
        }
        self.require_write(Permission::Create, &link)?;
        // A relative target is relative to the directory of the link. The
        // target is turned into a server path so the filesystem can check that
        // it stays inside the root.
        let target = if target.starts_with('/') {
            normalize(&target)
        } else {
            normalize(&format!("{}/{target}", parent(&link)))
        };
        let l = link.clone();
        self.blocking(move |fs| fs.symlink(&target, &l)).await?;
        self.record("server:sftp.create", json!({ "files": [link] }));
        Ok(ok(id))
    }

    async fn extended(&mut self, id: u32, request: String, data: Vec<u8>) -> Reply<Packet> {
        match request.as_str() {
            extensions::STATVFS => self.ext_statvfs(id, data).await,
            extensions::FSYNC => self.ext_fsync(id, data).await,
            extensions::LIMITS => Self::ext_limits(id),
            _ => Err(StatusCode::OpUnsupported.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize(""), "/");
        assert_eq!(normalize("."), "/");
        assert_eq!(normalize("/"), "/");
        assert_eq!(normalize(".."), "/");
        assert_eq!(normalize("/../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize("a/b/../c/./d/"), "/a/c/d");
        assert_eq!(normalize("//a//b"), "/a/b");
        assert_eq!(parent("/a/b"), "/a");
        assert_eq!(parent("/a"), "/");
        assert_eq!(file_name("/a/b"), "b");
        assert!(resolve("a\0b").is_err());
    }

    #[test]
    fn attribute_changes() {
        assert!(Changes::from_attrs(&FileAttributes::default()).is_none());
        let only_owner = FileAttributes { uid: Some(0), gid: Some(0), ..Default::default() };
        assert!(Changes::from_attrs(&only_owner).is_none());
        let c = Changes::from_attrs(&FileAttributes { permissions: Some(0o104755), ..Default::default() }).unwrap();
        assert_eq!(c.mode, Some(0o755));
        let c =
            Changes::from_attrs(&FileAttributes { mtime: Some(10), atime: Some(10), ..Default::default() }).unwrap();
        assert!(c.times.is_some() && c.size.is_none());
    }
}
