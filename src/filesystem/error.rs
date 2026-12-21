//! Filesystem errors.

use std::io;

use rustix::io::Errno;

#[derive(Debug, thiserror::Error)]
pub enum FsError {
    #[error("the requested file or directory does not exist")]
    NotFound,
    #[error("a file or directory already exists at that location")]
    Exists,
    #[error("cannot perform that action: path resolves outside of the server root")]
    PathResolution,
    #[error("cannot perform that action: target is a directory")]
    IsDirectory,
    #[error("cannot perform that action: target is not a directory")]
    NotDirectory,
    #[error("not enough disk space available to perform that action")]
    DiskSpace,
    #[error("this file cannot be modified: present in egg denylist")]
    Denylisted,
    #[error("unknown or unsupported archive format")]
    UnknownArchive,
    #[error("invalid input: {0}")]
    BadRequest(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl FsError {
    /// HTTP status code used when the error is returned by the API.
    pub fn http_status(&self) -> u16 {
        match self {
            FsError::NotFound => 404,
            FsError::Exists => 409,
            FsError::PathResolution | FsError::IsDirectory | FsError::NotDirectory | FsError::UnknownArchive => 400,
            FsError::BadRequest(_) => 400,
            FsError::DiskSpace => 409,
            FsError::Denylisted => 403,
            FsError::Io(e) => match e.kind() {
                io::ErrorKind::NotFound => 404,
                io::ErrorKind::AlreadyExists => 409,
                io::ErrorKind::PermissionDenied => 403,
                _ => 500,
            },
        }
    }

    /// Maps a raw OS error to the matching variant.
    ///
    /// `EXDEV`/`ELOOP` are what the kernel returns when a resolution would
    /// leave the root (or hit a symlink where none is allowed), so both are
    /// reported as [`FsError::PathResolution`].
    pub(crate) fn from_errno(errno: Errno) -> Self {
        match errno {
            Errno::NOENT => FsError::NotFound,
            Errno::EXIST => FsError::Exists,
            Errno::XDEV | Errno::LOOP => FsError::PathResolution,
            Errno::ISDIR => FsError::IsDirectory,
            Errno::NOTDIR => FsError::NotDirectory,
            Errno::NOSPC | Errno::DQUOT => FsError::DiskSpace,
            other => FsError::Io(other.into()),
        }
    }

    /// Converts an [`io::Error`], mapping OS error codes like
    /// [`FsError::from_errno`] and unwrapping `FsError`s that were tunnelled
    /// through `io::Error` (e.g. a quota error raised inside a `Write` impl).
    pub(crate) fn from_io(err: io::Error) -> Self {
        if let Some(code) = err.raw_os_error() {
            return Self::from_errno(Errno::from_raw_os_error(code));
        }
        if err.get_ref().is_some_and(|inner| inner.is::<FsError>()) {
            return match err.into_inner().map(|inner| inner.downcast::<FsError>()) {
                Some(Ok(fs_err)) => *fs_err,
                // Unreachable in practice: the type was checked above.
                Some(Err(other)) => FsError::Io(io::Error::other(other)),
                None => FsError::Io(io::Error::other("unknown error")),
            };
        }
        FsError::Io(err)
    }

    /// Wraps the error in an [`io::Error`] so it can travel through APIs that
    /// only speak `io::Result` (see [`FsError::from_io`]).
    pub(crate) fn into_io(self) -> io::Error {
        match self {
            FsError::Io(err) => err,
            other => io::Error::other(other),
        }
    }
}

impl From<Errno> for FsError {
    fn from(errno: Errno) -> Self {
        FsError::from_errno(errno)
    }
}
