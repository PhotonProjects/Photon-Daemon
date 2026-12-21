//! Archive creation and extraction (backups, transfers, compress/decompress).
//!
//! Archives are always read and written through the sandbox: files are
//! opened with [`open_regular`] (never a device, never outside the root),
//! trees are walked without following symlinks, and extracted entries are
//! created with `O_CREAT | O_EXCL | O_NOFOLLOW` inside a parent directory that
//! was opened without following symlinks. An entry replacing an existing
//! file or symlink unlinks it first, so nothing is ever written through a
//! symlink.
//!
//! Entry names are normalised lexically and confined to the extraction
//! directory ([`entry_path`]). Directories below it are then opened with
//! [`open_dir_nofollow`]: a symlink, whether planted by the archive itself
//! (`x -> ..` followed by `x/config.yml`) or already present, makes the entries
//! below it skipped. An entry therefore lands exactly at its name below the
//! extraction directory, which is what the denylist is checked against. The
//! extraction directory itself is chosen by the user like any other path and
//! may be reached through a symlink inside the root; its real path is used.
//!
//! Quota: every byte extracted (or written to an archive created inside the
//! server) is checked against and added to the cached usage as it goes, so a
//! lying header or a decompression bomb stops at the quota. The quota is the
//! only size limit: with an unlimited quota, extraction is bounded only by
//! the host disk.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::Utc;
use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, Timespec, Timestamps};
use rustix::io::Errno;

use super::safe::{Lookup, Owner, Root, create_new, join, open_dir_nofollow, open_regular, split_parent};
use super::stat::{stat_at, stat_fd};
use super::walk::{Visitor, walk};
use super::{FileStat, Filesystem, FsError, Guard, IO_BUFFER_SIZE, Inner, Result, clean, cstring, to_i64};

/// Longest symlink target accepted from an archive.
const MAX_LINK_TARGET: u64 = 4096;

/// Options used when creating an archive.
#[derive(Debug, Clone, Default)]
pub struct CreateOptions {
    /// gzip level (0-9, higher values are clamped to 9).
    pub level: u32,
    /// Gitignore-like patterns (newline separated) excluded from the archive,
    /// matched against paths relative to the archive base.
    pub ignore: String,
    /// Maximum write speed in bytes per second (0 = unlimited), measured on
    /// the compressed output.
    pub write_limit: u64,
}

/// Writes a gzip compressed tarball of `files` (relative to the server path
/// `base`; the whole `base` directory when empty) to `out`. Blocking: call it
/// from `spawn_blocking`. Symlinks are stored as symlinks, never followed.
pub fn write_tar_gz<W: Write>(
    fs: &Filesystem,
    base: &str,
    files: &[String],
    opts: &CreateOptions,
    out: W,
) -> Result<W> {
    let base = clean(base)?;
    let root = fs.inner.open_root()?;
    write_tar_gz_impl(&root, &base, files, opts, out, None)
}

/// Extracts a gzip compressed tarball read from `reader` into the server path
/// `dir`, enforcing the sandbox and the disk quota. Blocking.
///
/// Used to restore backups and incoming transfers, which carry the complete
/// server content: the egg denylist (a restriction on user edits) is not
/// applied.
pub fn extract_tar_gz<R: Read>(fs: &Filesystem, dir: &str, reader: R) -> Result<()> {
    let dir = clean(dir)?;
    let inner = &*fs.inner;
    let root = inner.open_root()?;
    let base = root.mkdir_all(&dir, Owner::from_config(), &Guard::trusted())?;
    let mut ex = Extractor::new(inner, &root, &dir, base, Guard::trusted())?;
    let decoder = MultiGzDecoder::new(BufReader::with_capacity(IO_BUFFER_SIZE, reader));
    extract_tar(&mut ex, decoder).map_err(invalid_archive)
}

/// Implementation of [`Filesystem::compress`] (blocking).
pub(crate) fn compress(inner: &Inner, dir: &str, files: &[String]) -> Result<FileStat> {
    let root = inner.open_root()?;
    let dir_fd = root.open_dir(dir)?;
    // `dir` may be a link to another directory: the archive's real path is
    // checked as well.
    let guard = inner.guard();
    let real_dir = if guard.is_active() { root.real_path(dir, dir_fd.as_fd())? } else { String::new() };
    let stamp = Utc::now().format("%Y-%m-%dT%H%M%S%z").to_string();
    let mut created = None;
    // `O_EXCL` creation with a numbered suffix: never overwrites an entry,
    // even one created concurrently with the same timestamp.
    for attempt in 0..100 {
        let name =
            if attempt == 0 { format!("archive-{stamp}.tar.gz") } else { format!("archive-{stamp}-{attempt}.tar.gz") };
        if guard.denies(&join(dir, &name)) || guard.denies(&join(&real_dir, &name)) {
            return Err(FsError::Denylisted);
        }
        match create_new(dir_fd.as_fd(), &name, OFlags::WRONLY, 0o644) {
            Ok(fd) => {
                created = Some((name, fd));
                break;
            }
            Err(FsError::Exists) => continue,
            Err(err) => return Err(err),
        }
    }
    let Some((name, fd)) = created else { return Err(FsError::Exists) };
    rfs::fchmod(&fd, Mode::from_raw_mode(0o644))?;
    Owner::from_config().apply_fd(fd.as_fd());
    // The archive may be created inside the tree being archived.
    let own = stat_fd(fd.as_fd())?;
    // User archives reuse the backup compression level and are not throttled.
    let opts = CreateOptions { level: crate::config::get().system.backups.gzip_level(), ..CreateOptions::default() };
    let out = QuotaWriter { inner, file: File::from(fd) };
    if let Err(err) = write_tar_gz_impl(&root, dir, files, &opts, out, Some((own.dev, own.ino))) {
        // Give back the bytes `QuotaWriter` accounted before removing the
        // partial archive.
        if let Ok(st) = stat_at(dir_fd.as_fd(), name.as_str(), false) {
            inner.add_usage(-to_i64(st.size));
        }
        let _ = rfs::unlinkat(&dir_fd, name.as_str(), AtFlags::empty());
        return Err(err);
    }
    let st = stat_at(dir_fd.as_fd(), name.as_str(), false)?;
    Ok(FileStat::build(name, &st, None, "application/gzip".to_owned()))
}

/// Implementation of [`Filesystem::decompress`] (blocking).
pub(crate) fn decompress(inner: &Inner, dir: &str, file: &str) -> Result<()> {
    let root = inner.open_root()?;
    // Fail early when the destination is missing, not a directory or outside
    // the root, before reading the archive.
    let base = root.open_dir(dir)?;
    let (fd, _) = open_regular(Lookup::Follow(&root, file), OFlags::RDONLY)?;
    let mut src = File::from(fd);
    // The format is sniffed from the first block (one tar header), then the
    // file is rewound for the actual decoder.
    let mut head = [0u8; 512];
    let len = read_full(&mut src, &mut head).map_err(FsError::from_io)?;
    src.seek(SeekFrom::Start(0)).map_err(FsError::from_io)?;
    let name = split_parent(file).1;
    let format = detect_format(&head[..len], name);
    let mut ex = Extractor::new(inner, &root, dir, base, inner.guard())?;
    let buffered = || BufReader::with_capacity(IO_BUFFER_SIZE, src);
    let res = match format {
        Format::Zip => extract_zip(&mut ex, buffered()),
        Format::Tar => extract_tar(&mut ex, buffered()),
        Format::Gzip => extract_stream(&mut ex, MultiGzDecoder::new(buffered()), name),
        Format::Bzip2 => extract_stream(&mut ex, bzip2::read::MultiBzDecoder::new(buffered()), name),
        Format::Xz => extract_stream(&mut ex, lzma_rust2::XzReader::new(buffered(), true), name),
        Format::Lzip => extract_stream(&mut ex, lzma_rust2::LzipReader::new(buffered()), name),
        Format::Zstd => match ZstdReader::new(buffered()) {
            Ok(reader) => extract_stream(&mut ex, reader, name),
            Err(err) => Err(FsError::from_io(err)),
        },
        Format::Unknown => Err(FsError::UnknownArchive),
    };
    res.map_err(invalid_archive)
}

/// Reports decoding errors of corrupted archives as bad requests. Only
/// errors without an OS error code are converted: those come from the
/// decoders, while real I/O failures keep their status.
fn invalid_archive(err: FsError) -> FsError {
    match err {
        FsError::Io(e)
            if e.raw_os_error().is_none()
                && matches!(
                    e.kind(),
                    io::ErrorKind::InvalidData
                        | io::ErrorKind::InvalidInput
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::Other
                ) =>
        {
            FsError::BadRequest(format!("invalid or corrupted archive: {e}"))
        }
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Creation
// ---------------------------------------------------------------------------

/// Writes the tar.gz of `files` (or the whole `base` when empty) to `out` and
/// returns `out` once the gzip stream is finished. `exclude` is the
/// `(device, inode)` of an output file located inside the archived tree, so
/// that the archive never contains itself.
fn write_tar_gz_impl<W: Write>(
    root: &Root,
    base: &str,
    files: &[String],
    opts: &CreateOptions,
    out: W,
    exclude: Option<(u64, u64)>,
) -> Result<W> {
    // The throttle sits between the encoder and `out`: the limit applies to
    // compressed bytes.
    let encoder = GzEncoder::new(Throttle::new(out, opts.write_limit), Compression::new(opts.level.min(9)));
    let mut writer = TarWriter { builder: tar::Builder::new(encoder), ignore: build_ignore(&opts.ignore), exclude };
    let base_fd = root.open_dir(base)?;
    if files.is_empty() {
        walk(base_fd, &mut Vec::new(), &mut writer)?;
    } else {
        // `base_fd` was only opened to validate `base`.
        drop(base_fd);
        // Each selected path is visited itself (which applies the ignore
        // rules and writes its header), then walked if it is a directory.
        // Overlapping selections produce duplicate entries.
        for file in files {
            let rel = clean(file)?;
            if rel.is_empty() {
                walk(root.open_dir(base)?, &mut Vec::new(), &mut writer)?;
                continue;
            }
            if writer.ignore.as_ref().is_some_and(|ig| ig.matched_path_or_any_parents(&rel, false).is_ignore()) {
                continue;
            }
            let full = join(base, &rel);
            let (dir, name) = match root.parent(&full) {
                Ok(found) => found,
                Err(FsError::NotFound) => continue,
                Err(err) => return Err(err),
            };
            let cname = cstring(name)?;
            if !writer.visit(dir.as_fd(), &cname, FileType::Unknown, rel.as_bytes())? {
                continue;
            }
            match rfs::openat(
                &dir,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => walk(fd, &mut rel.into_bytes(), &mut writer)?,
                Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => {}
                Err(err) => return Err(err.into()),
            }
        }
    }
    let encoder = writer.builder.into_inner().map_err(FsError::from_io)?;
    let throttle = encoder.finish().map_err(FsError::from_io)?;
    Ok(throttle.inner)
}

/// Walk visitor appending every entry to the tarball.
struct TarWriter<W: Write> {
    builder: tar::Builder<GzEncoder<Throttle<W>>>,
    /// Compiled [`CreateOptions::ignore`], `None` when empty.
    ignore: Option<Gitignore>,
    /// (device, inode) of the archive being written, never archived.
    exclude: Option<(u64, u64)>,
}

impl<W: Write> Visitor for TarWriter<W> {
    fn visit(&mut self, dir: BorrowedFd<'_>, name: &std::ffi::CStr, _kind: FileType, rel: &[u8]) -> Result<bool> {
        // The walker's type hint is ignored: the header needs a fresh `lstat`
        // anyway (mode, owner, mtime).
        let st = match stat_at(dir, name, false) {
            Ok(st) => st,
            Err(Errno::NOENT) => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        let kind = st.kind();
        let path = Path::new(OsStr::from_bytes(rel));
        if self.ignore.as_ref().is_some_and(|ig| ig.matched(path, kind == FileType::Directory).is_ignore()) {
            return Ok(false);
        }
        if self.exclude == Some((st.dev, st.ino)) {
            return Ok(false);
        }
        let mut header = tar::Header::new_gnu();
        header.set_mode(st.mode & 0o7777);
        header.set_uid(u64::from(st.uid));
        header.set_gid(u64::from(st.gid));
        header.set_mtime(u64::try_from(st.modified.0).unwrap_or(0));
        header.set_size(0);
        match kind {
            FileType::Directory => {
                header.set_entry_type(tar::EntryType::Directory);
                self.builder.append_data(&mut header, path, io::empty()).map_err(FsError::from_io)?;
                Ok(true)
            }
            FileType::RegularFile => {
                let (fd, fst) = match open_regular(Lookup::Entry(dir, name), OFlags::RDONLY) {
                    Ok(opened) => opened,
                    // Vanished or replaced by something else meanwhile.
                    Err(FsError::NotFound | FsError::IsDirectory | FsError::BadRequest(_)) => return Ok(false),
                    Err(err) => return Err(err),
                };
                // Size of the inode actually opened, not of the earlier
                // `lstat`: `ExactReader` keeps the data consistent with it.
                let size = u64::try_from(fst.st_size).unwrap_or(0);
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(size);
                let reader =
                    ExactReader { inner: BufReader::with_capacity(IO_BUFFER_SIZE, File::from(fd)), remaining: size };
                self.builder.append_data(&mut header, path, reader).map_err(FsError::from_io)?;
                Ok(false)
            }
            FileType::Symlink => {
                // The target is stored verbatim, wherever it points.
                let target = match rfs::readlinkat(dir, name, Vec::new()) {
                    Ok(target) => target,
                    Err(Errno::NOENT | Errno::INVAL) => return Ok(false),
                    Err(err) => return Err(err.into()),
                };
                header.set_entry_type(tar::EntryType::Symlink);
                self.builder
                    .append_link(&mut header, path, OsStr::from_bytes(target.as_bytes()))
                    .map_err(FsError::from_io)?;
                Ok(false)
            }
            // Sockets, FIFOs and devices are never archived.
            _ => Ok(false),
        }
    }
}

/// Compiles newline separated gitignore patterns. Invalid lines are logged and
/// skipped; `None` when there is no pattern or the set fails to build.
fn build_ignore(patterns: &str) -> Option<Gitignore> {
    if patterns.trim().is_empty() {
        return None;
    }
    let mut builder = GitignoreBuilder::new(".");
    for line in patterns.lines() {
        if let Err(err) = builder.add_line(None, line) {
            tracing::warn!(pattern = line, error = %err, "ignoring invalid archive ignore pattern");
        }
    }
    builder.build().ok()
}

/// Reads exactly `remaining` bytes: if the file shrinks while being archived
/// the entry is padded with zeros, if it grows the extra bytes are ignored,
/// so the tar stream always matches the header.
struct ExactReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for ExactReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max = usize::try_from(self.remaining).map_or(buf.len(), |r| r.min(buf.len()));
        let mut n = self.inner.read(&mut buf[..max])?;
        if n == 0 {
            buf[..max].fill(0);
            n = max;
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Limits the write throughput (bytes per second, `0` = unlimited).
///
/// The limit applies to the average rate since creation: after each write the
/// thread sleeps until `written / limit` seconds have elapsed. Time spent
/// waiting on the input (slow disk, compression) is therefore credited, and
/// later writes may burst to catch up. Sleeps block the calling thread, so it
/// must only be used from blocking contexts.
struct Throttle<W> {
    inner: W,
    limit: u64,
    start: Instant,
    /// Bytes written since `start` (only tracked when limited).
    written: u64,
}

impl<W> Throttle<W> {
    fn new(inner: W, limit: u64) -> Self {
        Self { inner, limit, start: Instant::now(), written: 0 }
    }
}

impl<W: Write> Write for Throttle<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if self.limit > 0 {
            self.written += n as u64;
            if let Ok(due) = Duration::try_from_secs_f64(self.written as f64 / self.limit as f64)
                && let Some(wait) = due.checked_sub(self.start.elapsed())
            {
                std::thread::sleep(wait);
            }
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// File writer enforcing the server quota: each write is checked against the
/// cached usage before it happens and the bytes actually written are added
/// to it. A quota error is tunnelled through `io::Error` (see
/// [`FsError::into_io`]) and recovered by [`FsError::from_io`].
struct QuotaWriter<'a> {
    inner: &'a Inner,
    file: File,
}

impl Write for QuotaWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.has_space_for(to_i64(buf.len() as u64)).map_err(FsError::into_io)?;
        let n = self.file.write(buf)?;
        self.inner.add_usage(to_i64(n as u64));
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

// ---------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------

/// Container or compression format of an archive given to `decompress`.
/// Compressed formats may wrap a tarball or a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Zip,
    Tar,
    Gzip,
    Bzip2,
    Xz,
    Lzip,
    Zstd,
    Unknown,
}

/// Detects the archive format from its magic bytes (extension fallback for
/// old tar archives only). RAR and 7z are reported as unknown.
fn detect_format(head: &[u8], name: &str) -> Format {
    const MAGICS: &[(&[u8], Format)] = &[
        (b"PK\x03\x04", Format::Zip),
        (b"PK\x05\x06", Format::Zip),
        (b"PK\x07\x08", Format::Zip),
        (&[0x1f, 0x8b], Format::Gzip),
        (b"BZh", Format::Bzip2),
        (&[0xfd, b'7', b'z', b'X', b'Z', 0x00], Format::Xz),
        (&[0x28, 0xb5, 0x2f, 0xfd], Format::Zstd),
        (b"LZIP", Format::Lzip),
    ];
    if let Some((_, format)) = MAGICS.iter().find(|(magic, _)| head.starts_with(magic)) {
        return *format;
    }
    if is_tar_header(head) || name.to_ascii_lowercase().ends_with(".tar") {
        return Format::Tar;
    }
    Format::Unknown
}

/// Returns whether `block` starts with a tar header (POSIX magic or a valid
/// pre-POSIX header checksum).
fn is_tar_header(block: &[u8]) -> bool {
    if block.len() < 512 || block[0] == 0 {
        return false;
    }
    if &block[257..262] == b"ustar" {
        return true;
    }
    // The checksum (bytes 148..156) is the unsigned sum of the header with the
    // checksum field itself counted as spaces.
    let Some(stored) = parse_octal(&block[148..156]) else { return false };
    let sum: u64 = block[..512]
        .iter()
        .enumerate()
        .map(|(i, &b)| if (148..156).contains(&i) { u64::from(b' ') } else { u64::from(b) })
        .sum();
    stored == sum
}

/// Parses a NUL or space padded octal header field.
fn parse_octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?.trim_matches(|c: char| c == '\0' || c == ' ');
    if text.is_empty() {
        return None;
    }
    u64::from_str_radix(text, 8).ok()
}

/// Whether `name` has a compressed tarball extension. Used together with the
/// header check to decide whether a decompressed stream holds a tarball or a
/// single file.
fn is_tarball_name(name: &str) -> bool {
    const EXTENSIONS: &[&str] = &[
        ".tar.gz",
        ".tgz",
        ".tar.bz2",
        ".tbz2",
        ".tbz",
        ".tar.xz",
        ".txz",
        ".tar.zst",
        ".tar.zstd",
        ".tzst",
        ".tar.lz",
        ".tlz",
    ];
    let lower = name.to_ascii_lowercase();
    EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

/// Output name of a single compressed file (`log.txt.gz` -> `log.txt`). When
/// no known extension can be stripped, `.out` is appended instead so the
/// output never replaces the archive itself.
fn single_file_name(name: &str) -> String {
    const EXTENSIONS: &[&str] = &[".gz", ".gzip", ".bz2", ".bz", ".xz", ".zst", ".zstd", ".lz"];
    let lower = name.to_ascii_lowercase();
    for ext in EXTENSIONS {
        // `to_ascii_lowercase` keeps byte offsets, and the suffix is ASCII.
        if lower.ends_with(ext) && name.len() > ext.len() {
            return name[..name.len() - ext.len()].to_owned();
        }
    }
    format!("{name}.out")
}

/// Extracts a decompressed stream: a tarball, or a single compressed file.
fn extract_stream<R: Read>(ex: &mut Extractor<'_>, mut reader: R, name: &str) -> Result<()> {
    let mut head = vec![0u8; 512];
    let len = read_full(&mut reader, &mut head).map_err(FsError::from_io)?;
    head.truncate(len);
    let tarball = is_tar_header(&head) || is_tarball_name(name);
    // Put the sniffed bytes back in front of the rest of the stream.
    let mut stream = Cursor::new(head).chain(reader);
    if tarball {
        return extract_tar(ex, stream);
    }
    ex.file(&single_file_name(name), 0o644, None, &mut stream)
}

fn extract_tar<R: Read>(ex: &mut Extractor<'_>, reader: R) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries().map_err(FsError::from_io)? {
        let mut entry = entry.map_err(FsError::from_io)?;
        let Some(rel) = ex.target(&entry.path_bytes()) else {
            tracing::debug!("skipping archive entry with an unsafe path");
            continue;
        };
        let header = entry.header();
        let mode = header.mode().unwrap_or(0o644);
        let mtime = header.mtime().ok().and_then(|t| i64::try_from(t).ok());
        let kind = header.entry_type();
        let res = match kind {
            // The `tar` crate expands sparse entries (holes read as zeros).
            tar::EntryType::Regular | tar::EntryType::Continuous | tar::EntryType::GNUSparse => {
                ex.file(&rel, mode, mtime, &mut entry)
            }
            tar::EntryType::Directory => ex.dir(&rel, mode),
            tar::EntryType::Symlink => match entry.link_name_bytes() {
                Some(target) => ex.symlink(&rel, &target),
                None => Ok(()),
            },
            // Hard link targets are archive paths, confined to the extraction
            // directory like entry names.
            tar::EntryType::Link => match entry.link_name_bytes().and_then(|target| ex.target(&target)) {
                Some(target) => ex.hardlink(&rel, &target),
                None => Ok(()),
            },
            // Devices, FIFOs, metadata entries...
            _ => Ok(()),
        };
        ex.settle(&rel, res)?;
    }
    Ok(())
}

fn extract_zip<R: Read + Seek>(ex: &mut Extractor<'_>, reader: R) -> Result<()> {
    let mut zip = zip::ZipArchive::new(reader).map_err(zip_error)?;
    // Fail fast from the sizes declared in the central directory. They can
    // lie, so the quota is still enforced on the real data while writing.
    if ex.inner.disk_limit.load(std::sync::atomic::Ordering::Relaxed) > 0 {
        let mut total = 0u64;
        for i in 0..zip.len() {
            total = total.saturating_add(zip.by_index_raw(i).map_err(zip_error)?.size());
        }
        ex.inner.has_space_for(to_i64(total))?;
    }
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(zip_error)?;
        let name = match entry.name() {
            Ok(name) => name.into_owned(),
            Err(_) => String::from_utf8_lossy(entry.name_raw()).into_owned(),
        };
        let Some(rel) = ex.target(name.as_bytes()) else {
            tracing::debug!("skipping archive entry with an unsafe path");
            continue;
        };
        let mode = entry.unix_mode();
        let res = if entry.is_dir() {
            ex.dir(&rel, mode.unwrap_or(0o755))
        } else if entry.is_symlink() {
            // Zip stores the link target as the entry content.
            let mut target = Vec::new();
            match (&mut entry).take(MAX_LINK_TARGET).read_to_end(&mut target) {
                Ok(_) => ex.symlink(&rel, &target),
                Err(err) => Err(FsError::from_io(err)),
            }
        } else {
            let mtime = entry
                .last_modified()
                .and_then(|dt| chrono::NaiveDateTime::try_from(dt).ok())
                .map(|dt| dt.and_utc().timestamp());
            ex.file(&rel, mode.unwrap_or(0o644), mtime, &mut entry)
        };
        ex.settle(&rel, res)?;
    }
    Ok(())
}

fn zip_error(err: zip::result::ZipError) -> FsError {
    match err {
        zip::result::ZipError::Io(err) => FsError::from_io(err),
        other => FsError::BadRequest(format!("unsupported or invalid zip archive: {other}")),
    }
}

/// Path of an archive entry relative to the extraction directory, or `None`
/// when the entry name is unsafe (climbs above the extraction directory, NUL
/// byte) or empty.
///
/// This is the zip-slip defence: absolute names are made relative to the
/// extraction directory and `..` may not climb above it. Invalid UTF-8 is
/// replaced lossily, so such names do not round-trip exactly.
fn entry_path(raw: &[u8]) -> Option<String> {
    let name = String::from_utf8_lossy(raw);
    if name.contains('\0') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in name.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            comp => parts.push(comp),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

/// Writes archive entries inside the sandbox. Entry paths (`rel`) are
/// relative to the extraction directory.
struct Extractor<'a> {
    inner: &'a Inner,
    /// Extraction directory; nothing below it is reached through a symlink.
    base: OwnedFd,
    /// Real server path of `base`, only computed when `guard` is active.
    base_real: String,
    owner: Owner,
    /// Inactive for trusted restores (backups, transfers).
    guard: Guard,
    /// Copy buffer reused for every file.
    buf: Vec<u8>,
    /// Last parent directory used (archives list files directory by
    /// directory, this saves most path resolutions).
    parent: Option<(String, OwnedFd)>,
}

impl<'a> Extractor<'a> {
    /// `base` is the extraction directory, opened by resolving `dir` beneath
    /// `root`.
    fn new(inner: &'a Inner, root: &Root, dir: &str, base: OwnedFd, guard: Guard) -> Result<Self> {
        let base_real = if guard.is_active() { root.real_path(dir, base.as_fd())? } else { String::new() };
        Ok(Self {
            inner,
            base,
            base_real,
            owner: Owner::from_config(),
            guard,
            buf: vec![0; IO_BUFFER_SIZE],
            parent: None,
        })
    }

    /// See [`entry_path`].
    fn target(&self, raw: &[u8]) -> Option<String> {
        entry_path(raw)
    }

    /// Denylist check on an entry. No symlink is followed below `base`, so
    /// the entry's real path is `base_real` followed by its name.
    fn check_denied(&self, rel: &str) -> Result<()> {
        if !self.guard.is_active() {
            return Ok(());
        }
        self.guard.check(&join(&self.base_real, rel))
    }

    /// Opens the directory `rel`, creating what is missing, without following
    /// symlinks. Every directory created is checked against the denylist.
    fn mkdir(&self, rel: &str) -> Result<OwnedFd> {
        let may_create = |sub: &str| self.check_denied(sub);
        open_dir_nofollow(self.base.as_fd(), rel, Some((self.owner, &may_create)))
    }

    /// Makes sure the parent directory of `rel` exists and is cached in
    /// `self.parent`. Returns the final component.
    fn prepare_parent<'r>(&mut self, rel: &'r str) -> Result<&'r str> {
        let (parent, name) = split_parent(rel);
        if !matches!(&self.parent, Some((cached, _)) if cached == parent) {
            self.parent = None;
            let fd = self.mkdir(parent)?;
            self.parent = Some((parent.to_owned(), fd));
        }
        Ok(name)
    }

    /// Classifies per-entry errors: unsafe or conflicting entries are skipped,
    /// quota and I/O errors abort the extraction.
    fn settle(&self, rel: &str, res: Result<()>) -> Result<()> {
        match res {
            Ok(()) => Ok(()),
            Err(err @ (FsError::DiskSpace | FsError::Io(_))) => Err(err),
            Err(err) => {
                tracing::debug!(entry = rel, error = %err, "skipping archive entry");
                Ok(())
            }
        }
    }

    /// Writes a regular file entry. An existing file is unlinked and a new
    /// inode created, so hard links to the old file keep their content. If
    /// the copy fails, the partial file is removed and its bytes given back.
    fn file(&mut self, rel: &str, mode: u32, mtime: Option<i64>, data: &mut dyn Read) -> Result<()> {
        self.check_denied(rel)?;
        let name = self.prepare_parent(rel)?;
        let Some((_, dir)) = &self.parent else { return Err(FsError::NotFound) };
        let dir = dir.as_fd();
        let mut file = File::from(create_replacing(self.inner, dir, name)?);
        let mut written = 0u64;
        if let Err(err) = copy_with_quota(self.inner, data, &mut file, &mut self.buf, &mut written) {
            drop(file);
            let _ = rfs::unlinkat(dir, name, AtFlags::empty());
            self.inner.add_usage(-to_i64(written));
            return Err(err);
        }
        // Never restore setuid/setgid/sticky bits from an archive.
        rfs::fchmod(&file, Mode::from_raw_mode(mode & 0o777))?;
        // Best effort; the access time is set to the archived mtime too.
        if let Some(secs) = mtime {
            let ts = Timespec { tv_sec: secs, tv_nsec: 0 };
            let _ = rfs::futimens(&file, &Timestamps { last_access: ts, last_modification: ts });
        }
        self.owner.apply_fd(file.as_fd());
        Ok(())
    }

    /// Creates a directory entry. The archived mode is also applied when the
    /// directory already exists (never to the target of a symlink).
    fn dir(&mut self, rel: &str, mode: u32) -> Result<()> {
        self.check_denied(rel)?;
        let fd = self.mkdir(rel)?;
        // Keep directories usable by their owner.
        rfs::fchmod(&fd, Mode::from_raw_mode((mode & 0o777) | 0o700))?;
        Ok(())
    }

    /// Creates a symlink entry, replacing an existing non-directory entry.
    ///
    /// The target is stored verbatim, even when absolute or climbing with
    /// `..`: every later access by the daemon is resolved beneath the root, so
    /// an escaping link is unusable through the API, and inside the container
    /// it resolves within the container's own filesystem. The link's length
    /// counts as used space, like in the usage walk.
    fn symlink(&mut self, rel: &str, target: &[u8]) -> Result<()> {
        self.check_denied(rel)?;
        if target.is_empty() || target.contains(&0) {
            return Err(FsError::BadRequest("invalid symlink target".into()));
        }
        let name = self.prepare_parent(rel)?;
        let Some((_, dir)) = &self.parent else { return Err(FsError::NotFound) };
        let dir = dir.as_fd();
        for _ in 0..4 {
            match rfs::symlinkat(target, dir, name) {
                Ok(()) => {
                    self.inner.add_usage(to_i64(target.len() as u64));
                    self.owner.apply_entry(dir, &cstring(name)?)?;
                    return Ok(());
                }
                Err(Errno::EXIST) => remove_non_dir(self.inner, dir, name)?,
                Err(err) => return Err(err.into()),
            }
        }
        Err(FsError::Exists)
    }

    /// Creates a hard link entry to `target` (an entry path, confined to the
    /// extraction directory like entry names). Best effort: a missing target
    /// or a link the kernel refuses is logged and skipped. No usage is added,
    /// the data is shared; the next usage walk counts the new name.
    ///
    /// The target is checked against the denylist like the link name: the new
    /// name shares the target's inode, so writing to it would modify a denied
    /// target.
    fn hardlink(&mut self, rel: &str, target: &str) -> Result<()> {
        self.check_denied(rel)?;
        self.check_denied(target)?;
        if rel == target {
            return Ok(());
        }
        // The target's directory is opened without following symlinks, like
        // entry parents, so that `target` is exactly the entry checked above.
        // `linkat` without `AT_SYMLINK_FOLLOW`: a symlink target is linked
        // itself, never followed.
        let (src_parent, src_name) = split_parent(target);
        let src_dir = open_dir_nofollow(self.base.as_fd(), src_parent, None)?;
        let name = self.prepare_parent(rel)?;
        let Some((_, dir)) = &self.parent else { return Err(FsError::NotFound) };
        let dir = dir.as_fd();
        for _ in 0..4 {
            match rfs::linkat(&src_dir, src_name, dir, name, AtFlags::empty()) {
                Ok(()) => return Ok(()),
                Err(Errno::EXIST) => remove_non_dir(self.inner, dir, name)?,
                Err(err) => {
                    tracing::debug!(entry = rel, error = %err, "unable to create hard link");
                    return Ok(());
                }
            }
        }
        Err(FsError::Exists)
    }
}

/// Creates a fresh regular file, replacing an existing non-directory entry
/// (never opening or following it).
fn create_replacing(inner: &Inner, dir: BorrowedFd<'_>, name: &str) -> Result<OwnedFd> {
    // Bounded retries: something (the running server) may keep recreating
    // the entry between the unlink and the create.
    for _ in 0..4 {
        match create_new(dir, name, OFlags::WRONLY, 0o644) {
            Err(FsError::Exists) => remove_non_dir(inner, dir, name)?,
            other => return other,
        }
    }
    Err(FsError::Exists)
}

/// Unlinks the entry `name` unless it is a directory ([`FsError::IsDirectory`],
/// which makes the archive entry skipped), and subtracts its size from the
/// cached usage. A missing entry is not an error.
fn remove_non_dir(inner: &Inner, dir: BorrowedFd<'_>, name: &str) -> Result<()> {
    let st = match stat_at(dir, name, false) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    if st.kind() == FileType::Directory {
        return Err(FsError::IsDirectory);
    }
    match rfs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) => {}
        Err(Errno::NOENT) => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    if matches!(st.kind(), FileType::RegularFile | FileType::Symlink) {
        inner.add_usage(-to_i64(st.size));
    }
    Ok(())
}

/// Copies `src` to `dst`, checking the quota before each chunk and adding
/// each chunk to the cached usage once written. `written` is updated as it
/// goes so the caller can give the bytes back if the copy fails midway.
fn copy_with_quota(inner: &Inner, src: &mut dyn Read, dst: &mut File, buf: &mut [u8], written: &mut u64) -> Result<()> {
    loop {
        let n = match src.read(buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(FsError::from_io(err)),
        };
        let len = to_i64(n as u64);
        inner.has_space_for(len)?;
        dst.write_all(&buf[..n]).map_err(FsError::from_io)?;
        inner.add_usage(len);
        *written += n as u64;
    }
}

/// Reads until `buf` is full or the end of the input; returns the number of
/// bytes read (smaller than `buf` only at the end of the input).
fn read_full<R: Read + ?Sized>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut len = 0;
    while len < buf.len() {
        match reader.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(len)
}

/// Streaming zstd decoder supporting multiple (and skippable) frames, so that
/// concatenated `.zst` files (as produced by `zstd -c a b`) decode fully.
/// Decodes one block at a time, which bounds memory to the frame window.
struct ZstdReader<R: BufRead> {
    src: R,
    decoder: ruzstd::decoding::FrameDecoder,
}

impl<R: BufRead> ZstdReader<R> {
    fn new(src: R) -> io::Result<Self> {
        let mut reader = Self { src, decoder: ruzstd::decoding::FrameDecoder::new() };
        if !reader.next_frame()? {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty zstd stream"));
        }
        Ok(reader)
    }

    /// Starts the next frame. Returns `false` at the end of the input.
    fn next_frame(&mut self) -> io::Result<bool> {
        use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
        loop {
            if self.src.fill_buf()?.is_empty() {
                return Ok(false);
            }
            match self.decoder.reset(&mut self.src) {
                Ok(()) => return Ok(true),
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame { length, .. })) => {
                    let length = u64::from(length);
                    if io::copy(&mut (&mut self.src).take(length), &mut io::sink())? < length {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                }
                Err(err) => return Err(io::Error::new(io::ErrorKind::InvalidData, err)),
            }
        }
    }
}

impl<R: BufRead> Read for ZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.decoder.can_collect() > 0 {
                return self.decoder.read(buf);
            }
            if !self.decoder.is_finished() {
                self.decoder
                    .decode_blocks(&mut self.src, ruzstd::decoding::BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                continue;
            }
            if !self.next_frame()? {
                return Ok(0);
            }
        }
    }
}
