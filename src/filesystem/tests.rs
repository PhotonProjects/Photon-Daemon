//! Tests of the filesystem module. They only need a writable temporary
//! directory (no root privileges): ownership changes are skipped with EPERM.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

struct Env {
    tmp: tempfile::TempDir,
    root: PathBuf,
    outside: PathBuf,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let outside = tmp.path().join("outside");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("passwd"), "secret").unwrap();
    fs::set_permissions(outside.join("passwd"), fs::Permissions::from_mode(0o640)).unwrap();
    Env { tmp, root, outside }
}

impl Env {
    fn fs(&self, userspace: bool) -> Filesystem {
        self.fs_with(userspace, 0, &[])
    }

    fn fs_with(&self, userspace: bool, limit: i64, denylist: &[&str]) -> Filesystem {
        let denylist: Vec<String> = denylist.iter().map(|s| s.to_string()).collect();
        let fs = Filesystem::new(self.root.clone(), limit, &denylist);
        if userspace {
            fs.force_userspace_resolver();
        }
        fs
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn write(&self, rel: &str, content: impl AsRef<[u8]>) {
        let path = self.path(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.path(rel)).unwrap()
    }

    fn exists(&self, rel: &str) -> bool {
        fs::symlink_metadata(self.path(rel)).is_ok()
    }

    /// The directory outside of the root must never be modified.
    fn assert_outside_untouched(&self) {
        assert_eq!(fs::read_to_string(self.outside.join("passwd")).unwrap(), "secret");
        let mode = fs::metadata(self.outside.join("passwd")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640, "outside file mode changed");
        let mut names: Vec<_> = fs::read_dir(&self.outside).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, vec![std::ffi::OsString::from("passwd")], "outside directory modified");
        for name in ["evil.txt", "evil2.txt", "zip_evil.txt"] {
            assert!(!self.tmp.path().join(name).exists(), "{name} escaped");
        }
    }
}

/// Runs an async test body with both the `openat2` and the userspace resolver.
macro_rules! both_resolvers {
    ($name:ident) => {
        mod $name {
            #[tokio::test]
            async fn openat2() {
                super::$name(false).await;
            }

            #[tokio::test]
            async fn userspace() {
                super::$name(true).await;
            }
        }
    };
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn bz2(data: &[u8]) -> Vec<u8> {
    let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

// The lzma-rust2 encoders are not enabled in this build: xz and lzip test
// data are pre-compressed fixtures (`*_TAR` contain `reference_tar()`).
const XZ_TAR: &str = concat!(
    "fd377a585a000004e6d6b4460200210110000000a8708e86e011ff00a55d00321a4aa414d401c96aae724278d84201aa",
    "e2801658004491c804468324cbc6054c39bfcdcaeca8d4ea44d369ceaad224cd5cac5686fcb589a2894a280bb112c0b7",
    "a2c5f9ea145a39ecb93b8dace8b0bce6a8b24d9e612050836d6e93aa1e60150ff5e50e6317fe68dae089d5bb9b027275",
    "43f4888e105ad3b314b63b5c07a2cde53407cb659b51db339c5f682b9daac81bc8d9a3ca6308896518b0f4f44fda0d1b",
    "3a85d00000000000d7522b34f1c480f50001c101802400007b689cf6b1c467fb020000000004595a"
);
const LZ_TAR: &str = concat!(
    "4c5a4950011400321a4aa414d401c96aae778585f570a222358eab40627ca6efdfed96b749886a22586aa74f426a2f04",
    "5b5e263d35612a7338d329d3a68d5d072704f2178b45dc88e0b4b82a95675b2f9581b4a2f3b579e7770821ecdd618a71",
    "1847d84b7da6c7959527e1e53e84e74c590cb9d28859227ad1b3d4fbdbf88469a3db2c9837fb39d985a668dc4682200e",
    "c732d0e7b2881b31934cc767669c122828a831f6a9a5f06a209d070012000000000000bb00000000000000"
);
/// xz of `xz content`.
const XZ_SINGLE: &str = "fd377a585a000004e6d6b4460200210110000000a8708e86010009787a20636f6e74656e74000000448dfa92290b574d0001220a151ae1671fb6f37d010000000004595a";
/// lzip of `lzip content`.
const LZ_SINGLE: &str =
    "4c5a4950011400361e8956b0dbc0ec84d604f2914deedeffffa2ee00007f8c8e0d0c000000000000003100000000000000";

fn unhex(data: &str) -> Vec<u8> {
    hex::decode(data).unwrap()
}

fn zst(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}

const MTIME: u64 = 1_600_000_000;

fn tar_file(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8], mode: u32) {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(data.len() as u64);
    header.set_mode(mode);
    header.set_mtime(MTIME);
    builder.append_data(&mut header, path, data).unwrap();
}

fn tar_dir(builder: &mut tar::Builder<Vec<u8>>, path: &str) {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o755);
    builder.append_data(&mut header, path, std::io::empty()).unwrap();
}

fn tar_symlink(builder: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    header.set_mode(0o777);
    builder.append_link(&mut header, path, target).unwrap();
}

/// Appends an entry with an arbitrary (possibly malicious) raw name.
fn tar_raw(
    builder: &mut tar::Builder<Vec<u8>>,
    name: &str,
    kind: tar::EntryType,
    data: &[u8],
    link: Option<&str>,
    mode: u32,
) {
    let mut header = tar::Header::new_old();
    {
        let old = header.as_old_mut();
        old.name[..name.len()].copy_from_slice(name.as_bytes());
        if let Some(link) = link {
            old.linkname[..link.len()].copy_from_slice(link.as_bytes());
        }
    }
    header.set_entry_type(kind);
    header.set_size(data.len() as u64);
    header.set_mode(mode);
    header.set_mtime(MTIME);
    header.set_cksum();
    builder.append(&header, data).unwrap();
}

/// Reference tree used by the round-trip tests.
fn reference_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    tar_dir(&mut builder, "dir");
    tar_file(&mut builder, "a.txt", b"alpha", 0o644);
    tar_file(&mut builder, "dir/b.sh", b"beta", 0o755);
    tar_dir(&mut builder, "dir/empty");
    tar_symlink(&mut builder, "link", "a.txt");
    builder.into_inner().unwrap()
}

fn reference_zip() -> Vec<u8> {
    use zip::write::SimpleFileOptions;
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default();
    writer.add_directory("dir/", opts.unix_permissions(0o755)).unwrap();
    writer.start_file("a.txt", opts.unix_permissions(0o644)).unwrap();
    writer.write_all(b"alpha").unwrap();
    writer.start_file("dir/b.sh", opts.unix_permissions(0o755)).unwrap();
    writer.write_all(b"beta").unwrap();
    writer.add_directory("dir/empty/", opts).unwrap();
    writer.add_symlink("link", "a.txt", opts).unwrap();
    writer.finish().unwrap().into_inner()
}

fn assert_reference_tree(base: &Path, check_mtime: bool) {
    assert_eq!(fs::read_to_string(base.join("a.txt")).unwrap(), "alpha");
    assert_eq!(fs::read_to_string(base.join("dir/b.sh")).unwrap(), "beta");
    assert_eq!(mode_of(&base.join("dir/b.sh")), 0o755);
    assert_eq!(mode_of(&base.join("a.txt")), 0o644);
    assert!(fs::metadata(base.join("dir/empty")).unwrap().is_dir());
    let link = base.join("link");
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from("a.txt"));
    if check_mtime {
        assert_eq!(fs::metadata(base.join("a.txt")).unwrap().mtime(), MTIME as i64);
    }
}

fn mkfifo(path: &Path) {
    rustix::fs::mknodat(rustix::fs::CWD, path, rustix::fs::FileType::Fifo, rustix::fs::Mode::from_raw_mode(0o644), 0)
        .unwrap();
}

// ---------------------------------------------------------------------------
// Path normalisation
// ---------------------------------------------------------------------------

#[test]
fn clean_path_cases() {
    let fs = Filesystem::new(PathBuf::from("/nonexistent"), 0, &[]);
    let ok = |input: &str, expected: &str| assert_eq!(fs.clean_path(input).unwrap(), expected, "{input}");
    ok("", "");
    ok("/", "");
    ok("//", "");
    ok(".", "");
    ok("a", "a");
    ok("/a/b/../c", "a/c");
    ok("a/./b//c/", "a/b/c");
    ok("a/..", "");
    ok("a/b/../../c", "c");
    ok("...", "...");
    ok("a/..b/.c", "a/..b/.c");
    ok("/home/container/file", "home/container/file");
    for bad in ["..", "/..", "/../a", "a/../..", "a/b/../../../etc", "../../etc/passwd"] {
        assert!(matches!(fs.clean_path(bad), Err(FsError::PathResolution)), "{bad}");
    }
    assert!(matches!(fs.clean_path("a\0b"), Err(FsError::BadRequest(_))));
}

#[test]
fn errno_mapping() {
    use rustix::io::Errno;
    assert!(matches!(FsError::from(Errno::NOENT), FsError::NotFound));
    assert!(matches!(FsError::from(Errno::EXIST), FsError::Exists));
    assert!(matches!(FsError::from(Errno::XDEV), FsError::PathResolution));
    assert!(matches!(FsError::from(Errno::LOOP), FsError::PathResolution));
    assert!(matches!(FsError::from(Errno::ISDIR), FsError::IsDirectory));
    assert!(matches!(FsError::from(Errno::NOTDIR), FsError::NotDirectory));
    assert!(matches!(FsError::from(Errno::ACCESS), FsError::Io(_)));
    // FsErrors tunnelled through io::Error come back intact.
    assert!(matches!(FsError::from_io(FsError::DiskSpace.into_io()), FsError::DiskSpace));
}

// ---------------------------------------------------------------------------
// Sandbox
// ---------------------------------------------------------------------------

async fn symlink_escapes(userspace: bool) {
    let env = env();
    let fs = env.fs(userspace);
    let outside = env.outside.clone();
    env.write("file.txt", "hello");
    fs::create_dir(env.path("sub")).unwrap();
    symlink(&outside, env.path("abs_dir")).unwrap();
    symlink("../outside", env.path("rel_dir")).unwrap();
    symlink("../../../../../../../../../../etc", env.path("deep")).unwrap();
    symlink("sub/../..", env.path("tricky_dir")).unwrap();
    symlink(outside.join("passwd"), env.path("abs_file")).unwrap();
    symlink("../outside/passwd", env.path("rel_file")).unwrap();
    symlink("sub/../../outside/passwd", env.path("tricky_file")).unwrap();
    symlink("/etc/passwd", env.path("etc_passwd")).unwrap();
    symlink("loop_b", env.path("loop_a")).unwrap();
    symlink("loop_a", env.path("loop_b")).unwrap();

    let read = OpenOptions { read: true, ..Default::default() };
    let create = OpenOptions { write: true, create: true, ..Default::default() };
    for link in ["abs_dir", "rel_dir", "deep", "tricky_dir"] {
        let inner = format!("{link}/passwd");
        assert!(matches!(fs.stat(&inner).await, Err(FsError::PathResolution)), "{inner}");
        assert!(matches!(fs.open_read(&inner).await, Err(FsError::PathResolution)), "{inner}");
        assert!(matches!(fs.list_directory(link).await, Err(FsError::PathResolution)), "{link}");
        assert!(fs.write_file(&format!("{link}/new.txt"), &b"x"[..]).await.is_err());
        assert!(fs.write_file(&inner, &b"pwned"[..]).await.is_err());
        assert!(fs.write_file(&format!("{link}/deeper/new.txt"), &b"x"[..]).await.is_err());
        assert!(fs.create_directory("evil", link).await.is_err());
        assert!(fs.delete(&inner).await.is_err());
        assert!(fs.chmod(&inner, 0o777).await.is_err());
        assert!(fs.rename(&inner, "stolen").await.is_err());
        assert!(fs.rename("file.txt", &format!("{link}/moved.txt")).await.is_err());
        assert!(fs.copy(&inner).await.is_err());
        assert!(fs.chown_recursive(&inner).await.is_err());
        assert!(fs.metadata(&inner, true).is_err());
        assert!(fs.metadata(&inner, false).is_err());
        assert!(fs.read_dir_raw(link).is_err());
        assert!(fs.read_link(&inner).is_err());
        assert!(fs.open(&inner, read).is_err());
        assert!(fs.open(&format!("{link}/created"), create).is_err());
        assert!(fs.symlink("file.txt", &format!("{link}/l")).is_err());
        assert!(fs.decompress(link, "passwd").await.is_err());
        assert!(fs.compress(link, &["passwd".to_owned()]).await.is_err());
    }
    for link in ["abs_file", "rel_file", "tricky_file", "etc_passwd"] {
        assert!(matches!(fs.open_read(link).await, Err(FsError::PathResolution)), "{link}");
        assert!(fs.write_file(link, &b"pwned"[..]).await.is_err(), "{link}");
        assert!(fs.copy(link).await.is_err(), "{link}");
        assert!(fs.open(link, read).is_err());
        assert!(fs.open(link, OpenOptions { write: true, truncate: true, ..Default::default() }).is_err());
        assert!(fs.decompress("", link).await.is_err());
        // chmod acts on the link itself (no-op), never on its target.
        fs.chmod(link, 0o777).await.unwrap();
        let st = fs.stat(link).await.unwrap();
        assert!(st.symlink && !st.file && !st.directory, "{link}");
        assert_eq!(st.mime, "inode/symlink");
        assert!(fs.metadata(link, false).unwrap().file_type().is_symlink());
        assert!(fs.metadata(link, true).is_err());
    }
    // Loops.
    assert!(matches!(fs.open_read("loop_a").await, Err(FsError::PathResolution)));
    assert!(fs.stat("loop_a/x").await.is_err());
    assert!(fs.write_file("loop_a", &b"x"[..]).await.is_err());
    assert!(fs.list_directory("loop_b").await.is_err());

    // Listing the root works and does not follow escaping links.
    let list = fs.list_directory("/").await.unwrap();
    for name in ["abs_dir", "rel_dir", "abs_file", "loop_a"] {
        let st = list.iter().find(|s| s.name == name).unwrap();
        assert!(st.symlink && !st.directory && !st.file, "{name}");
    }
    assert_eq!(fs.read_dir_raw("/").unwrap().len(), list.len());

    // Symlinks created through the API must stay inside the root.
    assert!(matches!(fs.symlink("../../etc", "x"), Err(FsError::PathResolution)));
    assert!(matches!(fs.symlink("/../etc", "x"), Err(FsError::PathResolution)));
    assert!(!env.exists("x"));

    // Deleting a directory containing escaping links removes the links only.
    fs::create_dir(env.path("holder")).unwrap();
    symlink(&outside, env.path("holder/escape")).unwrap();
    symlink(outside.join("passwd"), env.path("holder/escape_file")).unwrap();
    fs.chown_recursive("/").await.unwrap();
    fs.chmod("holder/escape", 0o777).await.unwrap();
    fs.delete("holder").await.unwrap();
    assert!(!env.exists("holder"));

    // Rename and delete act on the links themselves.
    fs.rename("rel_dir", "moved_link").await.unwrap();
    assert!(fs::symlink_metadata(env.path("moved_link")).unwrap().file_type().is_symlink());
    for link in ["moved_link", "abs_dir", "abs_file", "rel_file", "deep", "loop_a"] {
        fs.delete(link).await.unwrap();
        assert!(!env.exists(link), "{link}");
    }
    assert_eq!(env.read("file.txt"), "hello");
    env.assert_outside_untouched();
}
both_resolvers!(symlink_escapes);

async fn symlinks_inside_root(userspace: bool) {
    let env = env();
    let fs = env.fs(userspace);
    env.write("data/file.txt", "hello");
    fs::create_dir_all(env.path("a/b")).unwrap();
    symlink("data", env.path("data_link")).unwrap();
    symlink("../../data/file.txt", env.path("a/b/up")).unwrap();
    symlink("../a/b/up", env.path("data/chain")).unwrap();

    let (mut file, stat) = fs.open_read("data_link/file.txt").await.unwrap();
    let mut content = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut file, &mut content).await.unwrap();
    assert_eq!(content, "hello");
    assert_eq!(stat.size, 5);

    // Chained relative links resolve inside the root; the stat of the read
    // file describes the target (size of the content, not of the link).
    let (_, stat) = fs.open_read("data/chain").await.unwrap();
    assert_eq!(stat.size, 5);
    assert!(stat.file);

    let st = fs.stat("a/b/up").await.unwrap();
    assert!(st.symlink && st.file && !st.directory);
    let st = fs.stat("data_link").await.unwrap();
    assert!(st.symlink && st.directory);

    // Writing through a link pointing inside the root is allowed.
    fs.write_file("a/b/up", &b"updated"[..]).await.unwrap();
    assert_eq!(env.read("data/file.txt"), "updated");
    assert!(fs::symlink_metadata(env.path("a/b/up")).unwrap().file_type().is_symlink());
    fs.write_file("data_link/new/deep.txt", &b"x"[..]).await.unwrap();
    assert_eq!(env.read("data/new/deep.txt"), "x");

    let names: Vec<_> = fs.list_directory("data_link").await.unwrap().into_iter().map(|s| s.name).collect();
    assert_eq!(names, vec!["new", "chain", "file.txt"]);

    // Links created through the API are stored relative.
    fs.symlink("/data/file.txt", "a/b/api_link").unwrap();
    assert_eq!(fs.read_link("a/b/api_link").unwrap(), "../../data/file.txt");
    fs.symlink("file.txt", "data/sibling").unwrap();
    assert_eq!(fs.read_link("data/sibling").unwrap(), "file.txt");
    let (_, stat) = fs.open_read("a/b/api_link").await.unwrap();
    assert_eq!(stat.size, 7);
    assert!(matches!(fs.read_link("data/file.txt"), Err(FsError::BadRequest(_))));
}
both_resolvers!(symlinks_inside_root);

#[test]
fn userspace_resolver_rules() {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    let env = env();
    env.write("dir/file", "x");
    symlink("dir", env.path("to_dir")).unwrap();
    symlink("/etc", env.path("abs")).unwrap();
    symlink("..", env.path("dir/up")).unwrap();
    symlink("../..", env.path("dir/upup")).unwrap();
    for i in 0..45 {
        symlink(format!("chain{}", i + 1), env.path(&format!("chain{i}"))).unwrap();
    }
    env.write("chain45", "end");
    let root = rustix::fs::open(&env.root, OFlags::PATH | OFlags::DIRECTORY, Mode::empty()).unwrap();
    let resolve = |rel: &str, flags: OFlags| safe::resolve_userspace(root.as_fd(), rel, flags, Mode::empty());

    assert!(resolve("dir/file", OFlags::RDONLY).is_ok());
    assert!(resolve("to_dir/file", OFlags::RDONLY).is_ok());
    assert!(resolve("to_dir", OFlags::RDONLY | OFlags::DIRECTORY).is_ok());
    assert!(resolve("dir/up/dir/file", OFlags::RDONLY).is_ok());
    assert!(resolve("dir/up", OFlags::RDONLY | OFlags::DIRECTORY).is_ok());
    assert_eq!(resolve("dir/upup", OFlags::PATH).err(), Some(Errno::XDEV));
    assert_eq!(resolve("dir/upup/outside", OFlags::PATH).err(), Some(Errno::XDEV));
    assert_eq!(resolve("abs", OFlags::PATH).err(), Some(Errno::XDEV));
    assert_eq!(resolve("abs/passwd", OFlags::RDONLY).err(), Some(Errno::XDEV));
    assert_eq!(resolve("..", OFlags::PATH).err(), Some(Errno::XDEV));
    assert_eq!(resolve("chain0", OFlags::RDONLY).err(), Some(Errno::LOOP));
    assert!(resolve("chain10", OFlags::RDONLY).is_ok());
    assert_eq!(resolve("dir/file/x", OFlags::RDONLY).err(), Some(Errno::NOTDIR));
    assert_eq!(resolve("missing/x", OFlags::RDONLY).err(), Some(Errno::NOENT));
    // O_NOFOLLOW: the final symlink itself (O_PATH) or ELOOP.
    let link = resolve("to_dir", OFlags::PATH | OFlags::NOFOLLOW).unwrap();
    assert!(rustix::fs::FileType::from_raw_mode(rustix::fs::fstat(&link).unwrap().st_mode).is_symlink());
    assert_eq!(resolve("abs", OFlags::RDONLY | OFlags::NOFOLLOW).err(), Some(Errno::LOOP));
    // Creation follows a final link only inside the root.
    assert!(resolve("to_dir/created", OFlags::WRONLY | OFlags::CREATE).is_ok());
    assert!(env.path("dir/created").exists());
}

async fn special_files_never_opened(userspace: bool) {
    let env = env();
    let fs = env.fs(userspace);
    mkfifo(&env.path("fifo"));
    let timeout = Duration::from_secs(5);
    let res = tokio::time::timeout(timeout, fs.open_read("fifo")).await.expect("open_read blocked on a FIFO");
    assert!(matches!(res, Err(FsError::BadRequest(_))));
    let res = tokio::time::timeout(timeout, fs.write_file("fifo", &b"x"[..])).await.expect("write_file blocked");
    assert!(matches!(res, Err(FsError::BadRequest(_))));
    let st = tokio::time::timeout(timeout, fs.stat("fifo")).await.unwrap().unwrap();
    assert_eq!(st.mime, "inode/fifo");
    assert!(st.mode.starts_with('p'));
    let list = tokio::time::timeout(timeout, fs.list_directory("")).await.unwrap().unwrap();
    assert_eq!(list.len(), 1);
    assert!(fs.open("fifo", OpenOptions { read: true, ..Default::default() }).is_err());
    let archive = tokio::time::timeout(timeout, fs.compress("", &[])).await.unwrap().unwrap();
    assert!(archive.size > 0);
    // Directories are refused where regular files are expected.
    fs::create_dir(env.path("dir")).unwrap();
    assert!(matches!(fs.open_read("dir").await, Err(FsError::IsDirectory)));
    assert!(matches!(fs.write_file("dir", &b"x"[..]).await, Err(FsError::IsDirectory)));
    assert!(matches!(fs.copy("dir").await, Err(FsError::IsDirectory)));
    assert!(matches!(fs.open("dir", OpenOptions { read: true, ..Default::default() }), Err(FsError::IsDirectory)));
}
both_resolvers!(special_files_never_opened);

// ---------------------------------------------------------------------------
// File operations
// ---------------------------------------------------------------------------

#[tokio::test]
async fn write_file_basics() {
    let env = env();
    let fs = env.fs(false);
    assert_eq!(fs.root(), env.root.as_path());
    assert_eq!(fs.write_file("/a/b/c.txt", &b"hello world"[..]).await.unwrap(), 11);
    assert_eq!(env.read("a/b/c.txt"), "hello world");
    assert_eq!(mode_of(&env.path("a/b/c.txt")), 0o644);
    assert_eq!(mode_of(&env.path("a/b")), 0o755);
    // Truncates existing content.
    assert_eq!(fs.write_file("a/b/c.txt", &b"bye"[..]).await.unwrap(), 3);
    assert_eq!(env.read("a/b/c.txt"), "bye");
    // Large streamed content.
    let big = vec![7u8; 3 * IO_BUFFER_SIZE + 123];
    assert_eq!(fs.write_file("big.bin", &big[..]).await.unwrap(), big.len() as u64);
    assert_eq!(fs::read(env.path("big.bin")).unwrap(), big);
    assert!(matches!(fs.write_file("/", &b"x"[..]).await, Err(FsError::IsDirectory)));
    assert!(matches!(fs.write_file("a/b/c.txt/x", &b"x"[..]).await, Err(FsError::NotDirectory | FsError::Exists)));
}

#[tokio::test]
async fn copy_naming() {
    let env = env();
    let fs = env.fs(false);
    env.write("file.txt", "abc");
    fs::set_permissions(env.path("file.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    for _ in 0..3 {
        fs.copy("file.txt").await.unwrap();
    }
    for name in ["file copy.txt", "file copy 1.txt", "file copy 2.txt"] {
        assert_eq!(env.read(name), "abc", "{name}");
        assert_eq!(mode_of(&env.path(name)), 0o600);
    }
    env.write("backup.tar.gz", "x");
    fs.copy("backup.tar.gz").await.unwrap();
    fs.copy("backup.tar.gz").await.unwrap();
    assert!(env.exists("backup copy.tar.gz"));
    assert!(env.exists("backup copy 1.tar.gz"));
    env.write("README", "x");
    fs.copy("README").await.unwrap();
    assert!(env.exists("README copy"));
    env.write(".bashrc", "x");
    fs.copy(".bashrc").await.unwrap();
    assert!(env.exists(".bashrc copy"));
    env.write("sub/server.properties", "x");
    fs.copy("/sub/server.properties").await.unwrap();
    assert!(env.exists("sub/server copy.properties"));
    assert!(matches!(fs.copy("missing").await, Err(FsError::NotFound)));

    assert_eq!(copy_name("archive.tar.xz", 0), "archive copy.tar.xz");
    assert_eq!(copy_name("été.txt", 3), "été copy 3.txt");
    assert_eq!(copy_name("noext", 1), "noext copy 1");
    assert_eq!(copy_name("a.b.c", 0), "a.b copy.c");
}

#[tokio::test]
async fn rename_rules() {
    let env = env();
    let fs = env.fs(false);
    env.write("a.txt", "a");
    env.write("b.txt", "b");
    assert!(matches!(fs.rename("a.txt", "b.txt").await, Err(FsError::Exists)));
    assert_eq!(env.read("b.txt"), "b");
    fs.rename("a.txt", "new/parent/a.txt").await.unwrap();
    assert_eq!(env.read("new/parent/a.txt"), "a");
    assert!(!env.exists("a.txt"));
    fs.rename("new", "renamed").await.unwrap();
    assert!(env.exists("renamed/parent/a.txt"));
    assert!(matches!(fs.rename("missing", "x").await, Err(FsError::NotFound)));
    assert!(matches!(fs.rename("/", "x").await, Err(FsError::BadRequest(_))));
    assert!(matches!(fs.rename("b.txt", "/").await, Err(FsError::BadRequest(_))));
    assert!(fs.rename("renamed", "renamed/inside").await.is_err());
    fs.rename("b.txt", "/b.txt").await.unwrap();
    assert!(matches!(fs.rename("../x", "y").await, Err(FsError::PathResolution)));
}

#[tokio::test]
async fn delete_rules() {
    let env = env();
    let fs = env.fs(false);
    env.write("dir/a.txt", vec![0u8; 100]);
    env.write("dir/sub/b.txt", vec![0u8; 50]);
    env.write("c.txt", vec![0u8; 10]);
    mkfifo(&env.path("dir/sub/fifo"));
    assert_eq!(fs.disk_usage(false).await.unwrap(), 160);
    assert!(matches!(fs.delete("/").await, Err(FsError::BadRequest(_))));
    assert!(matches!(fs.delete("..").await, Err(FsError::PathResolution)));
    assert!(matches!(fs.delete("missing").await, Err(FsError::NotFound)));
    fs.delete("dir").await.unwrap();
    assert!(!env.exists("dir"));
    assert_eq!(fs.cached_usage(), 10);
    fs.delete("c.txt").await.unwrap();
    assert_eq!(fs.cached_usage(), 0);
    assert!(env.root.exists());
}

#[tokio::test]
async fn chmod_and_chown() {
    let env = env();
    let fs = env.fs(false);
    env.write("f.sh", "x");
    fs::create_dir(env.path("d")).unwrap();
    fs.chmod("f.sh", 0o755).await.unwrap();
    assert_eq!(mode_of(&env.path("f.sh")), 0o755);
    fs.chmod("f.sh", 0o104750).await.unwrap();
    assert_eq!(mode_of(&env.path("f.sh")), 0o4750);
    fs.chmod("d", 0o700).await.unwrap();
    assert_eq!(mode_of(&env.path("d")), 0o700);
    let st = fs.stat("f.sh").await.unwrap();
    assert_eq!(st.mode, "-rwsr-x---");
    assert_eq!(st.mode_bits, "4750");
    assert!(matches!(fs.chmod("missing", 0o644).await, Err(FsError::NotFound)));
    // Not running as root: ownership changes are skipped without error.
    fs.chown_recursive("").await.unwrap();
    fs.chown_recursive("f.sh").await.unwrap();
    fs.chown_recursive("d").await.unwrap();
}

#[tokio::test]
async fn create_directory_rules() {
    let env = env();
    let fs = env.fs(false);
    fs.create_directory("a/b/c", "/").await.unwrap();
    assert!(env.path("a/b/c").is_dir());
    assert_eq!(mode_of(&env.path("a/b/c")), 0o755);
    fs.create_directory("d", "a/b").await.unwrap();
    assert!(env.path("a/b/d").is_dir());
    fs.create_directory("d", "a/b").await.unwrap();
    env.write("file", "x");
    assert!(matches!(fs.create_directory("file", "/").await, Err(FsError::Exists)));
    assert!(matches!(fs.create_directory("x", "file").await, Err(FsError::NotDirectory)));
    assert!(matches!(fs.create_directory("../x", "/").await, Err(FsError::PathResolution)));
}

#[tokio::test]
async fn truncate_and_ensure_root() {
    let env = env();
    let fs = env.fs(false);
    env.write("a/b/c.txt", "x");
    env.write("d.txt", "x");
    symlink(&env.outside, env.path("escape")).unwrap();
    fs.disk_usage(false).await.unwrap();
    fs.truncate_root().await.unwrap();
    assert!(env.root.is_dir());
    assert_eq!(fs::read_dir(&env.root).unwrap().count(), 0);
    assert_eq!(fs.cached_usage(), 0);
    env.assert_outside_untouched();

    let missing = env.tmp.path().join("volumes/new-server");
    let fs = Filesystem::new(missing.clone(), 0, &[]);
    assert!(matches!(fs.stat("/").await, Err(FsError::NotFound)));
    assert_eq!(fs.disk_usage(false).await.unwrap(), 0);
    fs.ensure_root().await.unwrap();
    assert!(missing.is_dir());
    assert_eq!(mode_of(&missing), 0o700);
    fs.ensure_root().await.unwrap();
    // The root may be deleted and recreated (reinstall): always re-opened.
    fs.write_file("x", &b"1"[..]).await.unwrap();
    fs::remove_dir_all(&missing).unwrap();
    fs.ensure_root().await.unwrap();
    fs.write_file("x", &b"2"[..]).await.unwrap();
    assert_eq!(fs::read_to_string(missing.join("x")).unwrap(), "2");
}

#[tokio::test]
async fn stat_and_listing() {
    let env = env();
    let fs = env.fs(false);
    env.write("b.txt", "hello");
    env.write("A.json", r#"{"a": 1}"#);
    env.write("empty", "");
    fs::create_dir(env.path("zdir")).unwrap();
    fs::create_dir(env.path("adir")).unwrap();
    symlink("adir", env.path("dirlink")).unwrap();
    fs::set_permissions(env.path("b.txt"), fs::Permissions::from_mode(0o644)).unwrap();

    let st = fs.stat("b.txt").await.unwrap();
    assert_eq!(st.name, "b.txt");
    assert_eq!(st.size, 5);
    assert_eq!(st.mode, "-rw-r--r--");
    assert_eq!(st.mode_bits, "644");
    assert!(st.file && !st.directory && !st.symlink);
    assert_eq!(st.mime, "text/plain");
    let meta = fs::metadata(env.path("b.txt")).unwrap();
    assert_eq!(st.modified.timestamp(), meta.mtime());
    assert!(st.created.timestamp() > 0);

    let st = fs.stat("adir").await.unwrap();
    assert!(st.directory && !st.file);
    assert_eq!(st.mime, "inode/directory");
    assert!(st.mode.starts_with('d'));
    let root = fs.stat("/").await.unwrap();
    assert!(root.directory);

    let list = fs.list_directory("/").await.unwrap();
    let names: Vec<_> = list.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["adir", "dirlink", "zdir", "A.json", "b.txt", "empty"]);
    let by_name = |n: &str| list.iter().find(|s| s.name == n).unwrap();
    assert_eq!(by_name("A.json").mime, "application/json");
    assert_eq!(by_name("empty").mime, "inode/x-empty");
    assert_eq!(by_name("dirlink").mime, "inode/symlink");
    assert!(by_name("dirlink").mode.starts_with('l'));
    assert!(matches!(fs.list_directory("b.txt").await, Err(FsError::NotDirectory)));
    assert!(matches!(fs.list_directory("missing").await, Err(FsError::NotFound)));
    assert!(matches!(fs.stat("missing").await, Err(FsError::NotFound)));
}

#[tokio::test]
async fn list_directory_scales() {
    let env = env();
    let fs = env.fs(false);
    for i in 0..10_000 {
        fs::write(env.path(&format!("file-{i:05}.txt")), "content").unwrap();
    }
    for i in 0..50 {
        fs::create_dir(env.path(&format!("dir-{i:02}"))).unwrap();
    }
    let start = Instant::now();
    let list = fs.list_directory("/").await.unwrap();
    let elapsed = start.elapsed();
    eprintln!("list_directory of 10050 entries took {elapsed:?}");
    assert_eq!(list.len(), 10_050);
    assert!(list[..50].iter().all(|s| s.directory));
    assert!(list[50..].iter().all(|s| s.file && s.mime == "text/plain"));
    assert!(list.windows(2).all(|w| w[0].directory != w[1].directory || w[0].name < w[1].name));
    assert!(elapsed < Duration::from_secs(10), "listing too slow: {elapsed:?}");
}

#[tokio::test]
async fn sftp_primitives() {
    let env = env();
    let fs = env.fs(false);
    let create = OpenOptions { write: true, create: true, mode: Some(0o600), ..Default::default() };
    let mut file = fs.open("new.txt", create).unwrap();
    file.write_all(b"hello").unwrap();
    drop(file);
    assert_eq!(env.read("new.txt"), "hello");
    assert_eq!(mode_of(&env.path("new.txt")), 0o600);
    let create_new = OpenOptions { write: true, create_new: true, ..Default::default() };
    assert!(matches!(fs.open("new.txt", create_new), Err(FsError::Exists)));
    let append = OpenOptions { write: true, append: true, ..Default::default() };
    fs.open("new.txt", append).unwrap().write_all(b" world").unwrap();
    assert_eq!(env.read("new.txt"), "hello world");
    let mut content = String::new();
    fs.open("/new.txt", OpenOptions { read: true, ..Default::default() })
        .unwrap()
        .read_to_string(&mut content)
        .unwrap();
    assert_eq!(content, "hello world");
    let truncate = OpenOptions { write: true, truncate: true, ..Default::default() };
    drop(fs.open("new.txt", truncate).unwrap());
    assert_eq!(env.read("new.txt"), "");
    assert!(matches!(fs.open("missing", OpenOptions { read: true, ..Default::default() }), Err(FsError::NotFound)));
    assert!(matches!(fs.open("nodir/x", create), Err(FsError::NotFound)));

    fs::create_dir(env.path("dir")).unwrap();
    symlink("new.txt", env.path("link")).unwrap();
    assert!(fs.metadata("dir", false).unwrap().is_dir());
    assert!(fs.metadata("/", true).unwrap().is_dir());
    assert!(fs.metadata("link", false).unwrap().file_type().is_symlink());
    assert!(fs.metadata("link", true).unwrap().is_file());
    let mut names: Vec<_> =
        fs.read_dir_raw("").unwrap().into_iter().map(|(n, m)| (n, m.file_type().is_symlink())).collect();
    names.sort();
    assert_eq!(names, vec![("dir".into(), false), ("link".into(), true), ("new.txt".into(), false)]);
    assert_eq!(fs.read_link("link").unwrap(), "new.txt");
    assert!(matches!(fs.symlink("new.txt", "link"), Err(FsError::Exists)));
}

// ---------------------------------------------------------------------------
// Quota and disk usage
// ---------------------------------------------------------------------------

#[tokio::test]
async fn disk_usage_walk_and_cache() {
    let env = env();
    let fs = env.fs(false);
    env.write("a.txt", vec![0u8; 100]);
    env.write("d/b.txt", vec![0u8; 200]);
    env.write("d/e/f/c.txt", vec![0u8; 300]);
    symlink("a.txt", env.path("link")).unwrap();
    symlink(&env.outside, env.path("escape")).unwrap();
    let link_sizes =
        fs::symlink_metadata(env.path("link")).unwrap().len() + fs::symlink_metadata(env.path("escape")).unwrap().len();
    let expected = 600 + link_sizes as i64;
    assert_eq!(fs.cached_usage(), 0);
    assert_eq!(fs.disk_usage(true).await.unwrap(), expected);
    assert_eq!(fs.cached_usage(), expected);

    // Fresh value is reused until the interval elapses.
    env.write("later.bin", vec![0u8; 1000]);
    assert_eq!(fs.disk_usage(false).await.unwrap(), expected);
    assert_eq!(fs.disk_usage(true).await.unwrap(), expected);
    // Pretend the last walk is old: recomputed unless stale values are allowed.
    fs.inner.usage_checked.store(1, std::sync::atomic::Ordering::Release);
    assert_eq!(fs.disk_usage(true).await.unwrap(), expected);
    assert_eq!(fs.disk_usage(false).await.unwrap(), expected + 1000);

    fs.add_usage(-50);
    assert_eq!(fs.cached_usage(), expected + 950);
    fs.add_usage(-i64::MAX);
    assert_eq!(fs.cached_usage(), 0);

    // Concurrent callers all get the same value.
    fs.inner.usage_checked.store(1, std::sync::atomic::Ordering::Release);
    let results = futures_util::future::join_all((0..8).map(|_| fs.disk_usage(false))).await;
    assert!(results.into_iter().all(|r| r.unwrap() == expected + 1000));
}

/// 150 nested levels exceed the walker's `MAX_OPEN_DIRS` (64), so the usage
/// walk, archiving, recursive chown and delete all go through descriptor
/// eviction and re-opening.
#[tokio::test]
async fn deep_trees() {
    let env = env();
    for userspace in [false, true] {
        let fs = env.fs(userspace);
        let mut rel = String::from("deep");
        for depth in 0..150 {
            fs::create_dir_all(env.path(&rel)).unwrap();
            fs::write(env.path(&format!("{rel}/f")), [0u8; 10]).unwrap();
            if depth % 10 == 0 {
                for sibling in 0..3 {
                    fs::write(env.path(&format!("{rel}/s{sibling}")), [0u8; 1]).unwrap();
                }
            }
            rel.push_str("/d");
        }
        assert_eq!(fs.disk_usage(false).await.unwrap(), 150 * 10 + 15 * 3);
        // Archive round trip through the deep tree.
        let archive = fs.compress("", &["deep".to_owned()]).await.unwrap();
        fs.rename(&archive.name, "out/deep.tar.gz").await.unwrap();
        fs.decompress("out", "deep.tar.gz").await.unwrap();
        assert!(env.path(&format!("out/{}/f", &rel[..rel.len() - 2])).exists());
        fs.chown_recursive("deep").await.unwrap();
        fs.delete("deep").await.unwrap();
        fs.delete("out").await.unwrap();
        assert_eq!(fs::read_dir(&env.root).unwrap().count(), 0);
        assert_eq!(fs.cached_usage(), 0);
    }
}

#[tokio::test]
async fn quota_on_write_and_copy() {
    let env = env();
    env.write("existing.bin", vec![0u8; 400]);
    let fs = env.fs_with(false, 1000, &[]);
    assert_eq!(fs.write_file("a.bin", &vec![1u8; 500][..]).await.unwrap(), 500);
    assert_eq!(fs.cached_usage(), 900);
    assert!(matches!(fs.write_file("b.bin", &vec![1u8; 200][..]).await, Err(FsError::DiskSpace)));
    assert!(!env.exists("b.bin"));
    assert_eq!(fs.cached_usage(), 900);
    // Rewriting a file frees its previous size first.
    assert_eq!(fs.write_file("a.bin", &vec![2u8; 550][..]).await.unwrap(), 550);
    assert_eq!(fs.cached_usage(), 950);
    fs.has_space_for(50).unwrap();
    assert!(matches!(fs.has_space_for(51), Err(FsError::DiskSpace)));
    fs.has_space_available(true).await.unwrap();
    assert!(matches!(fs.copy("existing.bin").await, Err(FsError::DiskSpace)));
    assert!(!env.exists("existing copy.bin"));
    fs.add_usage(50);
    assert!(matches!(fs.has_space_available(true).await, Err(FsError::DiskSpace)));
    // Unlimited.
    fs.set_disk_limit(0);
    fs.copy("existing.bin").await.unwrap();
    fs.has_space_for(i64::MAX).unwrap();
    fs.has_space_available(false).await.unwrap();
}

#[tokio::test]
async fn quota_on_extraction() {
    let env = env();
    let fs = env.fs_with(false, 2000, &[]);
    // Zip: refused up-front from the declared sizes.
    let zip = {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        for name in ["one.bin", "two.bin"] {
            writer.start_file(name, opts).unwrap();
            writer.write_all(&[0u8; 1500]).unwrap();
        }
        writer.finish().unwrap().into_inner()
    };
    env.write("big.zip", &zip);
    assert!(matches!(fs.decompress("/", "big.zip").await, Err(FsError::DiskSpace)));
    assert!(!env.exists("one.bin") && !env.exists("two.bin"));

    // Tarball: aborted while writing, partial file removed.
    let mut builder = tar::Builder::new(Vec::new());
    tar_file(&mut builder, "small.txt", b"ok", 0o644);
    tar_file(&mut builder, "huge.bin", &[0u8; 5000], 0o644);
    let tgz = gz(&builder.into_inner().unwrap());
    env.write("big.tar.gz", &tgz);
    fs.inner.usage_checked.store(0, std::sync::atomic::Ordering::Release);
    let before = fs.disk_usage(false).await.unwrap();
    assert!(matches!(fs.decompress("/", "big.tar.gz").await, Err(FsError::DiskSpace)));
    assert!(!env.exists("huge.bin"));
    assert_eq!(fs.cached_usage(), before + 2);

    // Public streaming extraction honours the quota too.
    let res = archive::extract_tar_gz(&fs, "restore", Cursor::new(&tgz));
    assert!(matches!(res, Err(FsError::DiskSpace)));
    fs.set_disk_limit(0);
    archive::extract_tar_gz(&fs, "restore", Cursor::new(&tgz)).unwrap();
    assert_eq!(fs::metadata(env.path("restore/huge.bin")).unwrap().len(), 5000);
}

// ---------------------------------------------------------------------------
// MIME detection
// ---------------------------------------------------------------------------

#[test]
fn mime_detection() {
    let png: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, b'I', b'H', b'D', b'R', 0, 0, 0, 1, 0, 0, 0, 1,
        8, 6, 0, 0, 0, 0x1f, 0x15, 0xc4, 0x89,
    ];
    assert_eq!(mime::detect("image.png", png), "image/png");
    assert_eq!(mime::detect("whatever", png), "image/png");
    assert_eq!(mime::detect("x", b""), "inode/x-empty");
    assert_eq!(mime::detect("server.properties", b"motd=hello\n"), "text/plain; charset=utf-8");
    assert_eq!(mime::detect("README", b"just some text\n"), "text/plain; charset=utf-8");
    assert_eq!(mime::detect("notes.txt", b"just some text\n"), "text/plain");
    assert_eq!(mime::detect("data.json", br#"{"a": 1}"#), "application/json");
    assert!(
        mime::detect("config.yml", b"a: 1\n").starts_with("text/")
            || mime::detect("config.yml", b"a: 1\n").contains("yaml")
    );
    assert_eq!(mime::detect("start.sh", b"#!/bin/sh\necho hi\n"), "text/x-shellscript");
    // A text file with an extension mapped to a binary type is still text.
    assert_eq!(mime::detect("weird.pdf", b"plain text"), "text/plain; charset=utf-8");
    assert_eq!(mime::detect("latin1-motd", b"caf\xe9 cr\xe8me\n"), "text/plain; charset=iso-8859-1");
    assert_eq!(mime::detect("latin1.cfg", b"caf\xe9 cr\xe8me\n"), "text/plain");
    assert_eq!(mime::detect("utf16-notes", b"\xff\xfeh\0i\0"), "text/plain; charset=utf-16le");
    // The 512 bytes sample may cut a multi-byte character.
    let mut sample = "é".repeat(300).into_bytes();
    sample.truncate(mime::SAMPLE_SIZE);
    assert_eq!(sample.len(), 512);
    assert!(std::str::from_utf8(&sample).is_ok());
    sample.truncate(511);
    assert!(std::str::from_utf8(&sample).is_err());
    assert_eq!(mime::detect("accents", &sample), "text/plain; charset=utf-8");

    let zip = reference_zip();
    assert_eq!(mime::detect("a.zip", &zip[..512.min(zip.len())]), "application/zip");
    assert_eq!(mime::detect("plugin.jar", &zip[..512.min(zip.len())]), "application/jar");
    assert_eq!(mime::detect("plugin.JAR", &zip), "application/jar");
    assert_eq!(mime::detect("a.gz", &gz(b"hello")), "application/gzip");
    assert_eq!(mime::detect("a.tar", &reference_tar()[..512]), "application/x-tar");
    assert_eq!(mime::detect("a.bz2", &bz2(b"hello")), "application/x-bzip2");
    assert_eq!(mime::detect("a.xz", &unhex(XZ_SINGLE)), "application/x-xz");
    assert_eq!(mime::detect("a.zst", &zst(b"hello")), "application/zstd");
    assert_eq!(mime::detect("a.7z", b"7z\xbc\xaf\x27\x1c\x00\x04rest"), "application/x-7z-compressed");
    assert_eq!(mime::detect("a.rar", b"Rar!\x1a\x07\x01\x00rest"), "application/vnd.rar");
    let binary: Vec<u8> = (0..512u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    assert_eq!(mime::detect("blob.dat", &binary), "application/octet-stream");
}

#[test]
fn mode_strings() {
    assert_eq!(stat::mode_string(0o100644), "-rw-r--r--");
    assert_eq!(stat::mode_string(0o040755), "drwxr-xr-x");
    assert_eq!(stat::mode_string(0o120777), "lrwxrwxrwx");
    assert_eq!(stat::mode_string(0o104755), "-rwsr-xr-x");
    assert_eq!(stat::mode_string(0o104644), "-rwSr--r--");
    assert_eq!(stat::mode_string(0o102755), "-rwxr-sr-x");
    assert_eq!(stat::mode_string(0o102745), "-rwxr-Sr-x");
    assert_eq!(stat::mode_string(0o041777), "drwxrwxrwt");
    assert_eq!(stat::mode_string(0o041776), "drwxrwxrwT");
    assert_eq!(stat::mode_string(0o010600), "prw-------");
    assert_eq!(stat::mode_string(0o140755), "srwxr-xr-x");
    assert_eq!(stat::mode_string(0o020620), "crw--w----");
    assert_eq!(stat::mode_string(0o060660), "brw-rw----");
}

#[tokio::test]
async fn mime_through_the_api() {
    let env = env();
    let fs = env.fs(false);
    env.write("plugin.jar", reference_zip());
    env.write("world.zip", reference_zip());
    env.write("logs.gz", gz(b"log line"));
    env.write("big.txt", "line of text\n".repeat(1000));
    let list = fs.list_directory("").await.unwrap();
    let mime = |n: &str| list.iter().find(|s| s.name == n).unwrap().mime.clone();
    assert_eq!(mime("plugin.jar"), "application/jar");
    assert_eq!(mime("world.zip"), "application/zip");
    assert_eq!(mime("logs.gz"), "application/gzip");
    assert_eq!(mime("big.txt"), "text/plain");
    let (_, stat) = fs.open_read("logs.gz").await.unwrap();
    assert_eq!(stat.mime, "application/gzip");
}

// ---------------------------------------------------------------------------
// Archives
// ---------------------------------------------------------------------------

#[tokio::test]
async fn compress_decompress_round_trip() {
    let env = env();
    let fs = env.fs(false);
    env.write("src/a.txt", "alpha");
    env.write("src/dir/b.sh", "beta");
    fs::create_dir(env.path("src/dir/empty")).unwrap();
    fs::set_permissions(env.path("src/a.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(env.path("src/dir/b.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    symlink("a.txt", env.path("src/link")).unwrap();
    env.write("src/not-included.txt", "x");

    let files = vec!["a.txt".to_owned(), "/dir".to_owned(), "link".to_owned(), "missing".to_owned()];
    let stat = fs.compress("/src", &files).await.unwrap();
    assert!(stat.name.starts_with("archive-") && stat.name.ends_with("+0000.tar.gz"), "{}", stat.name);
    assert_eq!(stat.mime, "application/gzip");
    assert!(stat.size > 0);
    assert_eq!(stat.size, fs::metadata(env.path(&format!("src/{}", stat.name))).unwrap().len());
    // A second archive in the same second gets a unique name.
    let second = fs.compress("src", &files).await.unwrap();
    assert_ne!(second.name, stat.name);

    fs.rename(&format!("src/{}", stat.name), "dst/backup.tar.gz").await.unwrap();
    fs.decompress("dst", "backup.tar.gz").await.unwrap();
    assert_reference_tree(&env.path("dst"), false);
    assert!(!env.exists("dst/not-included.txt"));
    assert!(!env.exists("dst/missing"));

    // Whole directory (the archive being written is never included).
    let whole = fs.compress("src", &[]).await.unwrap();
    fs.rename(&format!("src/{}", whole.name), "whole/all.tar.gz").await.unwrap();
    fs.decompress("whole", "all.tar.gz").await.unwrap();
    assert_reference_tree(&env.path("whole"), false);
    assert_eq!(env.read("whole/not-included.txt"), "x");
    assert!(env.exists(&format!("whole/{}", second.name)));
    assert!(!env.exists(&format!("whole/{}", whole.name)));

    assert!(matches!(fs.compress("missing", &[]).await, Err(FsError::NotFound)));
    assert!(matches!(fs.compress("src", &["../x".to_owned()]).await, Err(FsError::PathResolution)));
}

async fn decompress_formats(userspace: bool) {
    let env = env();
    let fs = env.fs(userspace);
    let tar = reference_tar();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("archive.zip", reference_zip()),
        ("archive.tar", tar.clone()),
        ("archive.tar.gz", gz(&tar)),
        ("archive.tgz", gz(&tar)),
        ("archive.tar.bz2", bz2(&tar)),
        ("archive.tar.xz", unhex(XZ_TAR)),
        ("archive.tar.zst", zst(&tar)),
        ("archive.tar.lz", unhex(LZ_TAR)),
        // Detected by content even with a misleading name.
        ("misnamed.zip", gz(&tar)),
        ("noext", unhex(XZ_TAR)),
    ];
    for (name, data) in cases {
        let dir = format!("out-{name}");
        env.write(&format!("{dir}/{name}"), &data);
        fs.decompress(&dir, name).await.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_reference_tree(&env.path(&dir), !name.ends_with(".zip"));
    }

    // Single compressed files.
    let mut double_frame = zst(b"first ");
    double_frame.extend(zst(b"second"));
    let singles: Vec<(&str, Vec<u8>, &str, &str)> = vec![
        ("notes.txt.gz", gz(b"gzip content"), "notes.txt", "gzip content"),
        ("notes.txt.bz2", bz2(b"bzip2 content"), "notes.txt", "bzip2 content"),
        ("notes.txt.xz", unhex(XZ_SINGLE), "notes.txt", "xz content"),
        ("notes.txt.zst", zst(b"zstd content"), "notes.txt", "zstd content"),
        ("notes.txt.lz", unhex(LZ_SINGLE), "notes.txt", "lzip content"),
        ("multi.log.zst", double_frame, "multi.log", "first second"),
        ("NOEXT", gz(b"anonymous"), "NOEXT.out", "anonymous"),
    ];
    for (name, data, output, content) in singles {
        let dir = format!("single-{name}");
        env.write(&format!("{dir}/{name}"), &data);
        fs.decompress(&dir, name).await.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(env.read(&format!("{dir}/{output}")), content, "{name}");
    }

    // Unsupported formats.
    env.write("u/a.rar", b"Rar!\x1a\x07\x01\x00garbage");
    env.write("u/a.7z", b"7z\xbc\xaf\x27\x1c\x00\x04garbage");
    env.write("u/random.bin", b"\x01\x02\x03 definitely not an archive");
    env.write("u/text.zip", b"hello");
    for name in ["a.rar", "a.7z", "random.bin", "text.zip"] {
        assert!(matches!(fs.decompress("u", name).await, Err(FsError::UnknownArchive)), "{name}");
    }
    // Corrupted archives are bad requests, not internal errors.
    let mut corrupted = gz(&tar);
    corrupted.truncate(corrupted.len() / 2);
    env.write("u/broken.tar.gz", &corrupted);
    let err = fs.decompress("u", "broken.tar.gz").await.unwrap_err();
    assert_eq!(err.http_status(), 400, "{err}");
    assert!(matches!(fs.decompress("u", "missing.zip").await, Err(FsError::NotFound)));
    assert!(matches!(fs.decompress("missing", "a.zip").await, Err(FsError::NotFound)));
}
both_resolvers!(decompress_formats);

async fn malicious_archives(userspace: bool) {
    let env = env();
    let fs = env.fs(userspace);
    let outside = env.outside.to_str().unwrap().to_owned();
    let outside_passwd = format!("{outside}/passwd");

    let mut builder = tar::Builder::new(Vec::new());
    tar_raw(&mut builder, "../evil.txt", tar::EntryType::Regular, b"pwned", None, 0o644);
    tar_raw(&mut builder, "../../evil.txt", tar::EntryType::Regular, b"pwned", None, 0o644);
    tar_raw(&mut builder, "a/../../evil2.txt", tar::EntryType::Regular, b"pwned", None, 0o644);
    tar_raw(&mut builder, "/abs_evil.txt", tar::EntryType::Regular, b"inside", None, 0o644);
    // Symlink to a directory outside, then a file "through" it.
    tar_raw(&mut builder, "escape", tar::EntryType::Symlink, b"", Some(&outside), 0o777);
    tar_raw(&mut builder, "escape/passwd", tar::EntryType::Regular, b"pwned", None, 0o644);
    tar_raw(&mut builder, "escape/new.txt", tar::EntryType::Regular, b"pwned", None, 0o644);
    // Symlink to a file outside, then a regular file with the same name.
    tar_raw(&mut builder, "fileln", tar::EntryType::Symlink, b"", Some(&outside_passwd), 0o777);
    tar_raw(&mut builder, "fileln", tar::EntryType::Regular, b"replaced", None, 0o644);
    tar_raw(&mut builder, "relln", tar::EntryType::Symlink, b"", Some("../../outside/passwd"), 0o777);
    tar_raw(&mut builder, "relln", tar::EntryType::Regular, b"replaced", None, 0o644);
    // Relative escaping directory link then nested write.
    tar_raw(&mut builder, "up", tar::EntryType::Symlink, b"", Some("../.."), 0o777);
    tar_raw(&mut builder, "up/outside/passwd", tar::EntryType::Regular, b"pwned", None, 0o644);
    // Hard links to files outside.
    tar_raw(&mut builder, "hl", tar::EntryType::Link, b"", Some("../../outside/passwd"), 0o644);
    tar_raw(&mut builder, "hl2", tar::EntryType::Link, b"", Some(&outside_passwd), 0o644);
    tar_raw(&mut builder, "hl3", tar::EntryType::Link, b"", Some("fileln"), 0o644);
    // Special files and setuid bits.
    tar_raw(&mut builder, "fifo", tar::EntryType::Fifo, b"", None, 0o644);
    tar_raw(&mut builder, "chardev", tar::EntryType::Char, b"", None, 0o644);
    tar_raw(&mut builder, "suid.sh", tar::EntryType::Regular, b"#!/bin/sh", None, 0o4755);
    let tar = builder.into_inner().unwrap();

    for (name, data) in [("evil.tar", tar.clone()), ("evil.tar.gz", gz(&tar))] {
        let dir = format!("x/{name}-out");
        env.write(&format!("{dir}/{name}"), &data);
        fs.decompress(&dir, name).await.unwrap_or_else(|e| panic!("{name}: {e}"));
        let base = env.path(&dir);
        assert_eq!(fs::read_to_string(base.join("abs_evil.txt")).unwrap(), "inside");
        assert!(fs::symlink_metadata(base.join("escape")).unwrap().file_type().is_symlink());
        for replaced in ["fileln", "relln"] {
            let meta = fs::symlink_metadata(base.join(replaced)).unwrap();
            assert!(meta.file_type().is_file(), "{replaced} should be a regular file");
            assert_eq!(fs::read_to_string(base.join(replaced)).unwrap(), "replaced");
        }
        assert!(!base.join("hl").exists() && !base.join("hl2").exists());
        assert_eq!(fs::read_to_string(base.join("hl3")).unwrap(), "replaced");
        assert!(!base.join("fifo").exists() && !base.join("chardev").exists());
        assert_eq!(mode_of(&base.join("suid.sh")), 0o755);
        assert!(!env.exists("x/evil.txt") && !env.exists("evil.txt") && !env.exists("evil2.txt"));
        env.assert_outside_untouched();
    }

    // Public streaming extraction applies the same rules.
    archive::extract_tar_gz(&fs, "restore", Cursor::new(gz(&tar))).unwrap();
    assert!(fs::symlink_metadata(env.path("restore/fileln")).unwrap().file_type().is_file());
    env.assert_outside_untouched();

    // Zip variant.
    let zip = {
        use zip::write::SimpleFileOptions;
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default();
        writer.start_file("../zip_evil.txt", opts).unwrap();
        writer.write_all(b"pwned").unwrap();
        writer.start_file("../../zip_evil.txt", opts).unwrap();
        writer.write_all(b"pwned").unwrap();
        writer.add_symlink("zl", &outside, opts).unwrap();
        writer.start_file("zl/passwd", opts).unwrap();
        writer.write_all(b"pwned").unwrap();
        writer.add_symlink("zf", &outside_passwd, opts).unwrap();
        writer.start_file("zf2", opts.unix_permissions(0o4777)).unwrap();
        writer.write_all(b"ok").unwrap();
        writer.finish().unwrap().into_inner()
    };
    env.write("z/evil.zip", &zip);
    fs.decompress("z", "evil.zip").await.unwrap();
    assert!(fs::symlink_metadata(env.path("z/zl")).unwrap().file_type().is_symlink());
    assert_eq!(mode_of(&env.path("z/zf2")), 0o777);
    assert!(!env.exists("zip_evil.txt"));
    env.assert_outside_untouched();
    // Writing through the extracted links is refused by the sandbox.
    assert!(fs.write_file("z/zf", &b"pwned"[..]).await.is_err());
    assert!(fs.write_file("x/evil.tar-out/escape/passwd", &b"pwned"[..]).await.is_err());
    env.assert_outside_untouched();
}
both_resolvers!(malicious_archives);

#[test]
fn write_tar_gz_options() {
    let env = env();
    let fs = env.fs(false);
    env.write("base/a.txt", "alpha");
    env.write("base/logs/latest.log", "log");
    env.write("base/logs/keep.txt", "keep");
    env.write("base/cache/blob.bin", "cache");
    env.write("base/deep/cache/x", "x");
    symlink("a.txt", env.path("base/link")).unwrap();
    symlink(&env.outside, env.path("base/escape")).unwrap();
    mkfifo(&env.path("base/fifo"));
    let opts = archive::CreateOptions { level: 6, ignore: "*.log\n/cache/\n# comment\n".to_owned(), write_limit: 0 };
    let out = archive::write_tar_gz(&fs, "/base", &[], &opts, Vec::new()).unwrap();

    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&out[..]));
    let mut entries = std::collections::BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().into_owned();
        let kind = entry.header().entry_type();
        let link = entry.link_name().unwrap().map(|l| l.to_string_lossy().into_owned());
        let mut data = String::new();
        entry.read_to_string(&mut data).unwrap();
        entries.insert(path.trim_end_matches('/').to_owned(), (kind, link, data));
    }
    let names: Vec<_> = entries.keys().cloned().collect();
    assert_eq!(names, vec!["a.txt", "deep", "deep/cache", "deep/cache/x", "escape", "link", "logs", "logs/keep.txt"]);
    assert_eq!(entries["a.txt"].2, "alpha");
    assert_eq!(entries["link"].0, tar::EntryType::Symlink);
    assert_eq!(entries["link"].1.as_deref(), Some("a.txt"));
    assert_eq!(entries["escape"].0, tar::EntryType::Symlink);
    assert_eq!(entries["logs"].0, tar::EntryType::Directory);

    // Selected files relative to the base.
    let out = archive::write_tar_gz(&fs, "base", &["logs/keep.txt".to_owned(), "a.txt".to_owned()], &opts, Vec::new())
        .unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&out[..]));
    let names: Vec<_> =
        archive.entries().unwrap().map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(names, vec!["logs/keep.txt", "a.txt"]);
    assert!(matches!(archive::write_tar_gz(&fs, "../", &[], &opts, Vec::new()), Err(FsError::PathResolution)));
    assert!(matches!(archive::write_tar_gz(&fs, "base/escape", &[], &opts, Vec::new()), Err(FsError::PathResolution)));
}

#[test]
fn write_tar_gz_throttle() {
    let env = env();
    let fs = env.fs(false);
    let data: Vec<u8> = (0..8192u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 7) as u8).collect();
    env.write("t/data.bin", &data);
    let opts = archive::CreateOptions { level: 0, ignore: String::new(), write_limit: 16 * 1024 };
    let start = Instant::now();
    let out = archive::write_tar_gz(&fs, "t", &[], &opts, Vec::new()).unwrap();
    let elapsed = start.elapsed();
    let expected = Duration::from_secs_f64(out.len() as f64 / (16.0 * 1024.0));
    assert!(elapsed + Duration::from_millis(50) >= expected, "{elapsed:?} < {expected:?}");
}

// ---------------------------------------------------------------------------
// Denylist
// ---------------------------------------------------------------------------

#[tokio::test]
async fn denylist_enforced() {
    let env = env();
    let patterns = ["config.yml", "secret/", "*.lock", "!keep.lock", "/anchored.txt"];
    let fs = env.fs_with(false, 0, &patterns);
    env.write("config.yml", "a: 1");
    env.write("plugins/config.yml", "b: 2");
    env.write("secret/key.txt", "key");
    env.write("server.lock", "x");
    env.write("keep.lock", "x");
    env.write("anchored.txt", "x");
    env.write("sub/anchored.txt", "x");
    env.write("free.txt", "x");

    for denied in [
        "config.yml",
        "/config.yml",
        "plugins/config.yml",
        "secret",
        "secret/key.txt",
        "secret/new/x",
        "server.lock",
        "anchored.txt",
    ] {
        assert!(fs.is_denied(denied), "{denied}");
        assert!(matches!(fs.write_file(denied, &b"x"[..]).await, Err(FsError::Denylisted)), "{denied}");
        assert!(matches!(fs.delete(denied).await, Err(FsError::Denylisted)), "{denied}");
        assert!(matches!(fs.chmod(denied, 0o777).await, Err(FsError::Denylisted)), "{denied}");
        assert!(matches!(fs.rename(denied, "moved").await, Err(FsError::Denylisted)), "{denied}");
        assert!(matches!(fs.rename("free.txt", denied).await, Err(FsError::Denylisted)), "{denied}");
        assert!(matches!(fs.create_directory(denied, "/").await, Err(FsError::Denylisted)), "{denied}");
        assert!(matches!(
            fs.open(denied, OpenOptions { write: true, create: true, ..Default::default() }),
            Err(FsError::Denylisted)
        ));
        assert!(matches!(fs.symlink("free.txt", denied), Err(FsError::Denylisted)));
    }
    for allowed in ["keep.lock", "free.txt", "sub/anchored.txt", "secretive.txt", "/"] {
        assert!(!fs.is_denied(allowed), "{allowed}");
    }
    fs.write_file("keep.lock", &b"y"[..]).await.unwrap();
    fs.write_file("sub/anchored.txt", &b"y"[..]).await.unwrap();
    // Reading is allowed.
    assert_eq!(fs.stat("config.yml").await.unwrap().size, 4);
    fs.open_read("secret/key.txt").await.unwrap();
    fs.open("config.yml", OpenOptions { read: true, ..Default::default() }).unwrap();
    // Copy destinations are checked.
    env.write("db.lock.txt", "x");
    let fs2 = env.fs_with(false, 0, &["* copy.txt"]);
    assert!(matches!(fs2.copy("db.lock.txt").await, Err(FsError::Denylisted)));
    // Decompress skips denied entries.
    let mut builder = tar::Builder::new(Vec::new());
    tar_file(&mut builder, "config.yml", b"overwritten", 0o644);
    tar_file(&mut builder, "allowed.txt", b"ok", 0o644);
    env.write("restore.tar", builder.into_inner().unwrap());
    fs.decompress("/", "restore.tar").await.unwrap();
    assert_eq!(env.read("config.yml"), "a: 1");
    assert_eq!(env.read("allowed.txt"), "ok");
    // The daemon itself may rewrite denied files.
    fs.write_file_trusted("config.yml", &b"a: 2"[..]).await.unwrap();
    assert_eq!(env.read("config.yml"), "a: 2");
    // The denylist can be replaced at runtime.
    fs.set_denylist(&[]);
    fs.write_file("config.yml", &b"a: 3"[..]).await.unwrap();
    assert!(!fs.is_denied("secret/key.txt"));
}

async fn denylist_through_symlinks(userspace: bool) {
    let env = env();
    let fs = env.fs_with(userspace, 0, &["secret.txt", "vault/"]);
    env.write("secret.txt", "key");
    env.write("vault/token", "token");
    env.write("data/free.txt", "free");
    symlink("secret.txt", env.path("link")).unwrap();
    symlink("../secret.txt", env.path("data/nested_link")).unwrap();
    symlink("vault", env.path("vault_link")).unwrap();
    symlink("data/free.txt", env.path("free_link")).unwrap();
    symlink("data", env.path("data_link")).unwrap();
    let token_mode = mode_of(&env.path("vault/token"));

    let read = OpenOptions { read: true, ..Default::default() };
    let write = OpenOptions { write: true, ..Default::default() };
    let read_write = OpenOptions { read: true, write: true, ..Default::default() };
    let truncate = OpenOptions { write: true, truncate: true, ..Default::default() };
    let create = OpenOptions { write: true, create: true, ..Default::default() };
    let create_new = OpenOptions { write: true, create_new: true, ..Default::default() };

    // Links (possibly reached through other links) to a denied file: the
    // link names are allowed, the file they reach is not.
    for link in ["link", "data/nested_link", "data_link/nested_link"] {
        assert!(!fs.is_denied(link), "{link}");
        assert!(matches!(fs.write_file(link, &b"pwned"[..]).await, Err(FsError::Denylisted)), "{link}");
        for opts in [write, read_write, truncate, create] {
            assert!(matches!(fs.open(link, opts), Err(FsError::Denylisted)), "{link}");
        }
    }
    assert_eq!(env.read("secret.txt"), "key");

    // A link to a denied directory: nothing inside it may be created,
    // written, moved, removed or chmodded through the link.
    assert!(matches!(fs.write_file("vault_link/token", &b"pwned"[..]).await, Err(FsError::Denylisted)));
    assert!(matches!(fs.write_file("vault_link/new.txt", &b"x"[..]).await, Err(FsError::Denylisted)));
    assert!(matches!(fs.write_file("vault_link/sub/new.txt", &b"x"[..]).await, Err(FsError::Denylisted)));
    assert!(matches!(fs.open("vault_link/token", read_write), Err(FsError::Denylisted)));
    assert!(matches!(fs.open("vault_link/new.txt", create), Err(FsError::Denylisted)));
    assert!(matches!(fs.open("vault_link/new.txt", create_new), Err(FsError::Denylisted)));
    assert!(matches!(fs.create_directory("sub", "vault_link").await, Err(FsError::Denylisted)));
    assert!(matches!(fs.delete("vault_link/token").await, Err(FsError::Denylisted)));
    assert!(matches!(fs.chmod("vault_link/token", 0o777).await, Err(FsError::Denylisted)));
    assert!(matches!(fs.rename("vault_link/token", "stolen").await, Err(FsError::Denylisted)));
    assert!(matches!(fs.rename("data/free.txt", "vault_link/moved.txt").await, Err(FsError::Denylisted)));
    assert!(matches!(fs.copy("vault_link/token").await, Err(FsError::Denylisted)));
    assert!(matches!(fs.symlink("data/free.txt", "vault_link/l"), Err(FsError::Denylisted)));
    assert!(matches!(fs.compress("vault_link", &[]).await, Err(FsError::Denylisted)));
    let names: Vec<_> = fs::read_dir(env.path("vault")).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, vec![std::ffi::OsString::from("token")]);
    assert_eq!(env.read("vault/token"), "token");
    assert_eq!(mode_of(&env.path("vault/token")), token_mode);
    assert_eq!(env.read("data/free.txt"), "free");
    assert!(!env.exists("stolen"));

    // A link whose own name is denied stays refused, whatever its target.
    symlink("free.txt", env.path("data/secret.txt")).unwrap();
    assert!(matches!(fs.write_file("data/secret.txt", &b"x"[..]).await, Err(FsError::Denylisted)));
    assert_eq!(env.read("data/free.txt"), "free");

    // Reading is not restricted by the denylist, directly or through a link.
    let (_, stat) = fs.open_read("link").await.unwrap();
    assert_eq!(stat.size, 3);
    let mut content = String::new();
    fs.open("vault_link/token", read).unwrap().read_to_string(&mut content).unwrap();
    assert_eq!(content, "token");

    // Links whose name and target are both allowed keep working.
    fs.write_file("free_link", &b"updated"[..]).await.unwrap();
    assert_eq!(env.read("data/free.txt"), "updated");
    assert!(fs::symlink_metadata(env.path("free_link")).unwrap().file_type().is_symlink());
    fs.open("free_link", read_write).unwrap().write_all(b"U").unwrap();
    assert_eq!(env.read("data/free.txt"), "Updated");
    fs.write_file("data_link/new.txt", &b"new"[..]).await.unwrap();
    assert_eq!(env.read("data/new.txt"), "new");
    fs.copy("data_link/new.txt").await.unwrap();
    fs.rename("data_link/new copy.txt", "data_link/sub/renamed.txt").await.unwrap();
    assert_eq!(env.read("data/sub/renamed.txt"), "new");
    fs.create_directory("made", "data_link/sub").await.unwrap();
    assert!(env.path("data/sub/made").is_dir());
    fs.chmod("data_link/new.txt", 0o600).await.unwrap();
    assert_eq!(mode_of(&env.path("data/new.txt")), 0o600);
    fs.symlink("new.txt", "data_link/alias").unwrap();
    fs.delete("data_link/new.txt").await.unwrap();
    assert!(!env.exists("data/new.txt"));
    // A link to a denied file is an entry of its own: moving, chmodding
    // (a no-op) or removing it never touches its target.
    fs.chmod("link", 0o777).await.unwrap();
    fs.rename("link", "moved_link").await.unwrap();
    fs.delete("moved_link").await.unwrap();
    assert_eq!(env.read("secret.txt"), "key");

    // The daemon's own writes ignore the denylist.
    fs.write_file_trusted("data/nested_link", &b"rewritten"[..]).await.unwrap();
    assert_eq!(env.read("secret.txt"), "rewritten");
}
both_resolvers!(denylist_through_symlinks);

async fn denylist_archive_symlinked_parents(userspace: bool) {
    let env = env();
    // Anchored: the entry names below (`out/up/config.yml`...) are allowed,
    // only the files they would reach through `up` are denied.
    let fs = env.fs_with(userspace, 0, &["/config.yml", "/vault/"]);
    env.write("config.yml", "a: 1");
    env.write("vault/token", "token");
    env.write("data/keep.txt", "keep");
    fs::set_permissions(env.path("vault"), fs::Permissions::from_mode(0o700)).unwrap();
    symlink("vault", env.path("vault_link")).unwrap();
    symlink("data", env.path("data_link")).unwrap();

    let mut builder = tar::Builder::new(Vec::new());
    // A link to the root (the parent of the extraction directory), then
    // entries named through it.
    tar_raw(&mut builder, "up", tar::EntryType::Symlink, b"", Some(".."), 0o777);
    tar_file(&mut builder, "up/config.yml", b"pwned", 0o644);
    tar_file(&mut builder, "up/vault/token", b"pwned", 0o644);
    tar_file(&mut builder, "up/new.txt", b"pwned", 0o644);
    tar_dir(&mut builder, "up/vault");
    // A link to a directory that is not denied is not written through either.
    tar_raw(&mut builder, "side", tar::EntryType::Symlink, b"", Some("../data"), 0o777);
    tar_file(&mut builder, "side/new.txt", b"pwned", 0o644);
    tar_file(&mut builder, "ok/file.txt", b"ok", 0o644);
    let tar = builder.into_inner().unwrap();

    let assert_untouched = || {
        assert_eq!(env.read("config.yml"), "a: 1");
        assert_eq!(env.read("vault/token"), "token");
        assert_eq!(mode_of(&env.path("vault")), 0o700);
        assert!(!env.exists("new.txt") && !env.exists("data/new.txt"));
    };
    env.write("out/evil.tar", &tar);
    fs.decompress("out", "evil.tar").await.unwrap();
    assert_untouched();
    assert!(fs::symlink_metadata(env.path("out/up")).unwrap().file_type().is_symlink());
    assert!(fs::symlink_metadata(env.path("out/side")).unwrap().file_type().is_symlink());
    assert_eq!(env.read("out/ok/file.txt"), "ok");

    // Trusted restores never write through a link either.
    archive::extract_tar_gz(&fs, "restore", Cursor::new(gz(&tar))).unwrap();
    assert_untouched();
    assert_eq!(env.read("restore/ok/file.txt"), "ok");

    // The extraction directory may be a link: entries are checked against
    // the directory they really land in.
    let mut builder = tar::Builder::new(Vec::new());
    tar_file(&mut builder, "new.txt", b"new", 0o644);
    tar_file(&mut builder, "sub/new.txt", b"new", 0o644);
    let plain = builder.into_inner().unwrap();
    env.write("vault/plain.tar", &plain);
    fs.decompress("vault_link", "plain.tar").await.unwrap();
    assert!(!env.exists("vault/new.txt") && !env.exists("vault/sub"));
    env.write("data/plain.tar", &plain);
    fs.decompress("data_link", "plain.tar").await.unwrap();
    assert_eq!(env.read("data/new.txt"), "new");
    assert_eq!(env.read("data/sub/new.txt"), "new");
}
both_resolvers!(denylist_archive_symlinked_parents);

async fn denylist_archive_hard_links(userspace: bool) {
    let env = env();
    let fs = env.fs_with(userspace, 0, &["config.yml", "vault/"]);
    env.write("config.yml", "a: 1");
    env.write("plugins/config.yml", "b: 2");
    env.write("vault/token", "token");
    env.write("free.txt", "free");
    symlink("vault", env.path("vault_link")).unwrap();

    let mut builder = tar::Builder::new(Vec::new());
    tar_raw(&mut builder, "hl", tar::EntryType::Link, b"", Some("config.yml"), 0o644);
    tar_raw(&mut builder, "plugins/hl", tar::EntryType::Link, b"", Some("plugins/config.yml"), 0o644);
    tar_raw(&mut builder, "token_hl", tar::EntryType::Link, b"", Some("vault_link/token"), 0o644);
    tar_raw(&mut builder, "free_hl", tar::EntryType::Link, b"", Some("free.txt"), 0o644);
    env.write("links.tar", builder.into_inner().unwrap());
    fs.decompress("/", "links.tar").await.unwrap();
    for refused in ["hl", "plugins/hl", "token_hl"] {
        assert!(!env.exists(refused), "{refused}");
    }
    // A hard link to a file that is not denied is still created.
    let ino = |rel: &str| fs::metadata(env.path(rel)).unwrap().ino();
    assert_eq!(ino("free_hl"), ino("free.txt"));
    assert_eq!(env.read("config.yml"), "a: 1");
    assert_eq!(env.read("plugins/config.yml"), "b: 2");
}
both_resolvers!(denylist_archive_hard_links);

async fn remove_empty_dir(userspace: bool) {
    let env = env();
    let fs = env.fs_with(userspace, 0, &["locked/"]);
    env.write("full/file.txt", "data");
    fs::create_dir_all(env.path("empty")).unwrap();
    fs::create_dir_all(env.path("locked")).unwrap();
    symlink("full", env.path("link")).unwrap();
    assert!(matches!(fs.remove_empty_dir("/full"), Err(FsError::BadRequest(_))));
    assert_eq!(env.read("full/file.txt"), "data");
    // A symlink is not a directory to remove, even when it points at one.
    assert!(fs.remove_empty_dir("/link").is_err());
    assert!(env.path("full").is_dir());
    assert!(matches!(fs.remove_empty_dir("/locked"), Err(FsError::Denylisted)));
    assert!(matches!(fs.remove_empty_dir("/"), Err(FsError::BadRequest(_))));
    fs.remove_empty_dir("/empty").unwrap();
    assert!(!env.path("empty").exists());
    env.assert_outside_untouched();
}

both_resolvers!(remove_empty_dir);
