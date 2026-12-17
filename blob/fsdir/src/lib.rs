//! The directory behind the `fs` blob drivers: the blob port over a local directory. It is the shared library of
//! `blob/fs` (the driver that writes) and `blob/fsreadonly` (the driver that only reads the same directory), so that
//! neither requires the other.
//!
//! - `create` is the fence: the bytes go to a temporary file in the target's directory, are
//!   fsynced, then `link()`ed to the name, which fails if the name exists, and the directory is
//!   fsynced. Of many racing creators exactly one wins.
//! - `put` overwrites only a pointer, under an entity tag. Which objects are pointers is the host's: it
//!   declares their last segments with [`Fs::with_pointers`]; with none declared, every object is
//!   written once and every `put` is refused.
//! - Every path is checked textually and then opened with `openat2(RESOLVE_NO_SYMLINKS |
//!   RESOLVE_BENEATH)` below the root, so no `..`, absolute path or symlink leaves it.
//! - Where `openat2` answers `ENOSYS` (systemd's `RestrictSUIDSGID=yes` makes its seccomp filter
//!   do so, and so does a kernel older than 5.6) and only then, the same path is walked one
//!   component at a time with `openat(O_NOFOLLOW)`, which refuses the same things: see
//!   [`open_nosymlinks`]. Any other error of `openat2` is the answer.

pub mod service;

use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

/// The most pointer names a host may declare.
pub const MAX_POINTERS: usize = 64;

/// The most segments of a path (`blob/docs/blob-port.md`); a prefix counts its last, partial segment. It also bounds how deep
/// `list` and `sweep` go, and so how many directories they hold open: one a level.
pub const MAX_DEPTH: usize = 32;

const FILE_MODE: u32 = 0o640;
const DIR_MODE: u32 = 0o750;
const MAX_PATH: usize = 1024;
const MAX_PAGE: usize = 10_000;
const DEFAULT_PAGE: usize = 1000;
/// Temporary files start with a dot; no valid path segment does, and `list` skips them.
const TMP: &str = ".tmp-";
/// A temporary file written to less than this long ago may be a live writer's, of this process or of another one on the same
/// root: `sweep` leaves it.
const TMP_AGE: Duration = Duration::from_secs(3600);

/// Why an operation was refused. [`service`] turns each into a Connect code and reason.
#[derive(Debug)]
pub enum Error {
    /// `create` found the path in use.
    Taken,
    /// No such object.
    Absent,
    /// A conditional `put` found another entity tag, or an object where none was wanted.
    Version,
    /// `put` on a path that is not a pointer.
    Rule,
    /// The path or the page token is not acceptable.
    Path,
    /// The filesystem failed.
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Taken => f.write_str("taken"),
            Self::Absent => f.write_str("absent"),
            Self::Version => f.write_str("version"),
            Self::Rule => f.write_str("rule"),
            Self::Path => f.write_str("path"),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Errno> for Error {
    fn from(e: Errno) -> Self {
        match e {
            Errno::NOENT => Self::Absent,
            // ELOOP and EXDEV are what RESOLVE_NO_SYMLINKS and RESOLVE_BENEATH answer.
            Errno::LOOP | Errno::XDEV | Errno::NOTDIR | Errno::ISDIR => Self::Path,
            e => Self::Io(e.into()),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

type Result<T> = std::result::Result<T, Error>;

/// A blob directory. Cheap to clone; clones share the lock that orders conditional puts.
#[derive(Clone)]
pub struct Fs {
    root: Arc<OwnedFd>,
    puts: Arc<Mutex<()>>,
    pointers: Arc<Vec<String>>,
}

impl Fs {
    /// Opens `root`, which must be a directory (not a symlink), owned by this process's uid and
    /// closed to others (mode no wider than 0750). It is checked at every start.
    ///
    /// # Errors
    ///
    /// Fails when the root is missing, is not such a directory, or cannot be opened.
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        Self::open_owned_by(root, rustix::process::geteuid().as_raw())
    }

    /// Opens `root` for a driver that only reads it: the directory belongs to `owner`, the uid of
    /// the driver that writes it, and this process reads it through the group of that driver (the
    /// files are 0640 and the directories 0750). The other checks are those of [`Fs::open`]. The type
    /// does not stop a caller from calling `create` or `put`; the read-only driver's service never
    /// does, and the volume it mounts is read-only.
    ///
    /// # Errors
    ///
    /// Fails when the root is missing, is not a directory of `owner` closed to others, or cannot
    /// be opened.
    pub fn open_read_only(root: &Path, owner: u32) -> anyhow::Result<Self> {
        Self::open_owned_by(root, owner)
    }

    fn open_owned_by(root: &Path, owner: u32) -> anyhow::Result<Self> {
        use anyhow::{Context, bail};
        let m = std::fs::symlink_metadata(root).context("the blob root")?;
        if !m.is_dir() {
            bail!("the blob root is not a directory (a symlink is refused)");
        }
        if m.uid() != owner {
            bail!(
                "the blob root is owned by uid {}, not by uid {owner}",
                m.uid()
            );
        }
        if m.mode() & !(0o40000 | DIR_MODE) != 0 {
            bail!(
                "the blob root has mode {:o}, wider than {DIR_MODE:o}",
                m.mode() & 0o7777
            );
        }
        let fd = rustix::fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("open the blob root")?;
        Ok(Self {
            root: Arc::new(fd),
            puts: Arc::default(),
            pointers: Arc::default(),
        })
    }

    /// Declares the pointers: the last path segments of the objects that `put` may overwrite, under
    /// any prefix. Every other object is written once. A name follows the rules of a path segment
    /// (not empty, no leading dot, no `/` or NUL, at most 255 bytes); at most [`MAX_POINTERS`] names.
    /// The set replaces any set declared before; an empty set leaves no pointer.
    ///
    /// # Errors
    ///
    /// [`Error::Path`] when a name is not a segment or there are too many.
    pub fn with_pointers<I, S>(mut self, names: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut set: Vec<String> = names.into_iter().map(Into::into).collect();
        if set.len() > MAX_POINTERS || !set.iter().all(|n| pointer_name(n)) {
            return Err(Error::Path);
        }
        set.sort();
        set.dedup();
        self.pointers = Arc::new(set);
        Ok(self)
    }

    /// The declared pointer names, sorted.
    #[must_use]
    pub fn pointers(&self) -> &[String] {
        &self.pointers
    }

    /// Removes the temporary files a crash left behind: regular files named as `create` and `put`
    /// name them (`.tmp-` and 32 hex digits) or as earlier releases did (`.tmp-<digits>-<digits>`), last
    /// written more than an hour ago, nothing else. A younger one may be a live write of this
    /// process or of another driver on the same root, so it stays; a file that is gone by the time
    /// it is removed is not an error. It goes no deeper than a path can ([`MAX_DEPTH`]) and holds
    /// one directory open a level. Only `serve` calls it; `check` must not. Returns how many it
    /// removed.
    ///
    /// # Errors
    ///
    /// Fails, at the first such error, when a directory cannot be read or a file cannot be removed.
    pub fn sweep(&self) -> Result<usize> {
        sweep_dir(&self.root, 0, SystemTime::now())
    }

    /// Writes `data` at `path` if nothing is there; returns the entity tag.
    ///
    /// # Errors
    ///
    /// [`Error::Taken`] when the path exists.
    pub fn create(&self, path: &str, data: &[u8]) -> Result<String> {
        let (dirs, name) = split(&segments(path, false)?);
        let d = self.dir(&dirs, true)?;
        link_new(&d, name, data)
    }

    /// Overwrites a pointer when its entity tag is `if_match`; an empty `if_match` means the
    /// pointer must be absent.
    ///
    /// # Errors
    ///
    /// [`Error::Rule`] on a path that is not a pointer, [`Error::Version`] on another tag.
    pub fn put(&self, path: &str, data: &[u8], if_match: &str) -> Result<String> {
        let parts = segments(path, false)?;
        let (dirs, name) = split(&parts);
        if !self.pointers.iter().any(|p| p == name) {
            return Err(Error::Rule);
        }
        let d = self.dir(&dirs, true)?;
        if if_match.is_empty() {
            return match link_new(&d, name, data) {
                Err(Error::Taken) => Err(Error::Version),
                r => r,
            };
        }
        // Compare and replace are one step: the mutex orders the threads of this process, the
        // flock on the root orders processes (a second driver on the same directory).
        let _held = self.puts.lock().map_err(|_| Error::Version)?;
        let _flock = Flock::take(&self.root)?;
        match self.get(path) {
            Ok((_, tag)) if tag == if_match => {}
            Ok(_) | Err(Error::Absent) => return Err(Error::Version),
            Err(e) => return Err(e),
        }
        let (tmp, tag) = write_tmp(&d, data)?;
        let moved = rustix::fs::renameat(&d, tmp.as_str(), &d, name).map_err(Error::from);
        if moved.is_err() {
            let _ = rustix::fs::unlinkat(&d, tmp.as_str(), AtFlags::empty());
        }
        moved?;
        rustix::fs::fsync(&d)?;
        Ok(tag)
    }

    /// Reads an object and its entity tag.
    ///
    /// # Errors
    ///
    /// [`Error::Absent`] when there is none, or when what is there is not a regular file.
    pub fn get(&self, path: &str) -> Result<(Vec<u8>, String)> {
        segments(path, false)?;
        // Non-blocking, so that the open of a FIFO answers at once instead of waiting for a writer
        // that may never come; a socket answers ENXIO. Only a regular file is read, with the flag
        // cleared (a regular file ignores it, but the read must not depend on that).
        let fd = match open_beneath(
            &self.root,
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY,
        ) {
            Ok(fd) => fd,
            Err(Errno::NXIO) => return Err(Error::Absent),
            Err(e) => return Err(e.into()),
        };
        let mut f = File::from(fd);
        if !f.metadata()?.is_file() {
            return Err(Error::Absent);
        }
        rustix::fs::fcntl_setfl(
            &f,
            rustix::fs::fcntl_getfl(&f)?.difference(OFlags::NONBLOCK),
        )?;
        let mut data = Vec::new();
        f.read_to_end(&mut data)?;
        let tag = etag(&data);
        Ok((data, tag))
    }

    /// One page of the paths that start with `prefix`, in byte order, after `token` (the last
    /// path of the previous page). The token of the next page is empty on the last page.
    ///
    /// The walk visits the tree in byte order of the whole path and stops when it has one path
    /// more than the page; it opens no directory whose paths all sort at or before the token, or
    /// lie outside the prefix, or below [`MAX_DEPTH`]. So a page costs what it answers plus the
    /// directories on its way, and holds one directory open a level.
    ///
    /// # Errors
    ///
    /// [`Error::Path`] for a prefix, token or page size that is not acceptable.
    pub fn list(&self, prefix: &str, after: &str, page_size: i32) -> Result<(Vec<String>, String)> {
        let size = match usize::try_from(page_size).map_err(|_| Error::Path)? {
            0 => DEFAULT_PAGE,
            n => n.min(MAX_PAGE),
        };
        let parts = segments(prefix, true)?;
        // Everything up to the last '/' is a directory to walk; the rest filters its entries.
        let (dirs, rest) = split(&parts);
        let mut page = Page {
            after,
            want: size + 1,
            found: Vec::new(),
        };
        match self.dir(&dirs, false) {
            Ok(d) => walk(&d, &dirs.join("/"), dirs.len(), rest, &mut page)?,
            Err(Error::Absent) => {}
            Err(e) => return Err(e),
        }
        let mut found = page.found;
        let more = found.len() > size;
        found.truncate(size);
        let next = if more {
            found.last().cloned().unwrap_or_default()
        } else {
            String::new()
        };
        Ok((found, next))
    }

    /// Opens (and with `make`, creates) the directory below the root, refusing symlinks.
    fn dir(&self, parts: &[&str], make: bool) -> Result<OwnedFd> {
        let mut cur = self.root.try_clone()?;
        for part in parts {
            if make {
                match rustix::fs::mkdirat(&cur, *part, Mode::from_raw_mode(DIR_MODE)) {
                    Ok(()) => {
                        // A new directory must outlive a crash, and so must its entry.
                        let new = open_dir(&cur, part)?;
                        rustix::fs::fchmod(&new, Mode::from_raw_mode(DIR_MODE))?;
                        rustix::fs::fsync(&cur)?;
                        cur = new;
                        continue;
                    }
                    Err(Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            cur = open_dir(&cur, part)?;
        }
        Ok(cur)
    }
}

/// Opens `path` below `parent` and follows no symlink on the way: `openat2` where the system
/// has it, the walk of [`open_nosymlinks`] where it answers `ENOSYS` and for no other error.
fn open_beneath(
    parent: &OwnedFd,
    path: &str,
    flags: OFlags,
) -> std::result::Result<OwnedFd, Errno> {
    let first = {
        #[cfg(test)]
        let refused = tests::OPENAT2_REFUSED.get();
        #[cfg(not(test))]
        let refused = false;
        if refused {
            // The seccomp filter's answer, for the tests of the fallback.
            Err(Errno::NOSYS)
        } else {
            rustix::fs::openat2(
                parent,
                path,
                flags | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
            )
        }
    };
    or_fallback(first, || open_nosymlinks(parent, path, flags))
}

/// `first`, unless it is `ENOSYS`: only then is `fallback` tried. An `EPERM`, an `ELOOP` or any
/// other error is the answer and must not be asked again by another road.
fn or_fallback<T>(
    first: std::result::Result<T, Errno>,
    fallback: impl FnOnce() -> std::result::Result<T, Errno>,
) -> std::result::Result<T, Errno> {
    match first {
        Err(Errno::NOSYS) => fallback(),
        other => other,
    }
}

/// What `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH)` does, with `openat` only: every component
/// is opened from the one before with `O_NOFOLLOW`, the ones before the last also with
/// `O_DIRECTORY`. A symlink is refused wherever it stands (`ELOOP` or `ENOTDIR`), an absolute
/// path, `..` and an empty component are refused (`EXDEV`) before any open, so no step can leave
/// `parent`, and no race can put a link in the way and be followed.
fn open_nosymlinks(
    parent: &OwnedFd,
    path: &str,
    flags: OFlags,
) -> std::result::Result<OwnedFd, Errno> {
    let parts: Vec<&str> = path.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err(Errno::XDEV);
    }
    let Some((last, dirs)) = parts.split_last() else {
        return Err(Errno::XDEV);
    };
    let mut cur = parent
        .try_clone()
        .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))?;
    for part in dirs {
        cur = rustix::fs::openat(
            &cur,
            *part,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
    }
    rustix::fs::openat(
        &cur,
        *last,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// An exclusive `flock` on a directory, released on drop.
struct Flock<'a>(&'a OwnedFd);

impl<'a> Flock<'a> {
    fn take(fd: &'a OwnedFd) -> Result<Self> {
        loop {
            match rustix::fs::flock(fd, rustix::fs::FlockOperation::LockExclusive) {
                Ok(()) => return Ok(Self(fd)),
                Err(Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Drop for Flock<'_> {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(self.0, rustix::fs::FlockOperation::Unlock);
    }
}

fn open_dir(parent: &OwnedFd, name: &str) -> Result<OwnedFd> {
    Ok(open_beneath(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY,
    )?)
}

/// The segments of a path. A path has no empty, dot-led or NUL-holding segment, so `..`, `.`, `//`
/// and an absolute path are all refused, and at most [`MAX_DEPTH`] segments. A prefix may end in a partial (or empty) segment,
/// which counts.
fn segments(path: &str, prefix: bool) -> Result<Vec<&str>> {
    if path.len() > MAX_PATH {
        return Err(Error::Path);
    }
    let parts: Vec<&str> = path.split('/').collect();
    let n = parts.len();
    let ok = |i: usize, s: &str| {
        let partial = prefix && i == n - 1;
        (partial || !s.is_empty()) && !s.starts_with('.') && s.len() <= 255 && !s.contains('\0')
    };
    if n > MAX_DEPTH || !parts.iter().enumerate().all(|(i, s)| ok(i, s)) {
        return Err(Error::Path);
    }
    Ok(parts)
}

/// Whether `name` may be declared as a pointer: one path segment.
fn pointer_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && segments(name, false).is_ok()
}

/// The directories and the last segment.
fn split<'a>(parts: &[&'a str]) -> (Vec<&'a str>, &'a str) {
    match parts.split_last() {
        Some((last, dirs)) => (dirs.to_vec(), last),
        None => (Vec::new(), ""),
    }
}

/// The entity tag: the SHA-384 of the content, in hex. A tag that depends
/// on the content only cannot repeat for two contents, whatever the inode or clock does.
fn etag(data: &[u8]) -> String {
    hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, data).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Writes `data` to a fresh temporary file in `d`, fsynced, mode 0640; returns its name and tag.
/// The name is `.tmp-` and 128 random bits in hex, so that no two writers share one, whatever
/// their processes (two pid namespaces on one volume have equal pids).
fn write_tmp(d: &OwnedFd, data: &[u8]) -> Result<(String, String)> {
    let mut random = [0u8; 16];
    aws_lc_rs::rand::fill(&mut random)
        .map_err(|_| Error::Io(std::io::Error::other("no random bytes")))?;
    let tmp = format!("{TMP}{}", hex(&random));
    let fd = rustix::fs::openat(
        d,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(FILE_MODE),
    )?;
    let mut f = File::from(fd);
    let written = (|| -> std::io::Result<()> {
        f.set_permissions(std::fs::Permissions::from_mode(FILE_MODE))?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    match written {
        Ok(()) => Ok((tmp, etag(data))),
        Err(e) => {
            let _ = rustix::fs::unlinkat(d, tmp.as_str(), AtFlags::empty());
            Err(e.into())
        }
    }
}

/// The create-if-absent (the write-once fence): link the synced temporary file to `name`, then sync `d`.
fn link_new(d: &OwnedFd, name: &str, data: &[u8]) -> Result<String> {
    let (tmp, tag) = write_tmp(d, data)?;
    let linked = rustix::fs::linkat(d, tmp.as_str(), d, name, AtFlags::empty());
    let _ = rustix::fs::unlinkat(d, tmp.as_str(), AtFlags::empty());
    match linked {
        Ok(()) => {
            rustix::fs::fsync(d)?;
            Ok(tag)
        }
        Err(Errno::EXIST) => Err(Error::Taken),
        Err(e) => Err(e.into()),
    }
}

/// The entries of `d` (but `.` and `..`) whose names are UTF-8, with their types, read to the end.
/// The descriptor of the directory stream is closed before this returns, so that a walk holds one
/// descriptor a level: the directory's own.
fn entries(d: &OwnedFd) -> Result<Vec<(String, FileType)>> {
    let mut out = Vec::new();
    for entry in Dir::read_from(d)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if name != "." && name != ".." {
            out.push((name.to_owned(), entry.file_type()));
        }
    }
    Ok(out)
}

/// What a page of `list` asks for and has found so far.
struct Page<'a> {
    /// The page token: only paths after it.
    after: &'a str,
    /// One more than the page size: the walk stops when it has found as many.
    want: usize,
    /// The paths found, in byte order.
    found: Vec<String>,
}

/// Collects the regular files below `d`, the directory `rel` of `depth` segments, into `page` in
/// byte order of the whole path, until the page is full. Dot names and everything that is not a
/// file or a directory are skipped; `only` filters the first level.
///
/// Byte order of the whole path is not the order of the names: below a directory `a` every path
/// starts with `a/`, and `-` sorts before `/`, so the file `a-b` comes before them. The entries of
/// a level are therefore sorted by their path, with a `/` after a directory's. Every path below a
/// directory starts with that key, so when the key sorts before the token and is not a start of
/// it, the whole subtree is at or before the token and is not opened. A directory whose children
/// would be deeper than [`MAX_DEPTH`] holds no path and is not entered either.
fn walk(d: &OwnedFd, rel: &str, depth: usize, only: &str, page: &mut Page<'_>) -> Result<()> {
    // (the path, or the path and a `/` for a directory; the name; whether it is a directory)
    let mut next: Vec<(String, String, bool)> = Vec::new();
    for (name, kind) in entries(d)? {
        if name.starts_with('.') || !name.starts_with(only) {
            continue;
        }
        let path = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        match kind {
            FileType::RegularFile if path.as_str() > page.after => next.push((path, name, false)),
            FileType::Directory if depth + 1 < MAX_DEPTH => {
                let key = format!("{path}/");
                if key.as_str() > page.after || page.after.starts_with(&key) {
                    next.push((key, name, true));
                }
            }
            _ => {}
        }
    }
    next.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (key, name, dir) in next {
        if page.found.len() >= page.want {
            break;
        }
        if dir {
            let path = &key[..key.len() - 1];
            walk(&open_dir(d, &name)?, path, depth + 1, "", page)?;
        } else {
            page.found.push(key);
        }
    }
    Ok(())
}

/// True for the names of temporary files: `.tmp-` and 32 lower-case hex digits, which
/// [`write_tmp`] makes, and `.tmp-<digits>-<digits>`, which earlier releases made.
fn is_tmp(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let Some(rest) = name.strip_prefix(TMP) else {
        return false;
    };
    (rest.len() == 32 && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        || rest
            .split_once('-')
            .is_some_and(|(pid, n)| digits(pid) && digits(n))
}

/// Removes the old temporary files below `d`, a directory of `depth` segments; see [`Fs::sweep`].
fn sweep_dir(d: &OwnedFd, depth: usize, now: SystemTime) -> Result<usize> {
    let mut removed = 0;
    for (name, kind) in entries(d)? {
        match kind {
            FileType::RegularFile if is_tmp(&name) && older(d, &name, now)? => {
                match rustix::fs::unlinkat(d, name.as_str(), AtFlags::empty()) {
                    Ok(()) => removed += 1,
                    // Another driver's sweep, or the writer itself, was first.
                    Err(Errno::NOENT) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            // A temporary file lies beside its object, so a directory whose children would be
            // deeper than a path holds none.
            FileType::Directory if !name.starts_with('.') && depth + 1 < MAX_DEPTH => {
                removed += sweep_dir(&open_dir(d, &name)?, depth + 1, now)?;
            }
            _ => {}
        }
    }
    Ok(removed)
}

/// Whether the file `name` in `d` was last written more than [`TMP_AGE`] before `now`. A file that
/// is gone is not; nor is one written after `now` (a clock that went back).
fn older(d: &OwnedFd, name: &str, now: SystemTime) -> Result<bool> {
    let fd = match rustix::fs::openat(
        d,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let written = File::from(fd).metadata()?.modified()?;
    Ok(now.duration_since(written).is_ok_and(|age| age > TMP_AGE))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// Set, `openat2` answers `ENOSYS` on this thread, as it does under `RestrictSUIDSGID=yes`.
        pub(super) static OPENAT2_REFUSED: Cell<bool> = const { Cell::new(false) };
    }

    /// Runs `body` once with `openat2` as the system has it and once with `ENOSYS` answered, so
    /// each case holds on both roads.
    fn both(body: impl Fn()) {
        for refused in [false, true] {
            OPENAT2_REFUSED.set(refused);
            body();
        }
        OPENAT2_REFUSED.set(false);
    }

    fn root() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        t
    }

    fn is_path_error(e: &Error) -> bool {
        matches!(e, Error::Path)
    }

    #[test]
    fn the_fallback_road_reads_what_it_wrote() {
        both(|| {
            let t = root();
            let fs = Fs::open(t.path()).unwrap();
            let tag = fs.create("a/b/c", b"hello").unwrap();
            let (data, got) = fs.get("a/b/c").unwrap();
            assert_eq!(data, b"hello");
            assert_eq!(got, tag);
            assert!(matches!(fs.get("a/b/none"), Err(Error::Absent)));
            assert!(matches!(fs.get("none/b/c"), Err(Error::Absent)));
            assert_eq!(fs.list("a/", "", 10).unwrap().0, vec!["a/b/c".to_owned()]);
        });
    }

    #[test]
    fn a_symlink_to_a_file_in_the_root_is_refused_on_both_roads() {
        both(|| {
            let t = root();
            let fs = Fs::open(t.path()).unwrap();
            fs.create("real", b"x").unwrap();
            std::os::unix::fs::symlink("real", t.path().join("link")).unwrap();
            assert!(is_path_error(&fs.get("link").unwrap_err()));
        });
    }

    #[test]
    fn a_symlink_that_leaves_the_root_is_refused_as_the_file_and_as_a_directory() {
        both(|| {
            let out = tempfile::tempdir().unwrap();
            std::fs::write(out.path().join("secret"), b"s").unwrap();
            let t = root();
            let fs = Fs::open(t.path()).unwrap();
            std::os::unix::fs::symlink(out.path().join("secret"), t.path().join("file")).unwrap();
            std::os::unix::fs::symlink(out.path(), t.path().join("dir")).unwrap();
            std::os::unix::fs::symlink("../", t.path().join("up")).unwrap();
            assert!(is_path_error(&fs.get("file").unwrap_err()));
            assert!(is_path_error(&fs.get("dir/secret").unwrap_err()));
            assert!(is_path_error(&fs.get("up/secret").unwrap_err()));
            // A create through a link in the path must not write outside either.
            assert!(is_path_error(&fs.create("dir/new", b"x").unwrap_err()));
            assert!(!out.path().join("new").exists());
        });
    }

    #[test]
    fn dot_dot_absolute_and_empty_components_are_refused_before_any_open() {
        both(|| {
            let t = root();
            let fs = Fs::open(t.path()).unwrap();
            fs.create("a/b", b"x").unwrap();
            for p in ["../x", "a/../a/b", "/a/b", "a//b", "a/./b", "a/.."] {
                assert!(is_path_error(&fs.get(p).unwrap_err()), "{p}");
            }
            // The fallback itself, called with the paths the textual check would have stopped.
            for p in ["..", "../x", "/etc/passwd", "a/../b", "a//b", ".", ""] {
                assert_eq!(
                    open_nosymlinks(&fs.root, p, OFlags::RDONLY).err(),
                    Some(Errno::XDEV),
                    "{p:?}"
                );
            }
        });
    }

    #[test]
    fn the_walk_refuses_a_symlink_in_every_position() {
        let t = root();
        let fs = Fs::open(t.path()).unwrap();
        std::fs::create_dir_all(t.path().join("a/b")).unwrap();
        std::fs::write(t.path().join("a/b/f"), b"x").unwrap();
        std::os::unix::fs::symlink("a", t.path().join("first")).unwrap();
        std::os::unix::fs::symlink("b", t.path().join("a/mid")).unwrap();
        std::os::unix::fs::symlink("f", t.path().join("a/b/last")).unwrap();
        let open = |p: &str| open_nosymlinks(&fs.root, p, OFlags::RDONLY);
        assert!(open("a/b/f").is_ok());
        for p in ["first/b/f", "a/mid/f", "a/b/last"] {
            let e = open(p).err().unwrap();
            assert!(matches!(e, Errno::LOOP | Errno::NOTDIR), "{p}: {e:?}");
        }
    }

    #[test]
    fn a_fifo_is_refused_as_a_directory_of_the_path_on_both_roads() {
        both(|| {
            let t = root();
            let fs = Fs::open(t.path()).unwrap();
            rustix::fs::mknodat(
                rustix::fs::CWD,
                t.path().join("pipe"),
                FileType::Fifo,
                Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
            // As a directory in the path it is refused without being opened.
            assert!(is_path_error(&fs.get("pipe/x").unwrap_err()));
            // As the object, `get` opens it for reading: it must not be reached with a writer
            // missing. The open below is non-blocking, as the walk passes `flags` through.
            let fd = open_beneath(&fs.root, "pipe", OFlags::RDONLY | OFlags::NONBLOCK).unwrap();
            assert!(!File::from(fd).metadata().unwrap().is_file());
        });
    }

    /// The depth of a path in the blob port (`blob/docs/blob-port.md`), spelled here so that the tests pin the number of the
    /// contract rather than the constant.
    const DEPTH: usize = 32;

    /// A path of `n` segments: `n - 1` directories `d1`..`d<n-1>`, then `leaf` (an empty leaf makes a prefix that ends in `/`).
    fn deep(n: usize, leaf: &str) -> String {
        let mut parts: Vec<String> = (1..n).map(|i| format!("d{i}")).collect();
        parts.push(leaf.to_owned());
        parts.join("/")
    }

    /// Ages a file two hours, past the bound of the sweep.
    fn age(path: &Path) {
        let f = File::options().write(true).open(path).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600))
            .unwrap();
    }

    #[test]
    fn a_path_at_the_maximum_depth_is_created_listed_and_swept() {
        both(|| {
            let t = root();
            let fs = Fs::open(t.path()).unwrap();
            let path = deep(DEPTH, "f");
            let tag = fs.create(&path, b"deep").unwrap();
            assert_eq!(fs.get(&path).unwrap(), (b"deep".to_vec(), tag));
            assert_eq!(fs.list("", "", 0).unwrap().0, vec![path.clone()]);
            let dir = deep(DEPTH, "");
            assert_eq!(fs.list(&dir, "", 0).unwrap().0, vec![path.clone()]);
            // One segment more is refused, whatever the call.
            let over = deep(DEPTH + 1, "f");
            assert!(is_path_error(&fs.create(&over, b"x").unwrap_err()));
            assert!(is_path_error(&fs.get(&over).unwrap_err()));
            assert!(is_path_error(
                &fs.list(&deep(DEPTH + 1, ""), "", 0).unwrap_err()
            ));
            // A temporary file that a crash left beside the deepest object is swept.
            let tmp = t.path().join(&dir).join(".tmp-1-1");
            std::fs::write(&tmp, b"t").unwrap();
            age(&tmp);
            assert_eq!(fs.sweep().unwrap(), 1);
            assert!(!tmp.exists());
        });
    }

    #[test]
    fn a_tree_deeper_than_the_cap_made_by_hand_is_neither_listed_nor_swept() {
        let t = root();
        let fs = Fs::open(t.path()).unwrap();
        let below = t.path().join("h").join(deep(DEPTH + 8, ""));
        std::fs::create_dir_all(&below).unwrap();
        std::fs::write(below.join("f"), b"x").unwrap();
        let tmp = below.join(".tmp-1-1");
        std::fs::write(&tmp, b"t").unwrap();
        age(&tmp);
        assert!(fs.list("h/", "", 0).unwrap().0.is_empty());
        assert_eq!(fs.sweep().unwrap(), 0);
        assert!(tmp.exists());
    }

    #[test]
    fn get_of_a_fifo_answers_at_once_on_both_roads() {
        for refused in [false, true] {
            let t = root();
            let fs = Fs::open(t.path()).unwrap();
            rustix::fs::mknodat(
                rustix::fs::CWD,
                t.path().join("pipe"),
                FileType::Fifo,
                Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                OPENAT2_REFUSED.set(refused);
                let _ = tx.send(fs.get("pipe").map(|_| ()));
            });
            // With no writer, a blocking open of a FIFO never returns.
            let got = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("get of a FIFO did not answer in 5 seconds");
            assert!(matches!(got, Err(Error::Absent)), "{got:?}");
        }
    }

    #[test]
    fn a_page_walks_neither_what_sorts_before_the_token_nor_past_its_end() {
        let t = root();
        let fs = Fs::open(t.path()).unwrap();
        for p in ["a/1", "b/1", "c/1", "d/1", "e/1", "f/1", "x/a/1", "x/a-b"] {
            fs.create(p, b"x").unwrap();
        }
        // Byte order is the order of the whole path: `-` sorts before `/`, so `x/a-b` comes before everything under `x/a/`.
        assert_eq!(fs.list("x/", "", 0).unwrap().0, ["x/a-b", "x/a/1"]);
        assert_eq!(
            fs.list("x/", "", 1).unwrap(),
            (vec!["x/a-b".to_owned()], "x/a-b".to_owned())
        );
        assert_eq!(
            fs.list("x/", "x/a-b", 1).unwrap(),
            (vec!["x/a/1".to_owned()], String::new())
        );
        // Directories that cannot be read stand before the token and after the page: a walk that opened one would fail. (A
        // process with CAP_DAC_READ_SEARCH reads them anyway, and then the case proves the order only.)
        let shut = |name: &str, mode: u32| {
            std::fs::set_permissions(t.path().join(name), std::fs::Permissions::from_mode(mode))
                .unwrap();
        };
        for d in ["a", "b", "f"] {
            shut(d, 0o000);
        }
        let page = fs.list("", "c/1", 1);
        for d in ["a", "b", "f"] {
            shut(d, 0o750);
        }
        assert_eq!(page.unwrap(), (vec!["d/1".to_owned()], "d/1".to_owned()));
    }

    #[test]
    fn a_sweep_keeps_the_temporary_file_of_a_live_writer_and_removes_an_old_one() {
        let t = root();
        // Two drivers on one root: the first is in the middle of a write when the second starts and sweeps.
        let (one, two) = (Fs::open(t.path()).unwrap(), Fs::open(t.path()).unwrap());
        let d = one.dir(&["w"], true).unwrap();
        let (live, _) = write_tmp(&d, b"in flight").unwrap();
        let old = t.path().join("w/.tmp-7-7");
        std::fs::write(&old, b"crash").unwrap();
        age(&old);
        assert_eq!(two.sweep().unwrap(), 1);
        assert!(!old.exists());
        // The first writer's link still finds its file.
        rustix::fs::linkat(&d, live.as_str(), &d, "obj", AtFlags::empty()).unwrap();
        assert_eq!(one.get("w/obj").unwrap().0, b"in flight");
        // The names are random, so two writers never share one, whatever their pids.
        let (other, _) = write_tmp(&d, b"in flight").unwrap();
        assert_ne!(live, other);
        assert_eq!(live.len(), TMP.len() + 32, "{live}");
    }

    #[test]
    fn only_enosys_asks_for_the_fallback() {
        for (first, want_asked) in [
            (Err(Errno::NOSYS), 1),
            (Err(Errno::PERM), 0),
            (Err(Errno::LOOP), 0),
            (Err(Errno::XDEV), 0),
            (Err(Errno::NOENT), 0),
            (Ok(1), 0),
        ] {
            let mut asked = 0;
            let _ = or_fallback(first, || {
                asked += 1;
                Ok(2)
            });
            assert_eq!(asked, want_asked, "{first:?}");
        }
    }

    #[test]
    fn only_a_declared_pointer_is_overwritten() {
        let t = root();
        let fs = Fs::open(t.path()).unwrap();
        // With no pointer declared, every object is written once.
        assert!(matches!(fs.put("log/head", b"x", ""), Err(Error::Rule)));
        let fs = fs.with_pointers(["head", "state", "head"]).unwrap();
        assert_eq!(fs.pointers(), ["head", "state"]);
        let t1 = fs.put("log/head", b"1", "").unwrap();
        fs.put("other/prefix/head", b"1", "").unwrap();
        fs.put("log/head", b"2", &t1).unwrap();
        assert!(matches!(
            fs.put("log/checkpoint", b"x", ""),
            Err(Error::Rule)
        ));
        // A name that is not one segment is refused.
        let long = "x".repeat(256);
        for bad in ["", ".hidden", "a/b", "nul\0", long.as_str()] {
            assert!(
                matches!(
                    Fs::open(t.path()).unwrap().with_pointers([bad]),
                    Err(Error::Path)
                ),
                "{bad:?}"
            );
        }
        let many: Vec<String> = (0..=MAX_POINTERS).map(|i| format!("p{i}")).collect();
        assert!(matches!(
            Fs::open(t.path()).unwrap().with_pointers(many),
            Err(Error::Path)
        ));
    }
}
