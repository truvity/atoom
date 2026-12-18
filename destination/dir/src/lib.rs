//! The `dir` driver of the destination port: the destination port over a local directory that a forwarder (or, on a board, a file
//! server) serves as static files. It receives public material only: what is written to it is served to anyone who asks.
//!
//! # Layout
//!
//! - **`root`** holds the documents, one file per address, and is what the server serves. It belongs to the driver's
//!   user and is closed to writes by anyone else. Files are 0644 and directories 0755: the material is public, and the
//!   server that reads it runs as another user.
//! - **`state`** is the driver's own; it may be open to traverse (a board's state directory is 0755 beside the documents),
//!   and what it holds is in `meta` and `tmp`, which are 0700. `state/meta/<address>.json` records what the driver wrote at an address:
//!   its content type, its `Cache-Control`, a version. A document is the driver's, and is listed and removed, only
//!   while it has such a record, so a file someone else put in `root` is never listed and never removed. The record of
//!   `a` is the file `meta/a.json` and the records of `a.json/...` sit in the directory `meta/a.json`, so the two cannot
//!   both be written: `put` makes the record's directory ready before the document is renamed in, and refuses the second
//!   of such a pair as `invalid` `address` with nothing changed, never a public document with no record. Directories
//!   that hold no record, left at the place of a record by a crash, are removed and do not block the address.
//!
//! # A write is whole
//!
//! `put` writes the body to a temporary file in the target's directory (`.tmp-<pid>-<n>`), fsyncs it, renames it over
//! the target and fsyncs the directory. A reader opens the old file or the new one; a crash leaves either, and a stray
//! temporary file that `serve` removes at its start. The record is written after the document, the same way, so a
//! crash between the two leaves a new document with an old record: `list` reports the digest of the file itself, so the
//! reconcile still sees what is there. A first write (no record yet) whose record fails is taken back: the document is
//! removed again, so a failed `put` never leaves a public document with no record. A crash in that gap can; the next
//! `put` of the address repairs it.
//!
//! One driver writes a `state` directory at a time: the lock orders the writers of one process, and the checks of an
//! address and the rename of its record are not atomic across processes.
//!
//! # Links
//!
//! Every path is checked as an address (no `..`, no empty segment) and every existing component under `root` is
//! looked at with `lstat`: a symlink is refused. Only the driver's user can write under `root`, so the check is a
//! second line, not the first.

#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, bail};
use atoom_destination_conformance::{
    Destination, Document, Error, Fetched, Listed, Page, Purged, Written, check_address,
    check_document, check_prefix, page_size, sha256_hex,
};
use serde_json::{Value, json};

pub mod suite;

const FILE_MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;
const TMP: &str = ".tmp-";

/// Where a crash is played in a write (tests only).
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Until {
    /// The temporary file is written and synced; nothing is renamed.
    Temp,
    /// The document is in place; its record is not.
    Document,
    /// The document is in place, and the write of its record fails: an error, not a crash.
    FailRecord,
    /// The whole write.
    Done,
}

struct Inner {
    root: PathBuf,
    meta: PathBuf,
    tmp: PathBuf,
    /// Orders the writers of this process; readers do not take it.
    writes: Mutex<()>,
    counter: AtomicU64,
}

/// The driver. Clones share the directory.
#[derive(Clone)]
pub struct Directory(Arc<Inner>);

fn io(e: &std::io::Error) -> Error {
    // An error of the file system is the destination failing; it names no path.
    Error::Unavailable(format!("{:?}", e.kind()))
}

fn invalid_or_io(e: &std::io::Error) -> Error {
    match e.kind() {
        // A file where a directory is wanted, or the other way round: the address collides with another document.
        std::io::ErrorKind::NotADirectory | std::io::ErrorKind::IsADirectory => {
            Error::Invalid("address")
        }
        _ if e.raw_os_error() == Some(rustix::io::Errno::NOTDIR.raw_os_error()) => {
            Error::Invalid("address")
        }
        _ => io(e),
    }
}

impl Directory {
    /// Opens the directories: `root` for the documents and `state` for the driver's records. Each must be a real
    /// directory (not a symlink) owned by this process's user and not writable by anyone else. The records below `state`
    /// are in directories of their own that are closed (0700), so `state` itself may be open to traverse.
    ///
    /// # Errors
    ///
    /// When a directory is missing, is not one, belongs to another user, or is open too wide.
    pub fn open(root: &Path, state: &Path) -> anyhow::Result<Self> {
        let me = rustix::process::geteuid().as_raw();
        for (what, dir, wide) in [("root", root, 0o022), ("state", state, 0o022)] {
            let m = fs::symlink_metadata(dir).with_context(|| format!("the {what} directory"))?;
            if !m.is_dir() {
                bail!("the {what} directory is not a directory (a symlink is refused)");
            }
            if m.uid() != me {
                bail!(
                    "the {what} directory is owned by uid {}, not by uid {me}",
                    m.uid()
                );
            }
            if m.mode() & wide != 0 {
                bail!(
                    "the {what} directory has mode {:o}, wider than allowed",
                    m.mode() & 0o7777
                );
            }
        }
        let meta = state.join("meta");
        let tmp = state.join("tmp");
        for d in [&meta, &tmp] {
            fs::create_dir_all(d).context("the driver's state directory")?;
            fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self(Arc::new(Inner {
            root: root.to_path_buf(),
            meta,
            tmp,
            writes: Mutex::new(()),
            counter: AtomicU64::new(0),
        })))
    }

    /// Removes what a crash left behind: temporary files under `root` (`.tmp-*`) and in the state directory. Only
    /// `serve` calls it, because a running driver's own temporary files match too. Returns how many it removed.
    ///
    /// # Errors
    ///
    /// When a directory cannot be read.
    pub fn sweep(&self) -> std::io::Result<usize> {
        fn walk(dir: &Path, n: &mut usize) -> std::io::Result<()> {
            for e in fs::read_dir(dir)? {
                let e = e?;
                let t = e.file_type()?;
                let name = e.file_name();
                if t.is_dir() {
                    walk(&e.path(), n)?;
                } else if t.is_file() && name.to_string_lossy().starts_with(TMP) {
                    fs::remove_file(e.path())?;
                    *n += 1;
                }
            }
            Ok(())
        }
        let mut n = 0;
        walk(&self.0.root, &mut n)?;
        for e in fs::read_dir(&self.0.tmp)? {
            fs::remove_file(e?.path())?;
            n += 1;
        }
        Ok(n)
    }

    /// The path of an address under `base`, with no symlink among the components that exist.
    fn path(base: &Path, address: &str) -> Result<PathBuf, Error> {
        let mut p = base.to_path_buf();
        for seg in address.split('/') {
            p.push(seg);
            if let Ok(m) = fs::symlink_metadata(&p)
                && m.file_type().is_symlink()
            {
                return Err(Error::Invalid("address"));
            }
        }
        Ok(p)
    }

    fn meta_path(&self, address: &str) -> Result<PathBuf, Error> {
        let mut p = Self::path(&self.0.meta, address)?;
        let mut name = p.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        name.push(".json");
        p.set_file_name(name);
        Ok(p)
    }

    fn temp_name(&self) -> String {
        format!(
            "{TMP}{}-{}",
            std::process::id(),
            self.0.counter.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// Writes `body` to a temporary file in `dir` and syncs it; returns its path.
    fn stage(&self, dir: &Path, body: &[u8]) -> std::io::Result<PathBuf> {
        let path = dir.join(self.temp_name());
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)?;
        f.write_all(body)?;
        f.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
        f.sync_all()?;
        Ok(path)
    }

    fn sync_dir(dir: &Path) -> std::io::Result<()> {
        File::open(dir)?.sync_all()
    }

    /// The write of [`Destination::put`], optionally stopped half way (a crash, played by a test).
    ///
    /// # Errors
    ///
    /// As [`Destination::put`].
    #[doc(hidden)]
    pub fn put_until(&self, doc: &Document, until: Until) -> Result<Written, Error> {
        check_document(doc)?;
        let _held = self.0.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let target = Self::path(&self.0.root, &doc.address)?;
        let dir = target
            .parent()
            .ok_or(Error::Invalid("address"))?
            .to_path_buf();
        let meta_path = self.meta_path(&doc.address)?;
        let mdir = meta_path
            .parent()
            .ok_or(Error::Invalid("address"))?
            .to_path_buf();
        // The record of `a` is the file `meta/a.json` and the records of `a.json/...` need `meta/a.json` to be a
        // directory. A document whose record cannot be written would be public with no record, out of reach of
        // `delete` and `list`, so such an address is refused here, while nothing has changed.
        record_place_free(&self.0.meta, &mdir, &meta_path)?;
        mkdirs(&self.0.root, &dir).map_err(|e| invalid_or_io(&e))?;
        if fs::symlink_metadata(&target).is_ok_and(|m| m.is_dir()) {
            return Err(Error::Invalid("address"));
        }
        let version = fs::read(&meta_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v["version"].as_u64())
            .map_or(1, |v| v.saturating_add(1));
        let sha256 = sha256_hex(&doc.body);

        let staged = self.stage(&dir, &doc.body).map_err(|e| invalid_or_io(&e))?;
        if until == Until::Temp {
            return Ok(Written {
                version: version.to_string(),
                sha256,
            });
        }
        // The record's directory is made before the document is renamed in, so the record has its place once the
        // document is public.
        if let Err(e) = mkdirs(&self.0.meta, &mdir) {
            let _ = fs::remove_file(&staged);
            prune(&self.0.meta, &mdir);
            return Err(invalid_or_io(&e));
        }
        let had_record = fs::symlink_metadata(&meta_path).is_ok_and(|m| m.is_file());
        fs::rename(&staged, &target).map_err(|e| {
            let _ = fs::remove_file(&staged);
            prune(&self.0.meta, &mdir);
            invalid_or_io(&e)
        })?;
        let record = json!({
            "content_type": doc.content_type,
            "cache_control": doc.cache_control,
            "sha256": sha256,
            "version": version,
        });
        if let Err(e) = self.record(&dir, &meta_path, &record, until) {
            // A first write whose record did not get written takes its document back out, so that a failed write never
            // leaves a public document with no record. An overwrite keeps its new document beside the old record, as a
            // crash does: `delete` and `list` still reach it.
            if !had_record {
                let _ = fs::remove_file(&target);
                let _ = Self::sync_dir(&dir);
                prune(&self.0.root, &dir);
                prune(&self.0.meta, &mdir);
            }
            return Err(e);
        }
        if until != Until::Document {
            Self::sync_dir(&mdir).map_err(|e| io(&e))?;
        }
        Ok(Written {
            version: version.to_string(),
            sha256,
        })
    }

    /// The steps of a write after its document is renamed in, up to its record in place: the sync of the document's
    /// directory, then the record (staged in `tmp` and renamed to `meta_path`). [`Until::Document`] stops before the
    /// record, and [`Until::FailRecord`] fails there.
    fn record(
        &self,
        dir: &Path,
        meta_path: &Path,
        record: &Value,
        until: Until,
    ) -> Result<(), Error> {
        Self::sync_dir(dir).map_err(|e| io(&e))?;
        match until {
            Until::Document => return Ok(()),
            Until::FailRecord => {
                return Err(Error::Unavailable("a failure played by a test".into()));
            }
            Until::Temp | Until::Done => {}
        }
        let mtmp = self
            .stage(&self.0.tmp, record.to_string().as_bytes())
            .map_err(|e| io(&e))?;
        fs::rename(&mtmp, meta_path).map_err(|e| {
            let _ = fs::remove_file(&mtmp);
            io(&e)
        })
    }

    fn delete_sync(&self, address: &str) -> Result<bool, Error> {
        check_address(address)?;
        let _held = self.0.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let meta_path = self.meta_path(address)?;
        if !meta_path.is_file() {
            // Not something this driver wrote: left alone.
            return Ok(false);
        }
        let target = Self::path(&self.0.root, address)?;
        match fs::remove_file(&target) {
            Ok(()) => {
                if let Some(dir) = target.parent() {
                    let _ = Self::sync_dir(dir);
                    prune(&self.0.root, dir);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(&e)),
        }
        fs::remove_file(&meta_path).map_err(|e| io(&e))?;
        if let Some(dir) = meta_path.parent() {
            prune(&self.0.meta, dir);
        }
        Ok(true)
    }

    fn list_sync(&self, prefix: &str, page: Option<&str>, size: usize) -> Result<Page, Error> {
        check_prefix(prefix)?;
        let after = page.filter(|t| !t.is_empty());
        if let Some(t) = after {
            check_address(t).map_err(|_| Error::Invalid("page_token"))?;
        }
        let size = page_size(size);
        let mut addresses = BTreeSet::new();
        collect(&self.0.meta, "", &mut addresses).map_err(|e| io(&e))?;
        let mut documents = Vec::new();
        let mut more = false;
        for address in addresses {
            if !address.starts_with(prefix) || after.is_some_and(|t| address.as_str() <= t) {
                continue;
            }
            let Ok(path) = Self::path(&self.0.root, &address) else {
                continue;
            };
            let Ok(body) = read_file(&path) else { continue };
            let record: Value = fs::read(self.meta_path(&address)?)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or(Value::Null);
            if documents.len() == size {
                more = true;
                break;
            }
            let text = |k: &str| record[k].as_str().unwrap_or_default().to_owned();
            documents.push(Listed {
                sha256: sha256_hex(&body),
                size: body.len() as u64,
                content_type: text("content_type"),
                cache_control: text("cache_control"),
                address,
            });
        }
        let next = if more {
            documents.last().map(|d| d.address.clone())
        } else {
            None
        };
        Ok(Page { documents, next })
    }
}

fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() {
        return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
    }
    let mut v = Vec::with_capacity(usize::try_from(m.len()).unwrap_or(0));
    File::open(path)?.read_to_end(&mut v)?;
    Ok(v)
}

/// Makes `dir` and the directories above it below `root`, each 0755.
fn mkdirs(root: &Path, dir: &Path) -> std::io::Result<()> {
    let rel = dir
        .strip_prefix(root)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let mut p = root.to_path_buf();
    for seg in rel.components() {
        p.push(seg);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => {}
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
            }
            Ok(_) => return Err(std::io::Error::from(std::io::ErrorKind::NotADirectory)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&p)?;
                fs::set_permissions(&p, fs::Permissions::from_mode(DIR_MODE))?;
                // The new directory is an entry of its parent, and a crash before the parent is on disk would lose the
                // directory and the document renamed into it, which `put` has by then answered for.
                File::open(p.parent().unwrap_or(root))?.sync_all()?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Whether the record at `meta_path` (in `mdir`, below `meta`) can be written: no file stands where a directory of the
/// record is wanted, and nothing but a file stands at the record itself. Looks only; makes nothing.
fn record_place_free(meta: &Path, mdir: &Path, meta_path: &Path) -> Result<(), Error> {
    let rel = mdir
        .strip_prefix(meta)
        .map_err(|_| Error::Invalid("address"))?;
    let mut p = meta.to_path_buf();
    for seg in rel.components() {
        p.push(seg);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(Error::Invalid("address")),
            // Missing (and so is what is below it), or unreadable: the write that makes it says which.
            Err(_) => break,
        }
    }
    match fs::symlink_metadata(meta_path) {
        Err(_) => Ok(()),
        Ok(m) if m.is_file() => Ok(()),
        // Directories that hold no record, left by a crash after the records' directory of `a.json/...` was made, are no
        // claim on the place: they are removed. Any record below makes it the place of other records.
        Ok(m) if m.is_dir() && remove_empty_tree(meta_path) => Ok(()),
        Ok(_) => Err(Error::Invalid("address")),
    }
}

/// Removes `dir` when it holds nothing but directories that hold nothing, at any depth; whether it is gone. A symlink or a
/// file anywhere below keeps it, and what is above.
fn remove_empty_tree(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for e in entries {
        let Ok(e) = e else { return false };
        if !e.file_type().is_ok_and(|t| t.is_dir()) || !remove_empty_tree(&e.path()) {
            return false;
        }
    }
    fs::remove_dir(dir).is_ok()
}

/// Removes the empty directories from `dir` up to, and not including, `base`. A directory that is not there (a write
/// that failed before it was made) is passed over; one that is not empty stops it.
fn prune(base: &Path, dir: &Path) {
    let mut d = dir.to_path_buf();
    while d != base && d.starts_with(base) {
        match fs::remove_dir(&d) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => break,
        }
        if !d.pop() {
            break;
        }
    }
}

/// The addresses that have a record below `dir` (a record is `<address>.json`).
fn collect(dir: &Path, rel: &str, out: &mut BTreeSet<String>) -> std::io::Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        let t = e.file_type()?;
        if t.is_dir() {
            collect(&e.path(), &format!("{rel}{name}/"), out)?;
        } else if t.is_file()
            && let Some(stem) = name.strip_suffix(".json")
            && !name.starts_with(TMP)
        {
            out.insert(format!("{rel}{stem}"));
        }
    }
    Ok(())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|_| Err(Error::Unavailable("the driver's task failed".into())))
}

impl Destination for Directory {
    async fn put(&self, doc: Document) -> Result<Written, Error> {
        let me = self.clone();
        blocking(move || me.put_until(&doc, Until::Done)).await
    }

    async fn delete(&self, address: &str) -> Result<bool, Error> {
        let (me, address) = (self.clone(), address.to_owned());
        blocking(move || me.delete_sync(&address)).await
    }

    async fn list(&self, prefix: &str, page: Option<&str>, size: usize) -> Result<Page, Error> {
        let (me, prefix, page) = (self.clone(), prefix.to_owned(), page.map(str::to_owned));
        blocking(move || me.list_sync(&prefix, page.as_deref(), size)).await
    }

    /// A directory has no edge.
    async fn purge(&self, _addresses: &[String]) -> Result<Purged, Error> {
        Ok(Purged::None)
    }

    /// A directory declares no public address to this driver: what a verifier sees is the forwarder's.
    async fn read_back(&self, _address: &str) -> Result<Fetched, Error> {
        Err(Error::Unsupported)
    }
}
