//! `blob-fs serve` on a root that another process serves too, through the binary: the start of a second driver keeps the temporary
//! files of the first, both serve the one directory, and a start whose removal of old temporary files fails still serves.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const BIN: &str = env!("CARGO_BIN_EXE_blob-fs");

/// A main that serves; it is stopped when dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A directory for the sockets and the root `root` in it, of mode 0750.
fn scratch() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).unwrap();
    (dir, root)
}

/// Starts `blob-fs serve` and waits for its socket; a main that ends before it serves fails the test.
fn serve(root: &Path, socket: &Path) -> Running {
    let child = Command::new(BIN)
        .arg("serve")
        .arg("--socket")
        .arg(socket)
        .arg("--root")
        .arg(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("run the binary");
    let mut running = Running(child);
    let until = Instant::now() + Duration::from_secs(20);
    while UnixStream::connect(socket).is_err() {
        if let Some(status) = running.0.try_wait().unwrap() {
            panic!("the main ended before it served: {status}");
        }
        assert!(Instant::now() < until, "no socket in 20 seconds");
        std::thread::sleep(Duration::from_millis(20));
    }
    running
}

/// One Connect unary call with a JSON body over HTTP/1.1: the status and the whole answer.
fn call(socket: &Path, method: &str, body: &str) -> (u16, String) {
    let mut s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        s,
        "POST /atoom.blob.v1alpha1.BlobService/{method} HTTP/1.1\r\nHost: unix\r\nContent-Type: application/json\r\nConnect-Protocol-Version: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let status = out
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, out)
}

/// Ages a file two hours, past the bound after which a start removes a temporary file.
fn age(path: &Path) {
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(2 * 3600))
        .unwrap();
}

#[test]
fn two_serves_on_one_root_keep_each_other_s_temporary_files() {
    let (dir, root) = scratch();
    std::fs::create_dir(root.join("w")).unwrap();
    // The temporary file of a writer still at work (named as an earlier release names it), and one that a crash left hours ago.
    let live = root.join("w/.tmp-4242-0");
    std::fs::write(&live, b"in flight").unwrap();
    let stale = root.join("w/.tmp-0123456789abcdef0123456789abcdef");
    std::fs::write(&stale, b"crash").unwrap();
    age(&stale);

    let (s1, s2) = (dir.path().join("one.sock"), dir.path().join("two.sock"));
    let _one = serve(&root, &s1);
    assert!(
        live.exists(),
        "the first start removed a live temporary file"
    );
    assert!(
        !stale.exists(),
        "the first start kept an old temporary file"
    );
    let _two = serve(&root, &s2);
    assert!(
        live.exists(),
        "the second start removed a live temporary file"
    );

    // Both serve the one directory: what one creates, the other reads.
    let (status, answer) = call(&s1, "Create", r#"{"path":"w/obj","data":"eA=="}"#);
    assert_eq!(status, 200, "{answer}");
    let (status, answer) = call(&s2, "Get", r#"{"path":"w/obj"}"#);
    assert_eq!(status, 200, "{answer}");
    assert!(answer.contains(r#""data":"eA==""#), "{answer}");
}

#[test]
fn serve_starts_when_the_removal_of_old_temporary_files_fails() {
    let (dir, root) = scratch();
    // A directory the driver cannot read: the removal fails on it. (A process with CAP_DAC_READ_SEARCH reads it anyway, and then
    // the case proves only that the start serves.)
    let shut = root.join("shut");
    std::fs::create_dir(&shut).unwrap();
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
    let sock = dir.path().join("s.sock");
    let running = std::panic::catch_unwind(|| serve(&root, &sock));
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o750)).unwrap();
    let _running = running.unwrap();
    let (status, answer) = call(&sock, "List", r#"{"prefix":""}"#);
    assert_eq!(status, 200, "{answer}");
}
