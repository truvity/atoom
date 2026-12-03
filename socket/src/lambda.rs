//! The Lambda extension mode of a thin main (record 0038; feature `cli`), the twin of the Go `socket.LambdaMain`.
//!
//! A Lambda function's layer puts the executable at `/opt/extensions/atoom-<id>`, and Lambda starts it there with no argument and
//! the address of the Extensions API in `AWS_LAMBDA_RUNTIME_API`. [`args_os`] then gives the thin main the command line it serves
//! with: the flags of the environment variable `ATOOM_<ID>_ARGS`, a JSON array of strings (the id in capitals, its dashes turned into
//! underscores), and `--socket /tmp/atoom/<id>.sock` unless the array names a socket. Beside the main, a thread waits until the socket
//! answers, registers for the `SHUTDOWN` event, waits for the next event, and on `SHUTDOWN` sends the process SIGTERM, on which a thin
//! main stops. A program started with arguments, or without the Extensions API, runs as it always did: the switch is the API itself,
//! and nothing here knows a function, an account or a region (record 0021).

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The environment variable in which Lambda gives an extension the address (host:port) of its APIs.
pub const RUNTIME_API_ENV: &str = "AWS_LAMBDA_RUNTIME_API";

/// The directory of the default socket of an extension: `/tmp` is the one writable directory of a Lambda function, shared by the
/// function and its extensions.
pub const SOCKET_DIR: &str = "/tmp/atoom";

/// How often an extension tries its socket before it registers.
const POLL: Duration = Duration::from_millis(20);

/// The name of the environment variable that holds the flags of the extension `atoom-<id>`: `ATOOM_<ID>_ARGS`.
pub fn args_env(id: &str) -> String {
    format!("ATOOM_{}_ARGS", id.to_uppercase().replace('-', "_"))
}

/// The flags of the extension `atoom-<id>` from the value of `ATOOM_<ID>_ARGS` (none or empty is no flag), with
/// `--socket /tmp/atoom/<id>.sock` added when they name no socket, and the socket they serve on.
pub fn extension_args(id: &str, value: Option<&str>) -> Result<(Vec<String>, PathBuf), String> {
    let mut args: Vec<String> = match value.map(str::trim) {
        None | Some("") => Vec::new(),
        Some(raw) => serde_json::from_str(raw)
            .map_err(|_| format!("{} is not a JSON array of strings", args_env(id)))?,
    };
    if let Some(path) = socket_flag(&args) {
        if path.is_empty() {
            return Err(format!("{} names --socket without a path", args_env(id)));
        }
        return Ok((args, PathBuf::from(path)));
    }
    let path = Path::new(SOCKET_DIR).join(format!("{id}.sock"));
    args.push("--socket".into());
    args.push(path.to_string_lossy().into_owned());
    Ok((args, path))
}

/// `--socket` in the flags, with its value (empty when it has none).
fn socket_flag(args: &[String]) -> Option<String> {
    for (i, a) in args.iter().enumerate() {
        if let Some(v) = a.strip_prefix("--socket=") {
            return Some(v.to_owned());
        }
        if a == "--socket" {
            return Some(args.get(i + 1).cloned().unwrap_or_default());
        }
    }
    None
}

/// The command line of a thin main: the process's own, or, started by Lambda as an extension, its name, `command` (the subcommand
/// that serves, if the main has one) and the flags of `ATOOM_<ID>_ARGS`. In the second case it starts the thread of the extension.
/// A name that is not `atoom-<id>` or flags that are not a JSON array end the process with the status 2 of a usage error; an
/// Extensions API that refuses or cannot be reached ends it with 1.
pub fn args_os(command: &[&str]) -> Vec<OsString> {
    let argv: Vec<OsString> = std::env::args_os().collect();
    let api = std::env::var(RUNTIME_API_ENV).unwrap_or_default();
    if argv.len() != 1 || api.is_empty() {
        return argv;
    }
    let name = Path::new(&argv[0])
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Some(id) = name.strip_prefix("atoom-").filter(|id| !id.is_empty()) else {
        eprintln!("{name}: a Lambda extension is named atoom-<id>");
        std::process::exit(2);
    };
    let (args, path) = match extension_args(id, std::env::var(args_env(id)).ok().as_deref()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{name}: {e}");
            std::process::exit(2);
        }
    };
    if path.parent() == Some(Path::new(SOCKET_DIR))
        && let Err(e) = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(SOCKET_DIR)
    {
        eprintln!("{name}: {SOCKET_DIR}: {e}");
        std::process::exit(1);
    }
    let thread_name = name.clone();
    std::thread::spawn(move || {
        if let Err(e) = run(&api, &thread_name, &path, terminate) {
            eprintln!("{thread_name}: the Lambda extension: {e}");
            std::process::exit(1);
        }
    });
    let mut out = vec![argv[0].clone()];
    out.extend(command.iter().map(OsString::from));
    out.extend(args.into_iter().map(OsString::from));
    out
}

/// Sends SIGTERM to this process: a thin main stops on it and shuts its socket down.
fn terminate() {
    let _ = rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM);
}

/// The extension's side of the Extensions API at `api` (host:port): waits until the socket at `path` answers, registers as `name` for
/// the `SHUTDOWN` event, waits for the next event, and on `SHUTDOWN` calls `stop` and returns. An error when the API refuses or cannot
/// be reached.
pub fn run(api: &str, name: &str, path: &Path, stop: impl FnOnce()) -> Result<(), String> {
    while UnixStream::connect(path).is_err() {
        std::thread::sleep(POLL);
    }
    let body = br#"{"events":["SHUTDOWN"]}"#;
    let (status, headers, _) = http(
        api,
        "POST",
        "/2020-01-01/extension/register",
        &[
            ("Lambda-Extension-Name", name),
            ("Content-Type", "application/json"),
        ],
        body,
    )
    .map_err(|e| format!("register: {e}"))?;
    if status != 200 {
        return Err(format!("register: status {status}"));
    }
    let id = header(&headers, "lambda-extension-identifier")
        .ok_or("register: no Lambda-Extension-Identifier")?
        .to_owned();
    loop {
        let (status, _, body) = http(
            api,
            "GET",
            "/2020-01-01/extension/event/next",
            &[("Lambda-Extension-Identifier", &id)],
            b"",
        )
        .map_err(|e| format!("next: {e}"))?;
        if status != 200 {
            return Err(format!("next: status {status}"));
        }
        let event: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| format!("next: the event: {e}"))?;
        if event.get("eventType").and_then(|v| v.as_str()) == Some("SHUTDOWN") {
            stop();
            return Ok(());
        }
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

type Response = (u16, Vec<(String, String)>, Vec<u8>);

/// One HTTP/1.1 request on its own connection (`Connection: close`), read to its end: the status, the headers and the body. No
/// timeout: the next event comes when Lambda shuts the environment down, and the process is frozen between invocations.
fn http(
    api: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Response, String> {
    let mut c = TcpStream::connect(api).map_err(|e| e.to_string())?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {api}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    c.write_all(req.as_bytes())
        .and_then(|()| c.write_all(body))
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    c.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no end of the headers")?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| "the headers are not text")?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("no status")?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let mut body = raw[end + 4..].to_vec();
    if header(&headers, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        body = dechunk(&body).ok_or("a chunked body that does not parse")?;
    }
    Ok((status, headers, body))
}

/// The body of a chunked transfer encoding.
fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&b[..eol]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        b = &b[eol + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead as _, BufReader};
    use std::net::TcpListener;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    #[test]
    fn the_name_of_the_variable() {
        assert_eq!(args_env("source-file"), "ATOOM_SOURCE_FILE_ARGS");
    }

    #[test]
    fn the_flags_and_the_socket() {
        let (a, p) = extension_args("store-memory", None).unwrap();
        assert_eq!(a, ["--socket", "/tmp/atoom/store-memory.sock"]);
        assert_eq!(p, Path::new("/tmp/atoom/store-memory.sock"));
        let (a, p) = extension_args("source-file", Some(r#"["--dir","/opt/cfg"]"#)).unwrap();
        assert_eq!(
            a,
            [
                "--dir",
                "/opt/cfg",
                "--socket",
                "/tmp/atoom/source-file.sock"
            ]
        );
        assert_eq!(p, Path::new("/tmp/atoom/source-file.sock"));
        let (a, p) = extension_args("x", Some(r#"["--socket=/tmp/s"]"#)).unwrap();
        assert_eq!((a.len(), p), (1, PathBuf::from("/tmp/s")));
        let (_, p) = extension_args("x", Some(r#"["--socket","/tmp/t"]"#)).unwrap();
        assert_eq!(p, Path::new("/tmp/t"));
        for bad in [r#"--socket /x"#, r#"{"a":1}"#, "[1]", r#"["--socket"]"#] {
            assert!(extension_args("x", Some(bad)).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn a_chunked_body() {
        assert_eq!(
            dechunk(b"3\r\nabc\r\n2;x\r\nde\r\n0\r\n\r\n").unwrap(),
            b"abcde"
        );
        assert!(dechunk(b"9\r\nabc").is_none());
    }

    /// A stand-in for Lambda's Extensions API: answers a registration (once, with what it was sent) and a next (SHUTDOWN, chunked).
    fn fake_api(refuse: bool) -> (String, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let mut c = c.unwrap();
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut head = String::new();
                let mut len = 0;
                loop {
                    let mut line = String::new();
                    r.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    head.push_str(&line);
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                let first = head.lines().next().unwrap_or_default().to_owned();
                let answer = if first.starts_with("POST /2020-01-01/extension/register ") {
                    tx.send(format!("{head}{}", String::from_utf8(body).unwrap()))
                        .unwrap();
                    if refuse {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_owned()
                    } else {
                        "HTTP/1.1 200 OK\r\nLambda-Extension-Identifier: ext-1\r\nContent-Length: 2\r\n\r\n{}".to_owned()
                    }
                } else if first.starts_with("GET /2020-01-01/extension/event/next ")
                    && head.contains("Lambda-Extension-Identifier: ext-1")
                {
                    let e = r#"{"eventType":"SHUTDOWN","shutdownReason":"SPINDOWN"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{e}\r\n0\r\n\r\n",
                        e.len()
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned()
                };
                c.write_all(answer.as_bytes()).unwrap();
            }
        });
        (addr, rx)
    }

    #[test]
    fn registers_once_the_socket_answers_and_stops_on_shutdown() {
        let (api, registered) = fake_api(false);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.sock");
        let p = path.clone();
        let (stopped_tx, stopped) = mpsc::channel();
        let t = std::thread::spawn(move || {
            run(&api, "atoom-store-memory", &p, move || {
                stopped_tx.send(()).unwrap();
            })
        });
        assert!(
            registered.recv_timeout(Duration::from_millis(150)).is_err(),
            "registered before the socket answered"
        );
        let _l = UnixListener::bind(&path).unwrap();
        let reg = registered.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            reg.contains("Lambda-Extension-Name: atoom-store-memory"),
            "{reg}"
        );
        assert!(reg.ends_with(r#"{"events":["SHUTDOWN"]}"#), "{reg}");
        stopped.recv_timeout(Duration::from_secs(5)).unwrap();
        t.join().unwrap().unwrap();
    }

    #[test]
    fn a_refused_registration_is_an_error() {
        let (api, _registered) = fake_api(true);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.sock");
        let _l = UnixListener::bind(&path).unwrap();
        let err = run(&api, "atoom-x", &path, || panic!("stopped")).unwrap_err();
        assert!(err.starts_with("register"), "{err}");
    }
}
