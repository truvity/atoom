//! The network listener (record 0027) over a real TCP listener on the loopback with TLS: with a fake authenticator, whose token is
//! `<namespace>/<name>` (`keys` is an authenticator with no keys, anything else is refused with the detail `signature`), and with the
//! token verifier against the fake issuer. The cases of the Go `socket/tls_test.go` and `socket/tls_token_test.go`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use atoom_common::atoom::common::v1alpha1::{Refusal, RefusalView};
use atoom_common::refusal;
use connectrpc::client::{CallOptions, call_client_stream, call_unary, stream_iter};
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, Protocol, RequestContext, Response, Router, ServiceStream,
    client_streaming_handler_fn, handler_fn,
};
use futures::StreamExt as _;
use futures::future::BoxFuture;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;
use crate::testing::issuer::{Issuer, Token};
use crate::testing::pki::{Ca, Leaf, write_file};

const ASK: connectrpc::Spec =
    connectrpc::Spec::client("/atoom.test.v1.Who/Ask", connectrpc::StreamType::Unary);
const STREAM: connectrpc::Spec = connectrpc::Spec::client(
    "/atoom.test.v1.Who/Stream",
    connectrpc::StreamType::ClientStream,
);

/// The fake authenticator. It records the TLS state it was handed.
#[derive(Clone, Default)]
struct FakeAuth {
    seen: Arc<Mutex<Vec<TlsState>>>,
}

impl Authenticator for FakeAuth {
    fn authenticate<'a>(
        &'a self,
        headers: &'a http::HeaderMap,
        tls: &'a TlsState,
    ) -> BoxFuture<'a, Result<Workload, &'static str>> {
        self.seen.lock().unwrap().push(tls.clone());
        Box::pin(async move {
            if tls.version != 0x0304 {
                return Err("tls");
            }
            let v = headers
                .get(http::header::AUTHORIZATION)
                .ok_or("missing")?
                .to_str()
                .map_err(|_| "malformed")?;
            let token = v.strip_prefix("Bearer ").ok_or("malformed")?;
            if token == DETAIL_KEYS {
                return Err(DETAIL_KEYS);
            }
            match token.split_once('/') {
                Some((ns, name)) if !ns.is_empty() && !name.is_empty() => {
                    let mut w = Workload::new("https://issuer.example", ns, name);
                    w.pod = Some("p".into());
                    w.pod_uid = Some("u".into());
                    Ok(w)
                }
                _ => Err("signature"),
            }
        })
    }
}

/// What the handler answers: `reason` is the workload's name, `field_path` the caller's kind (with ` no-remote` when the remote
/// address is missing and ` peer` when [`peer`] says anything).
fn answer(ctx: &RequestContext) -> Refusal {
    let ext = ctx.extensions();
    let mut out = Refusal {
        reason: "none".into(),
        ..Refusal::default()
    };
    if let Some(c) = caller(ext) {
        out.reason = c
            .workload()
            .map_or_else(|| "unix".to_owned(), ToString::to_string);
        out.field_path = c.kind().to_owned();
        if remote(ext).is_none() {
            out.field_path.push_str(" no-remote");
        }
    }
    if peer(ext).is_some() {
        out.field_path.push_str(" peer");
    }
    out
}

fn router(calls: Arc<AtomicUsize>) -> Router {
    let c2 = calls.clone();
    Router::new()
        .route(
            "atoom.test.v1.Who",
            "Ask",
            handler_fn(move |ctx: RequestContext, _r: Refusal| {
                calls.fetch_add(1, Ordering::SeqCst);
                let out = answer(&ctx);
                async move { Response::ok(out) }
            }),
        )
        .route_client_stream(
            "atoom.test.v1.Who",
            "Stream",
            client_streaming_handler_fn(
                move |ctx: RequestContext, mut s: ServiceStream<Refusal>| {
                    c2.fetch_add(1, Ordering::SeqCst);
                    let out = answer(&ctx);
                    async move {
                        while s.next().await.is_some() {}
                        Response::ok(out)
                    }
                },
            ),
        )
}

/// A loopback address with a port nobody listens on, as far as one can tell.
fn free_addr() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

struct Net {
    addr: String,
    ca: Arc<Ca>,
    calls: Arc<AtomicUsize>,
    heard: Arc<Mutex<Vec<Refused>>>,
    dir: tempfile::TempDir,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

impl Net {
    fn refusals(&self) -> Vec<Refused> {
        self.heard.lock().unwrap().clone()
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// A token file holding `token`.
    fn token_file(&self, token: &str) -> PathBuf {
        let p = self.dir.path().join(format!(
            "token-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        write_file(&p, format!("{token}\n").as_bytes());
        p
    }

    fn dial(&self, token: &str) -> Client {
        self.dial_ca(&self.ca, token)
    }

    fn dial_ca(&self, ca: &Ca, token: &str) -> Client {
        dial_tls(DialConfig::new(
            &self.addr,
            ca.file(),
            self.token_file(token),
        ))
        .unwrap()
    }

    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.task.take().unwrap().await.unwrap().unwrap();
    }
}

/// Serves the test router on the network listener. A configuration without a certificate gets one of a fresh CA for 127.0.0.1 and
/// localhost; one without an authenticator the fake one; one without a rule a rule that admits every verified caller.
async fn serve_net(mut cfg: TlsConfig, ca: Option<Arc<Ca>>) -> Net {
    let ca = ca.unwrap_or_else(|| Arc::new(Ca::new("atoom test CA")));
    if cfg.cert_file.as_os_str().is_empty() {
        let (c, k) = ca.server_files(&["127.0.0.1", "localhost"]);
        cfg.cert_file = c;
        cfg.key_file = k;
    }
    if cfg.authenticator.is_none() {
        cfg = cfg.with_authenticator(FakeAuth::default());
    }
    if matches!(cfg.allow, Allow::SameUid) {
        cfg.allow = Allow::check_caller(|_, _| Ok(()));
    }
    let heard = Arc::new(Mutex::new(Vec::new()));
    let observe = cfg.on_refused.take();
    let h = heard.clone();
    cfg = cfg.with_on_refused(move |r| {
        h.lock().unwrap().push(r.clone());
        if let Some(o) = &observe {
            o.tell(r);
        }
    });
    cfg.listen = free_addr();
    let addr = cfg.listen.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve_tls(cfg, router(calls.clone()), async {
        let _ = stopped.await;
    }));
    for _ in 0..500 {
        if tokio::net::TcpStream::connect(&addr).await.is_ok() {
            break;
        }
        assert!(!task.is_finished(), "the server ended before it served");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Net {
        addr,
        ca,
        calls,
        heard,
        dir: tempfile::tempdir().unwrap(),
        stop: Some(stop),
        task: Some(task),
    }
}

fn base() -> TlsConfig {
    TlsConfig::new("", "", "")
}

async fn ask_with(c: &Client, protocol: Protocol) -> Result<Refusal, ConnectError> {
    call_unary::<_, Refusal, RefusalView>(
        &c.transport(),
        &c.config().with_protocol(protocol),
        ASK,
        Refusal::default(),
        CallOptions::default(),
    )
    .await
    .map(|r| r.into_view().to_owned_message())
}

async fn ask(c: &Client) -> Result<Refusal, ConnectError> {
    ask_with(c, Protocol::Connect).await
}

/// Calls in the three shapes of the protocols: Connect unary, Connect stream and gRPC.
async fn shapes(c: &Client) -> Vec<(&'static str, Result<Refusal, ConnectError>)> {
    let stream = call_client_stream::<_, Refusal, RefusalView>(
        &c.transport(),
        &c.config(),
        STREAM,
        stream_iter(vec![Refusal {
            reason: "a message".into(),
            ..Refusal::default()
        }]),
        CallOptions::default(),
    )
    .await
    .map(|r| r.into_view().to_owned_message());
    vec![
        ("connect unary", ask(c).await),
        ("grpc", ask_with(c, Protocol::Grpc).await),
        ("connect stream", stream),
    ]
}

#[track_caller]
fn want_refusal(what: &str, got: &Result<Refusal, ConnectError>, code: ErrorCode, reason: &str) {
    let err = got.as_ref().expect_err(what);
    assert_eq!(err.code, code, "{what}: {err:?}");
    assert_eq!(
        refusal::reason(err).as_deref(),
        Some(reason),
        "{what}: {err:?}"
    );
}

#[tokio::test]
async fn a_verified_caller_reaches_the_handler_with_its_caller_and_no_peer() {
    let n = serve_net(base(), None).await;
    let c = n.dial("ns1/writer");
    for p in [Protocol::Connect, Protocol::Grpc, Protocol::GrpcWeb] {
        let got = ask_with(&c, p).await.unwrap();
        assert_eq!(
            (got.reason.as_str(), got.field_path.as_str()),
            ("sa:ns1/writer", "workload"),
            "{p:?}: want a workload with a remote address and no peer"
        );
    }
    assert!(n.refusals().is_empty(), "{:?}", n.refusals());
    n.stop().await;
}

#[tokio::test]
async fn the_connection_is_http2_over_tls13() {
    let auth = FakeAuth::default();
    let n = serve_net(base().with_authenticator(auth.clone()), None).await;
    ask(&n.dial("ns/a")).await.unwrap();
    let seen = auth.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].version, 0x0304);
    assert_eq!(seen[0].alpn.as_deref(), Some(&b"h2"[..]));
    assert!(seen[0].peer_certificates.is_empty());
    n.stop().await;
}

#[tokio::test]
async fn an_unverified_caller_is_unauthenticated_in_every_shape_before_the_handler() {
    let n = serve_net(base(), None).await;
    for (what, got) in shapes(&n.dial("not-a-token")).await {
        want_refusal(what, &got, ErrorCode::Unauthenticated, REASON_TOKEN);
    }
    assert_eq!(n.calls(), 0, "a refused call reached the handler");
    let heard = n.refusals();
    assert_eq!(heard.len(), 3, "{heard:?}");
    for f in &heard {
        assert_eq!(f.reason, REASON_TOKEN);
        assert_eq!(f.detail, Some("signature"));
        assert_eq!(f.caller, None, "an unverified claim is no caller");
        assert!(f.remote.is_some());
        assert_eq!(f.peer, None);
        assert!(f.procedure.starts_with("/atoom.test.v1.Who/"), "{f:?}");
    }
    n.stop().await;
}

/// A TLS 1.3 connection to the listener, trusting `ca`, with this ALPN protocol.
async fn tls_to(
    addr: &str,
    ca: &Ca,
    alpn: &[u8],
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca.pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap()
}

/// Reads the head of an HTTP/1.1 answer and returns its status, or `None` when no head came in 5 seconds.
async fn status_within(s: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<u16> {
    let read = async {
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        while !out.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).await.ok()?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        String::from_utf8_lossy(&out)
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .ok()
        .flatten()
}

/// The head of a Connect unary call over HTTP/1.1 that announces a gzip body of 4 MiB, and the first kilobyte of that body: what a peer
/// sends to make a server hold or inflate a body before it knows who calls.
pub(crate) fn announced_gzip_body(authorization: Option<&str>) -> (String, Vec<u8>) {
    let auth = authorization.map_or(String::new(), |a| format!("Authorization: {a}\r\n"));
    let head = format!(
        "POST /atoom.test.v1.Who/Ask HTTP/1.1\r\nHost: seal\r\nContent-Type: application/proto\r\nConnect-Protocol-Version: 1\r\nContent-Encoding: gzip\r\n{auth}Content-Length: {}\r\n\r\n",
        4 << 20
    );
    // The start of a gzip member (the magic, deflate, no flags) and zeros: the rest of the body never comes.
    let mut first = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff];
    first.resize(1024, 0);
    (head, first)
}

#[tokio::test]
async fn a_refused_call_is_answered_before_its_body_is_read() {
    let n = serve_net(base(), None).await;
    let mut s = tls_to(&n.addr, &n.ca, b"http/1.1").await;
    let (head, first) = announced_gzip_body(None);
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(&first).await.unwrap();
    s.flush().await.unwrap();
    // The connection stays open and the body unfinished: a server that read the body first would answer only at its deadline.
    assert_eq!(
        status_within(&mut s).await,
        Some(401),
        "the refusal waited for the body"
    );
    assert_eq!(n.calls(), 0);
    let heard = n.refusals();
    assert_eq!(heard.len(), 1, "{heard:?}");
    assert_eq!(
        (heard[0].reason, heard[0].detail),
        (REASON_TOKEN, Some("missing"))
    );
    drop(s);
    n.stop().await;
}

/// Calls `Ask` with a message of about `size` bytes, in `protocol`, compressed with gzip or not.
pub(crate) async fn ask_big(
    transport: &crate::Transport,
    config: connectrpc::client::ClientConfig,
    spec: connectrpc::Spec,
    protocol: Protocol,
    gzip: bool,
    size: usize,
) -> Result<Refusal, ConnectError> {
    let mut config = config.with_protocol(protocol);
    if gzip {
        config = config.compress_requests("gzip");
    }
    let m = Refusal {
        reason: "a".repeat(size),
        ..Refusal::default()
    };
    call_unary::<_, Refusal, RefusalView>(transport, &config, spec, m, CallOptions::default())
        .await
        .map(|r| r.into_view().to_owned_message())
}

/// A server that reads at most `limit` bytes of a message takes `under` and refuses `over` as `resource_exhausted`, in the Connect
/// unary and gRPC shapes, plain and compressed.
pub(crate) async fn check_read_limit(
    c: &Client,
    spec: connectrpc::Spec,
    under: usize,
    over: usize,
) {
    for protocol in [Protocol::Connect, Protocol::Grpc] {
        for gzip in [false, true] {
            let what = format!("{protocol:?} gzip={gzip}");
            if let Err(e) = ask_big(&c.transport(), c.config(), spec, protocol, gzip, under).await {
                panic!("{what}: a message of {under} bytes: {e:?}");
            }
            let err = ask_big(&c.transport(), c.config(), spec, protocol, gzip, over)
                .await
                .expect_err(&what);
            assert_eq!(err.code, ErrorCode::ResourceExhausted, "{what}: {err:?}");
        }
    }
}

#[tokio::test]
async fn the_network_listener_reads_at_most_4_mib_of_a_message_unless_raised() {
    const MIB: usize = 1 << 20;
    let n = serve_net(base(), None).await;
    check_read_limit(&n.dial("ns/a"), ASK, 3 * MIB, 5 * MIB).await;
    n.stop().await;
    let n = serve_net(base().with_read_max_bytes(8 * MIB), None).await;
    check_read_limit(&n.dial("ns/a"), ASK, 5 * MIB, 9 * MIB).await;
    n.stop().await;
}

/// Reads until the server closes the connection; false when it did not within `within`.
async fn closed_within(s: &mut (impl tokio::io::AsyncRead + Unpin), within: Duration) -> bool {
    let drain = async {
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    };
    tokio::time::timeout(within, drain).await.is_ok()
}

#[tokio::test]
async fn an_idle_connection_is_closed() {
    let mut cfg = base();
    cfg.idle_timeout = Duration::from_millis(300);
    let n = serve_net(cfg, None).await;
    // HTTP/2: the preface and an empty SETTINGS frame, then nothing.
    let mut s = tls_to(&n.addr, &n.ca, b"h2").await;
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    s.flush().await.unwrap();
    assert!(
        closed_within(&mut s, Duration::from_secs(10)).await,
        "a silent HTTP/2 connection was kept"
    );
    // HTTP/1.1: one refused request, then nothing.
    let mut s = tls_to(&n.addr, &n.ca, b"http/1.1").await;
    s.write_all(b"POST /atoom.test.v1.Who/Ask HTTP/1.1\r\nHost: seal\r\nContent-Type: application/proto\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(status_within(&mut s).await, Some(401));
    assert!(
        closed_within(&mut s, Duration::from_secs(10)).await,
        "an idle HTTP/1.1 connection was kept after a refusal"
    );
    // A client whose connection was closed as idle calls again on a new one.
    let c = n.dial("ns/a");
    for _ in 0..3 {
        ask(&c).await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    n.stop().await;
}

#[tokio::test]
async fn a_connection_that_sends_no_preface_is_closed() {
    // The idle limit stays 2 minutes: the preface time alone closes these.
    let mut cfg = base();
    cfg.preface_timeout = Duration::from_millis(300);
    let n = serve_net(cfg, None).await;
    for alpn in [&b"h2"[..], b"http/1.1"] {
        let mut s = tls_to(&n.addr, &n.ca, alpn).await;
        assert!(
            closed_within(&mut s, Duration::from_secs(5)).await,
            "a connection that sent nothing after the handshake was kept ({})",
            String::from_utf8_lossy(alpn)
        );
    }
    // One that sent its preface and a call is not touched by it.
    let c = n.dial("ns/a");
    ask(&c).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    ask(&c).await.unwrap();
    n.stop().await;
}

/// One HTTP/2 frame: its type, flags, stream and payload (RFC 9113 4.1).
fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut f = vec![len[1], len[2], len[3], kind, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Reads one HTTP/2 frame: its type, flags and stream; `None` when the connection ends.
async fn read_h2_frame(s: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<(u8, u8, u32)> {
    let mut head = [0u8; 9];
    s.read_exact(&mut head).await.ok()?;
    let len = u32::from_be_bytes([0, head[0], head[1], head[2]]);
    let mut payload = vec![0u8; usize::try_from(len).unwrap()];
    s.read_exact(&mut payload).await.ok()?;
    let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
    Some((head[3], head[4], stream))
}

/// A header block of literal fields, not indexed and not Huffman-coded (RFC 7541 6.2.2); each name and value under 127 bytes.
fn h2_headers(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut b = Vec::new();
    for (name, value) in fields {
        b.push(0x00);
        b.push(u8::try_from(name.len()).unwrap());
        b.extend_from_slice(name.as_bytes());
        b.push(u8::try_from(value.len()).unwrap());
        b.extend_from_slice(value.as_bytes());
    }
    b
}

#[tokio::test]
async fn a_call_begun_as_an_idle_connection_closes_runs_to_its_end() {
    let mut cfg = base();
    cfg.idle_timeout = Duration::from_millis(300);
    let n = serve_net(cfg, None).await;
    let (mut r, mut w) = tokio::io::split(tls_to(&n.addr, &n.ca, b"h2").await);
    // The frames go out through one writer, so that the end of the stream can be sent later while the frames are read.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let writer = tokio::spawn(async move {
        while let Some(f) = rx.recv().await {
            if w.write_all(&f).await.is_err() || w.flush().await.is_err() {
                break;
            }
        }
    });
    let mut preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    preface.extend(h2_frame(4, 0, 0, &[]));
    tx.send(preface).unwrap();
    let answered = tokio::time::timeout(Duration::from_secs(20), async {
        let mut opened = false;
        while let Some((kind, flags, stream)) = read_h2_frame(&mut r).await {
            match kind {
                // The server's SETTINGS, acknowledged.
                4 if flags & 1 == 0 => tx.send(h2_frame(4, 1, 0, &[])).unwrap(),
                // GOAWAY: the connection was idle and is asked to close. A stream opened now is still taken; it stays open past
                // the grace period of 5 seconds, then ends, and its answer must come. The PING that follows is not answered, so the
                // server announces no lower last stream.
                7 if !opened => {
                    opened = true;
                    let headers = h2_headers(&[
                        (":method", "POST"),
                        (":scheme", "https"),
                        (":path", "/atoom.test.v1.Who/Stream"),
                        (":authority", "127.0.0.1"),
                        ("content-type", "application/connect+proto"),
                        ("authorization", "Bearer ns/a"),
                    ]);
                    tx.send(h2_frame(1, 0x4, 1, &headers)).unwrap();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(6500)).await;
                        let _ = tx.send(h2_frame(0, 0x1, 1, &[]));
                    });
                }
                // The answer's HEADERS.
                1 if stream == 1 => return true,
                _ => {}
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(
        answered,
        "a call taken as the idle connection closed was cut"
    );
    writer.abort();
    n.stop().await;
}

/// One request over HTTP/1.1 and TLS with a raw body: the status and the answer.
async fn raw_post(addr: &str, ca: &Ca, authorization: Option<&str>, body: &[u8]) -> (u16, String) {
    let mut s = tls_to(addr, ca, b"http/1.1").await;
    let auth = authorization.map_or(String::new(), |a| format!("Authorization: {a}\r\n"));
    let head = format!(
        "POST /atoom.test.v1.Who/Ask HTTP/1.1\r\nHost: seal\r\nContent-Type: application/proto\r\nConnect-Protocol-Version: 1\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, text)
}

#[tokio::test]
async fn a_body_that_is_no_message_is_still_refused_and_not_read() {
    let n = serve_net(base(), None).await;
    let (status, body) = raw_post(
        &n.addr,
        &n.ca,
        Some("Bearer bad"),
        b"\xff\xff not a message",
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert!(body.contains("unauthenticated"), "{body}");
    assert_eq!(n.calls(), 0);
    n.stop().await;
}

#[tokio::test]
async fn an_authenticator_with_no_keys_is_unavailable() {
    let n = serve_net(base(), None).await;
    for (what, got) in shapes(&n.dial("keys")).await {
        want_refusal(what, &got, ErrorCode::Unavailable, REASON_KEYS);
    }
    let h = n.refusals();
    assert_eq!(h.len(), 3, "{h:?}");
    assert_eq!((h[0].reason, h[0].detail), (REASON_KEYS, Some("keys")));
    n.stop().await;
}

#[tokio::test]
async fn the_hosts_rule_decides_on_the_verified_caller() {
    let asked = Arc::new(Mutex::new(Vec::<String>::new()));
    let a = asked.clone();
    let rule = Allow::check_caller(move |c, p| {
        let name = c.workload().map(ToString::to_string).unwrap_or_default();
        a.lock().unwrap().push(format!("{} {name} {p}", c.kind()));
        if name == "sa:ns/writer" {
            Ok(())
        } else {
            Err("role")
        }
    });
    let n = serve_net(base().with_allow(rule), None).await;
    ask(&n.dial("ns/writer")).await.unwrap();
    for (what, got) in shapes(&n.dial("ns/reader")).await {
        want_refusal(what, &got, ErrorCode::PermissionDenied, "role");
    }
    assert_eq!(n.calls(), 1);
    let h = n.refusals();
    assert_eq!(h.len(), 3, "{h:?}");
    assert_eq!(h[0].reason, "role");
    assert_eq!(h[0].detail, None);
    assert_eq!(
        h[0].caller
            .as_ref()
            .and_then(Caller::workload)
            .map(ToString::to_string)
            .as_deref(),
        Some("sa:ns/reader")
    );
    let asked = asked.lock().unwrap();
    assert_eq!(asked.len(), 4, "{asked:?}");
    assert_eq!(asked[0], "workload sa:ns/writer /atoom.test.v1.Who/Ask");
}

#[tokio::test]
async fn the_uid_kinds_and_an_incomplete_configuration_are_refused_at_the_start() {
    let ca = Ca::new("ca");
    let (cert, key) = ca.server_files(&["127.0.0.1"]);
    let (_, other_key) = ca.server_files(&["127.0.0.1"]);
    let dir = tempfile::tempdir().unwrap();
    let (old_cert, old_key) = (dir.path().join("c"), dir.path().join("k"));
    ca.issue(&Leaf {
        names: vec!["127.0.0.1".into()],
        not_before: Some(SystemTime::now() - Duration::from_secs(7200)),
        not_after: Some(SystemTime::now() - Duration::from_secs(3600)),
    })
    .write(&old_cert, &old_key);
    let good = TlsConfig::new("127.0.0.1:0", &cert, &key)
        .with_authenticator(FakeAuth::default())
        .with_allow(Allow::check_caller(|_, _| Ok(())));
    let with = |f: &dyn Fn(&mut TlsConfig)| {
        let mut c = good.clone();
        f(&mut c);
        c
    };
    let cases: Vec<(&str, TlsConfig)> = vec![
        (
            "the default Allow",
            good.clone().with_allow(Allow::default()),
        ),
        ("Allow::Uids", good.clone().with_allow(Allow::Uids(vec![0]))),
        ("Allow::Any", good.clone().with_allow(Allow::Any)),
        (
            "Allow::check",
            good.clone().with_allow(Allow::check(|_, _| Ok(()))),
        ),
        ("no authenticator", with(&|c| c.authenticator = None)),
        ("no address", with(&|c| c.listen = String::new())),
        ("no key", with(&|c| c.key_file = PathBuf::new())),
        (
            "a missing certificate",
            with(&|c| c.cert_file = dir.path().join("none")),
        ),
        (
            "a pair that does not match",
            with(&|c| c.key_file.clone_from(&other_key)),
        ),
        (
            "an expired certificate",
            with(&|c| {
                c.cert_file.clone_from(&old_cert);
                c.key_file.clone_from(&old_key);
            }),
        ),
    ];
    for (what, cfg) in cases {
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            serve_tls(cfg, Router::new(), std::future::pending()),
        )
        .await
        .unwrap_or_else(|_| panic!("{what}: serve_tls served"));
        assert!(r.is_err(), "{what}: serve_tls served");
    }
}

#[tokio::test]
async fn an_old_tls_version_is_refused_at_the_handshake() {
    let n = serve_net(base(), None).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(n.ca.pem.as_bytes()).unwrap())
        .unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(&n.addr).await.unwrap();
    let r = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await;
    assert!(r.is_err(), "a TLS 1.2 client was served");
    n.stop().await;
}

#[tokio::test]
async fn the_client_sends_the_token_file_as_it_is_at_each_call() {
    let n = serve_net(base(), None).await;
    let file = n.token_file("ns/first");
    let c = dial_tls(DialConfig::new(&n.addr, n.ca.file(), &file)).unwrap();
    assert_eq!(ask(&c).await.unwrap().reason, "sa:ns/first");
    write_file(&file, b"ns/second");
    assert_eq!(ask(&c).await.unwrap().reason, "sa:ns/second");
    // A token file that is empty or missing fails the call on the client: nothing reaches the server.
    write_file(&file, b" \n");
    let err = ask(&c).await.unwrap_err();
    assert!(err.to_string().contains("token file is empty"), "{err}");
    std::fs::remove_file(&file).unwrap();
    let err = ask(&c).await.unwrap_err();
    assert!(err.to_string().contains("token file"), "{err}");
    assert_eq!((n.calls(), n.refusals().len()), (2, 0));
    n.stop().await;
}

#[test]
fn dial_tls_refuses_an_incomplete_configuration() {
    let ca = Ca::new("ca");
    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("token");
    write_file(&tok, b"ns/a");
    let cases: Vec<(&str, DialConfig)> = vec![
        ("no port", DialConfig::new("seal.example", ca.file(), &tok)),
        (
            "not a port",
            DialConfig::new("seal.example:https", ca.file(), &tok),
        ),
        ("no CA file", DialConfig::new("seal.example:8443", "", &tok)),
        (
            "no token file",
            DialConfig::new("seal.example:8443", ca.file(), ""),
        ),
        (
            "a missing CA",
            DialConfig::new("seal.example:8443", dir.path().join("none"), &tok),
        ),
        (
            "a CA that is no certificate",
            DialConfig::new("seal.example:8443", &tok, &tok),
        ),
    ];
    for (what, cfg) in cases {
        assert!(dial_tls(cfg).is_err(), "{what}: dial_tls took it");
    }
}

/// The client verifies the server's certificate against the CA and against the server name: the configured one when it is set, and
/// the host of the dialled address otherwise.
#[tokio::test]
async fn the_client_verifies_the_server_against_the_ca_and_the_server_name() {
    let ca = Arc::new(Ca::new("ca"));
    let other = Arc::new(Ca::new("other"));
    /// What is tested, the names of the server certificate, its signer, the configured server name, and whether the call goes through.
    type Case<'a> = (&'a str, &'a [&'a str], &'a Arc<Ca>, Option<&'a str>, bool);
    let cases: [Case<'_>; 6] = [
        (
            "the dialled host, no server name",
            &["127.0.0.1"],
            &ca,
            None,
            true,
        ),
        (
            "the configured server name",
            &["seal.ns.cluster.example"],
            &ca,
            Some("seal.ns.cluster.example"),
            true,
        ),
        (
            "a certificate valid only for the dialled host, with a server name set",
            &["127.0.0.1", "localhost"],
            &ca,
            Some("seal.ns.cluster.example"),
            false,
        ),
        (
            "a certificate that does not match the configured server name",
            &["other.ns.cluster.example"],
            &ca,
            Some("seal.ns.cluster.example"),
            false,
        ),
        (
            "a certificate for the server name, with no server name set",
            &["seal.ns.cluster.example"],
            &ca,
            None,
            false,
        ),
        (
            "a certificate another CA signed",
            &["127.0.0.1"],
            &other,
            None,
            false,
        ),
    ];
    for (what, names, signer, server_name, ok) in cases {
        let (cert, key) = signer.server_files(names);
        let n = serve_net(TlsConfig::new("", cert, key), Some(signer.clone())).await;
        let mut cfg = DialConfig::new(&n.addr, ca.file(), n.token_file("ns/a"));
        if let Some(s) = server_name {
            cfg = cfg.with_server_name(s);
        }
        let got = ask(&dial_tls(cfg).unwrap()).await;
        assert_eq!(got.is_ok(), ok, "{what}: {got:?}");
        if !ok {
            assert_eq!(n.calls(), 0, "{what}: the handler ran");
        }
        n.stop().await;
    }
}

/// The DER of the certificate the server at `addr` presents now, to a client that trusts `ca`.
async fn served_cert(addr: &str, ca: &Ca) -> Option<Vec<u8>> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.pem.as_bytes()).unwrap())
        .unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
    let s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .ok()?;
    s.get_ref().1.peer_certificates().map(|c| c[0].to_vec())
}

#[tokio::test]
async fn a_rotated_server_certificate_is_served_without_a_restart() {
    let ca = Arc::new(Ca::new("ca"));
    let (cert, key) = ca.server_files(&["127.0.0.1"]);
    let first = std::fs::read(&cert).unwrap();
    let first = CertificateDer::from_pem_slice(&first).unwrap().to_vec();
    let mut cfg = TlsConfig::new("", &cert, &key);
    cfg.reload_every = Duration::from_millis(100);
    let n = serve_net(cfg, Some(ca.clone())).await;
    assert_eq!(served_cert(&n.addr, &ca).await.as_deref(), Some(&first[..]));
    // A pair that does not match, or a certificate that is not valid yet, is not taken: the old one is kept.
    let bad = ca.issue(&Leaf::server(&["127.0.0.1"]));
    write_file(&cert, bad.cert_pem.as_bytes());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        served_cert(&n.addr, &ca).await.as_deref(),
        Some(&first[..]),
        "a pair that does not match was taken"
    );
    ca.issue(&Leaf {
        names: vec!["127.0.0.1".into()],
        not_before: Some(SystemTime::now() + Duration::from_secs(3600)),
        not_after: None,
    })
    .write(&cert, &key);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        served_cert(&n.addr, &ca).await.as_deref(),
        Some(&first[..]),
        "a certificate not valid yet was taken"
    );
    let next = ca.issue(&Leaf::server(&["127.0.0.1"]));
    next.write(&cert, &key);
    for _ in 0..100 {
        if served_cert(&n.addr, &ca).await.as_deref() == Some(&next.cert_der[..]) {
            return n.stop().await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the rotated certificate was not served in 5 seconds");
}

/// A client that refuses the old certificate makes the server read its files again at once, without waiting for the interval.
#[tokio::test]
async fn a_failed_handshake_makes_the_server_read_its_certificate_again() {
    let old = Arc::new(Ca::new("old"));
    let (cert, key) = old.server_files(&["127.0.0.1"]);
    let n = serve_net(TlsConfig::new("", &cert, &key), Some(old)).await;
    let next = Ca::new("next");
    next.issue(&Leaf::server(&["127.0.0.1"])).write(&cert, &key);
    let c = n.dial_ca(&next, "ns/a");
    for _ in 0..50 {
        if ask(&c).await.is_ok() {
            return n.stop().await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("the new certificate was not served after failed handshakes");
}

#[tokio::test]
async fn a_rotated_ca_file_is_read_by_the_client() {
    let server = Arc::new(Ca::new("server"));
    let n = serve_net(base(), Some(server.clone())).await;
    let wrong = Ca::new("wrong");
    let ca_file = n.dir.path().join("ca.pem");
    write_file(&ca_file, wrong.pem.as_bytes());
    let mut cfg = DialConfig::new(&n.addr, &ca_file, n.token_file("ns/a"));
    cfg.reload_every = Duration::from_millis(100);
    let c = dial_tls(cfg).unwrap();
    assert!(
        ask(&c).await.is_err(),
        "a server the CA did not sign was served"
    );
    write_file(&ca_file, server.pem.as_bytes());
    tokio::time::sleep(Duration::from_millis(200)).await;
    ask(&c).await.expect("after the CA file was rotated");
    n.stop().await;
}

#[tokio::test]
async fn the_network_listener_hands_down_the_correlation_id_and_gives_the_default_deadline() {
    let ca = Ca::new("ca");
    let (cert, key) = ca.server_files(&["127.0.0.1"]);
    let addr = free_addr();
    let mut cfg = TlsConfig::new(&addr, cert, key)
        .with_authenticator(FakeAuth::default())
        .with_allow(Allow::check_caller(|_, _| Ok(())));
    cfg.default_deadline = Duration::from_secs(30);
    let router = Router::new().route(
        "atoom.test.v1.Who",
        "Ask",
        handler_fn(|ctx: RequestContext, _r: Refusal| {
            let left = ctx.deadline().map(|d| {
                d.saturating_duration_since(std::time::Instant::now())
                    .as_secs_f64()
                    .round()
            });
            async move {
                Response::ok(Refusal {
                    reason: call::correlation().unwrap_or_default(),
                    field_path: left.map_or_else(|| "none".to_owned(), |s| format!("{s}s")),
                    ..Refusal::default()
                })
            }
        }),
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve_tls(cfg, router, async {
        let _ = stopped.await;
    }));
    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("token");
    write_file(&tok, b"ns/a");
    let c = dial_tls(DialConfig::new(&addr, ca.file(), &tok)).unwrap();
    let mut got = None;
    for _ in 0..500 {
        let r = call::scope(call::Call::new().with_correlation("corr-1"), ask(&c)).await;
        if let Ok(r) = r {
            got = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let got = got.expect("no answer in 5 seconds");
    assert_eq!(
        (got.reason.as_str(), got.field_path.as_str()),
        ("corr-1", "30s")
    );
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn check_caller_serves_the_unix_socket_with_a_caller_of_kind_unix() {
    let me = rustix::process::geteuid().as_raw();
    let got = Arc::new(Mutex::new(Vec::<Caller>::new()));
    let g = got.clone();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("c.sock");
    let calls = Arc::new(AtomicUsize::new(0));
    let cfg = ServerConfig::new(&socket).with_allow(Allow::check_caller(move |c, _| {
        g.lock().unwrap().push(c.clone());
        match c {
            Caller::Unix(p) if p.uid == me => Ok(()),
            _ => Err("role"),
        }
    }));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve(cfg, router(calls), async {
        let _ = stopped.await;
    }));
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let answer = ask(&dial(&socket)).await.unwrap();
    // The handler sees the unix caller and its peer, and no remote address.
    assert_eq!(
        (answer.reason.as_str(), answer.field_path.as_str()),
        ("unix", "unix no-remote peer")
    );
    {
        let got = got.lock().unwrap();
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(matches!(got[0], Caller::Unix(p) if p.uid == me), "{got:?}");
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let a = Allow::check_caller(|c, _| match c {
        Caller::Unix(p) if p.uid == 7 => Ok(()),
        _ => Err("x"),
    });
    assert!(
        a.admits(7, 5) && !a.admits(5, 5),
        "admits asks the rule with a unix caller"
    );
}

#[tokio::test]
async fn a_unix_refusal_carries_the_caller_and_caller_reads_the_peer() {
    let me = rustix::process::geteuid().as_raw();
    let heard = Arc::new(Mutex::new(Vec::<Refused>::new()));
    let h = heard.clone();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("r.sock");
    let cfg = ServerConfig::new(&socket)
        .with_allow(Allow::Uids(vec![me.wrapping_add(1)]))
        .with_on_refused(move |r| h.lock().unwrap().push(r.clone()));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve(cfg, router(Arc::new(AtomicUsize::new(0))), async {
        let _ = stopped.await;
    }));
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let err = ask(&dial(&socket)).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    {
        let heard = heard.lock().unwrap();
        assert_eq!(heard.len(), 1);
        assert!(
            matches!(heard[0].caller, Some(Caller::Unix(p)) if p.uid == me),
            "{heard:?}"
        );
        assert_eq!((heard[0].detail, heard[0].remote), (None, None));
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(
        caller(&http::Extensions::new()),
        None,
        "a caller outside a handler"
    );
}

// The network listener with the verifier of projected ServiceAccount tokens against the fake issuer.

const TOKEN_AUDIENCE: &str = "seal-test";

async fn token_verifier(iss: &Issuer) -> satoken::Verifier {
    let mut o = satoken::Options::new(iss.url.clone(), TOKEN_AUDIENCE);
    o.jwks_ca_file = Some(iss.ca_file().to_path_buf());
    let v = satoken::Verifier::new(o).unwrap();
    for _ in 0..1000 {
        if v.ready() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("no key set in 5 seconds");
}

#[tokio::test]
async fn a_projected_token_reaches_the_handler_as_its_workload() {
    let iss = Issuer::start().await;
    let seen = Arc::new(Mutex::new(None::<Caller>));
    let s = seen.clone();
    let n = serve_net(
        base()
            .with_authenticator(TokenAuthenticator::new(token_verifier(&iss).await))
            .with_allow(Allow::check_caller(move |c, _| {
                *s.lock().unwrap() = Some(c.clone());
                Ok(())
            })),
        None,
    )
    .await;
    let token = iss.mint(&Token::of(iss.claims(
        TOKEN_AUDIENCE,
        "ns1",
        "writer",
        SystemTime::now(),
    )));
    let got = ask(&n.dial(&token)).await.unwrap();
    assert_eq!(
        (got.reason.as_str(), got.field_path.as_str()),
        ("sa:ns1/writer", "workload")
    );
    let mut want = Workload::new(iss.url.clone(), "ns1", "writer");
    want.service_account_uid = Some("sa-uid-writer".into());
    want.pod = Some("writer-pod".into());
    want.pod_uid = Some("pod-uid-writer".into());
    want.node = Some("node-1".into());
    want.node_uid = Some("node-uid-1".into());
    want.token_id = Some("jti-ns1-writer".into());
    assert_eq!(*seen.lock().unwrap(), Some(Caller::Workload(want)));
    n.stop().await;
}

#[tokio::test]
async fn every_row_of_the_token_table_is_refused_before_the_handler_in_every_shape() {
    let iss = Issuer::start().await;
    let n = serve_net(
        base().with_authenticator(TokenAuthenticator::new(token_verifier(&iss).await)),
        None,
    )
    .await;
    let now = SystemTime::now();
    let secs = |d: i64| {
        json!(
            i64::try_from(now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()).unwrap()
                + d
        )
    };
    let claims = |f: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        let mut c = iss.claims(TOKEN_AUDIENCE, "ns1", "writer", now);
        f(c.as_object_mut().unwrap());
        iss.mint(&Token::of(c))
    };
    let good = claims(&|_| {});
    let rows: Vec<(&str, String, &str)> = vec![
        (
            "too large",
            "a".repeat(satoken::MAX_TOKEN_SIZE + 1),
            "malformed",
        ),
        ("not three parts", "a.b".into(), "malformed"),
        (
            "a header outside the rule",
            iss.mint(
                &Token::of(iss.claims(TOKEN_AUDIENCE, "ns1", "writer", now))
                    .with_header("typ", Some(json!("at+jwt"))),
            ),
            "malformed",
        ),
        (
            "an unknown kid",
            iss.mint(
                &Token::of(iss.claims(TOKEN_AUDIENCE, "ns1", "writer", now))
                    .with_header("kid", Some(json!("made-up"))),
            ),
            "kid",
        ),
        (
            "a signature that does not verify",
            format!("{}AAAA", &good[..=good.rfind('.').unwrap()]),
            "signature",
        ),
        (
            "another issuer",
            claims(&|c| {
                c.insert("iss".into(), json!("https://other.example"));
            }),
            "issuer",
        ),
        (
            "another audience",
            claims(&|c| {
                c.insert("aud".into(), json!("other"));
            }),
            "audience",
        ),
        (
            "expired",
            claims(&|c| {
                c.insert("iat".into(), secs(-7200));
                c.insert("exp".into(), secs(-3600));
            }),
            "expired",
        ),
        (
            "not yet valid",
            claims(&|c| {
                c.insert("nbf".into(), secs(3600));
            }),
            "not_yet_valid",
        ),
        (
            "too long a lifetime",
            claims(&|c| {
                c.insert("exp".into(), secs(48 * 3600));
            }),
            "lifetime",
        ),
        (
            "a sub that disagrees",
            claims(&|c| {
                c.insert("sub".into(), json!("system:serviceaccount:ns1:other"));
            }),
            "claims",
        ),
        (
            "no pod binding",
            claims(&|c| {
                c["kubernetes.io"].as_object_mut().unwrap().remove("pod");
            }),
            "claims",
        ),
    ];
    let mut heard = 0;
    for (what, token, detail) in rows {
        for (shape, got) in shapes(&n.dial(&token)).await {
            want_refusal(
                &format!("{what}, {shape}"),
                &got,
                ErrorCode::Unauthenticated,
                REASON_TOKEN,
            );
        }
        let h = n.refusals()[heard..].to_vec();
        heard += h.len();
        assert_eq!(h.len(), 3, "{what}: {h:?}");
        for f in h {
            assert_eq!((f.detail, &f.caller), (Some(detail), &None), "{what}");
        }
    }
    // No Authorization header at all: a raw request, since a client of dial_tls never sends a call without a token.
    let (status, body) = raw_post(&n.addr, &n.ca, None, b"").await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(n.refusals().last().unwrap().detail, Some("missing"));
    assert_eq!(n.calls(), 0, "a refused call reached the handler");
    n.stop().await;
}

#[tokio::test]
async fn before_the_first_key_set_the_listener_is_unavailable_and_not_ready() {
    let iss = Issuer::start().await;
    iss.set_failing(true);
    let mut o = satoken::Options::new(iss.url.clone(), TOKEN_AUDIENCE);
    o.jwks_ca_file = Some(iss.ca_file().to_path_buf());
    let cfg =
        base().with_authenticator(TokenAuthenticator::new(satoken::Verifier::new(o).unwrap()));
    assert!(!cfg.ready(), "ready without a key set");
    let n = serve_net(cfg, None).await;
    let token = iss.mint(&Token::of(iss.claims(
        TOKEN_AUDIENCE,
        "ns1",
        "writer",
        SystemTime::now(),
    )));
    for (shape, got) in shapes(&n.dial(&token)).await {
        want_refusal(shape, &got, ErrorCode::Unavailable, REASON_KEYS);
    }
    assert!(base().with_authenticator(FakeAuth::default()).ready());
    assert!(!base().ready(), "ready with no authenticator");
    n.stop().await;
}
