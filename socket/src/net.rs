//! The network listener (record 0027): TLS 1.3 over TCP, an authenticator before the message is decoded, the host's rule over the
//! [`Caller`], and the handler with the caller in its extensions. The Rust half of the Go `socket.ServeTLS`.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, bail};
use connectrpc::error::ErrorCode;
use connectrpc::interceptor::Interceptor;
use connectrpc::{ConnectRpcService, DeadlinePolicy, Router};
use futures::future::BoxFuture;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use crate::call::Inherit;
use crate::guard::{
    AdmitCaller, Allow, Caller, OnRefused, Refuse, Refused, Refuser, Remote, Workload,
};
use crate::satoken;
use crate::server::{DEFAULT_DEADLINE, DEFAULT_READ_MAX_BYTES, checked, limits};

/// The reason of a call whose caller the authenticator did not verify: `unauthenticated`. The client gets a new token and calls again.
pub const REASON_TOKEN: &str = "token";
/// The reason of a call that the authenticator cannot verify now, because it holds no key set (none yet, or none recent enough):
/// `unavailable`. The client retries.
pub const REASON_KEYS: &str = "keys";
/// The word of an authenticator's refusal that means "no keys to verify with": the call is answered `unavailable`, reason
/// [`REASON_KEYS`].
pub const DETAIL_KEYS: &str = "keys";

/// How often the server reads its certificate and key again, and a client its CA file.
pub(crate) const RELOAD_EVERY: Duration = Duration::from_secs(30);
/// The time a TLS handshake, then the first bytes of the connection (the HTTP/2 preface), and the head of a request over HTTP/1.1, may
/// take: the Go listener's preface and header timeouts.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The bound of a request's header block: a token of at most 16 KiB, with room.
const MAX_HEADER_BYTES: u32 = 32 << 10;
/// How long a graceful shutdown waits for calls in flight, and how long a connection asked to close as idle is kept with no call in
/// flight before it is dropped.
const GRACE: Duration = Duration::from_secs(5);
/// How long a connection with no call in flight is kept, as the Go listener's `IdleTimeout`: a peer that completes the handshake and
/// goes silent, or stays after a refusal, holds no connection longer.
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// The TLS state of the connection a request came on, as an [`Authenticator`] reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TlsState {
    /// The protocol version, as on the wire: `0x0304` for TLS 1.3, the only one the listener speaks.
    pub version: u16,
    /// The protocol agreed by ALPN (`h2` or `http/1.1`), when one was.
    pub alpn: Option<Vec<u8>>,
    /// The certificates the client presented, DER, the leaf first. Empty: the listener asks for none in this release.
    pub peer_certificates: Vec<Vec<u8>>,
}

/// The hook of the network listener: for every request, after the TLS handshake and before the message is decoded, [`serve_tls`]
/// asks it who the caller is.
pub trait Authenticator: Send + Sync + 'static {
    /// Reads what the request carries before its body (the headers, the TLS state) and returns the workload, or a fixed word for the
    /// log (`missing`, `malformed`, `expired`, `audience`, `signature`, `kid`, ...), never the token. The word [`DETAIL_KEYS`] is
    /// answered `unavailable` with the reason `keys`, so that the client retries; any other is answered `unauthenticated` with the
    /// reason `token`.
    fn authenticate<'a>(
        &'a self,
        headers: &'a http::HeaderMap,
        tls: &'a TlsState,
    ) -> BoxFuture<'a, Result<Workload, &'static str>>;

    /// Whether the authenticator can verify a caller now: false while a token verifier holds no key set recent enough. For the
    /// readiness of a host ([`TlsConfig::ready`]). True by default.
    fn ready(&self) -> bool {
        true
    }
}

/// The [`Authenticator`] of projected Kubernetes ServiceAccount tokens (record 0027): it reads the request's `Authorization: Bearer`
/// and verifies the token with a [`satoken::Verifier`]. A refusal is the verifier's word; `keys`, while the verifier holds no key set
/// recent enough, is answered `unavailable`.
#[derive(Clone, Debug)]
pub struct TokenAuthenticator(satoken::Verifier);

impl TokenAuthenticator {
    /// The authenticator of the tokens `v` verifies.
    #[must_use]
    pub fn new(v: satoken::Verifier) -> Self {
        Self(v)
    }
}

impl Authenticator for TokenAuthenticator {
    fn authenticate<'a>(
        &'a self,
        headers: &'a http::HeaderMap,
        _: &'a TlsState,
    ) -> BoxFuture<'a, Result<Workload, &'static str>> {
        Box::pin(async move {
            let id = self
                .0
                .verify(headers)
                .await
                .map_err(satoken::Error::as_str)?;
            let mut w = Workload::new(id.issuer, id.namespace, id.service_account);
            w.service_account_uid = Some(id.service_account_uid);
            w.pod = Some(id.pod);
            w.pod_uid = Some(id.pod_uid);
            w.node = id.node;
            w.node_uid = id.node_uid;
            w.token_id = id.token_id;
            Ok(w)
        })
    }

    fn ready(&self) -> bool {
        self.0.ready()
    }
}

/// The configuration of one server on the network listener ([`serve_tls`]).
#[derive(Clone)]
pub struct TlsConfig {
    /// The TCP address to listen on, `host:port` (`0.0.0.0:8443` listens on every IPv4 address).
    pub listen: String,
    /// The PEM file of the server certificate, with its chain: typically a Secret volume that cert-manager writes. It is read at the
    /// start, again every 30 seconds and after a failed handshake; a new pair is taken only when the two match and the certificate is
    /// valid now, otherwise the old one is kept and the failure logged.
    pub cert_file: PathBuf,
    /// The PEM file of its key.
    pub key_file: PathBuf,
    /// Who the caller of each request is, before its message is decoded: [`TokenAuthenticator`], or a host's own. Required.
    pub authenticator: Option<Arc<dyn Authenticator>>,
    /// Who may call. Only [`Allow::CheckCaller`] serves here: the kinds that decide by uid are refused at the start, so that a rule
    /// written for uids never meets a workload. The default, [`Allow::SameUid`], is refused.
    pub allow: Allow,
    /// The host's observer of the calls the guard refuses, as `ServerConfig::on_refused` is.
    pub on_refused: Option<OnRefused>,
    /// The deadline of a call that carries none.
    pub default_deadline: Duration,
    /// The most bytes the server reads of one request message, before and after decompression: [`DEFAULT_READ_MAX_BYTES`] (4 MiB) by
    /// default, as `ServerConfig::read_max_bytes`.
    pub read_max_bytes: usize,
    /// The host's interceptors, run after the guard admitted a call.
    interceptors: Vec<Arc<dyn Interceptor>>,
    /// How often the certificate is read again: 30 seconds; shorter in a test.
    pub(crate) reload_every: Duration,
    /// How long a connection with no call in flight is kept: [`IDLE_TIMEOUT`]; shorter in a test.
    pub(crate) idle_timeout: Duration,
    /// How long a connection may take to send its first bytes after the handshake: [`HANDSHAKE_TIMEOUT`]; shorter in a test.
    pub(crate) preface_timeout: Duration,
}

impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("listen", &self.listen)
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .field("authenticator", &self.authenticator.as_ref().map(|_| ".."))
            .field("allow", &self.allow)
            .field("on_refused", &self.on_refused)
            .field("default_deadline", &self.default_deadline)
            .field("read_max_bytes", &self.read_max_bytes)
            .field("interceptors", &self.interceptors.len())
            .finish()
    }
}

impl TlsConfig {
    /// A configuration that listens on `listen` with this certificate and key, with no authenticator and no rule yet (both are
    /// required: [`TlsConfig::with_authenticator`], [`TlsConfig::with_allow`] with [`Allow::check_caller`]), and a deadline of 30
    /// seconds for a call that carries none.
    #[must_use]
    pub fn new(
        listen: impl Into<String>,
        cert_file: impl Into<PathBuf>,
        key_file: impl Into<PathBuf>,
    ) -> Self {
        Self {
            listen: listen.into(),
            cert_file: cert_file.into(),
            key_file: key_file.into(),
            authenticator: None,
            allow: Allow::SameUid,
            on_refused: None,
            default_deadline: DEFAULT_DEADLINE,
            read_max_bytes: DEFAULT_READ_MAX_BYTES,
            interceptors: Vec::new(),
            reload_every: RELOAD_EVERY,
            idle_timeout: IDLE_TIMEOUT,
            preface_timeout: HANDSHAKE_TIMEOUT,
        }
    }

    /// The same configuration with another limit of the bytes read of one request message ([`TlsConfig::read_max_bytes`]).
    #[must_use]
    pub fn with_read_max_bytes(mut self, n: usize) -> Self {
        self.read_max_bytes = n;
        self
    }

    /// The same configuration with this authenticator.
    #[must_use]
    pub fn with_authenticator(mut self, a: impl Authenticator) -> Self {
        self.authenticator = Some(Arc::new(a));
        self
    }

    /// The same configuration with the host's rule ([`Allow::check_caller`]).
    #[must_use]
    pub fn with_allow(mut self, allow: Allow) -> Self {
        self.allow = allow;
        self
    }

    /// The same configuration with an observer of the calls the guard refuses.
    #[must_use]
    pub fn with_on_refused(mut self, f: impl Fn(&Refused) + Send + Sync + 'static) -> Self {
        self.on_refused = Some(OnRefused::new(f));
        self
    }

    /// The same configuration with an interceptor of the host's, run for every call the guard admitted, in the order added, after the
    /// guard and before the message is decoded, as `ServerConfig::with_interceptor` is.
    #[must_use]
    pub fn with_interceptor(mut self, i: impl Interceptor) -> Self {
        self.interceptors.push(Arc::new(i));
        self
    }

    /// Whether the authenticator can verify a caller now: false while a token verifier holds no key set recent enough (its calls are
    /// answered `unavailable`, reason `keys`), and false without an authenticator. For the readiness of a host.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.authenticator.as_ref().is_some_and(|a| a.ready())
    }
}

/// Listens on `cfg.listen` with TLS 1.3 only and serves `router` (HTTP/2 and HTTP/1.1 by ALPN: Connect unary, Connect streaming and
/// gRPC, as on the UNIX socket) until `shutdown` resolves, then drains for at most 5 seconds. It is the network listener of record
/// 0027, beside [`serve`](crate::serve), behind the same guard: for every request, after the TLS handshake and before the message is
/// decoded, `cfg.authenticator` says who the caller is (a refusal is `unauthenticated` with the reason `token`, or `unavailable` with
/// the reason `keys` while it has no keys), then `cfg.allow`, the host's rule of [`Allow::check_caller`], decides (`permission_denied`
/// with the rule's reason), and `cfg.on_refused` is told of each refusal. A refusal is answered in the shape of the protocol the caller
/// spoke, and the message is not decoded. An admitted call reaches the handler with its [`Caller`] in the extensions
/// ([`caller`](crate::caller); [`peer`](crate::peer) is `None` here), the correlation id of the request and the caller's deadline, or
/// `cfg.default_deadline`.
///
/// # Errors
///
/// At once when the configuration is incomplete, when `cfg.allow` decides by uid, or when the certificate cannot be read or is not
/// valid now; later when the listener fails.
pub async fn serve_tls(
    cfg: TlsConfig,
    router: Router,
    shutdown: impl Future<Output = ()> + Send,
) -> anyhow::Result<()> {
    if cfg.listen.is_empty() {
        bail!("serve_tls needs an address to listen on");
    }
    if cfg.cert_file.as_os_str().is_empty() || cfg.key_file.as_os_str().is_empty() {
        bail!("serve_tls needs a certificate file and a key file");
    }
    let Some(auth) = cfg.authenticator.clone() else {
        bail!("serve_tls needs an authenticator");
    };
    let Allow::CheckCaller(rule) = cfg.allow.clone() else {
        bail!(
            "serve_tls takes only Allow::check_caller: a rule that decides by uid does not serve the network listener"
        );
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certs = Arc::new(CertReloader {
        cert_file: cfg.cert_file.clone(),
        key_file: cfg.key_file.clone(),
        provider: provider.clone(),
        cur: RwLock::new(None),
        read: Mutex::new((Vec::new(), Vec::new())),
        kick: Notify::new(),
    });
    certs.load().context("the server certificate")?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(certs.clone());
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("listen on {}", cfg.listen))?;

    // The guard runs on the request head, in front of the Connect service, so that a refused call has none of its body read; the
    // refusal it decided is answered by the first interceptor, in the shape of the protocol.
    let mut service = ConnectRpcService::new(router)
        .with_limits(limits(cfg.read_max_bytes))
        .with_deadline_policy(DeadlinePolicy::new().with_default_timeout(cfg.default_deadline))
        .with_interceptor(Refuser);
    for i in cfg.interceptors {
        service = service.with_interceptor_arc(i);
    }
    service = service.with_interceptor(Inherit);
    let guard = Arc::new(NetGuard {
        auth,
        rule,
        on_refused: cfg.on_refused.clone(),
    });
    tracing::info!(listen = %cfg.listen, "listening with TLS");

    let reload = tokio::spawn(certs.clone().run(cfg.reload_every));
    // Every connection holds a receiver: a shutdown is sent to all of them, and is over when the last one is dropped.
    let (closing, watch) = tokio::sync::watch::channel(false);
    tokio::pin!(shutdown);
    let result = loop {
        tokio::select! {
            () = &mut shutdown => break Ok(()),
            accepted = listener.accept() => match accepted {
                Ok((stream, remote)) => accept(stream, Accepted {
                    remote,
                    acceptor: acceptor.clone(),
                    service: service.clone(),
                    guard: guard.clone(),
                    closing: watch.clone(),
                    certs: certs.clone(),
                    idle_timeout: cfg.idle_timeout,
                    preface_timeout: cfg.preface_timeout,
                }),
                Err(e) => break Err(e).context("accept"),
            },
        }
    };
    drop(listener);
    drop(watch);
    reload.abort();
    let _ = closing.send(true);
    if tokio::time::timeout(GRACE, closing.closed()).await.is_err() {
        tracing::warn!("calls still running after the grace period");
    }
    result
}

/// What a connection of the listener is served with.
struct Accepted {
    remote: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    service: ConnectRpcService,
    guard: Arc<NetGuard>,
    closing: tokio::sync::watch::Receiver<bool>,
    certs: Arc<CertReloader>,
    idle_timeout: Duration,
    preface_timeout: Duration,
}

/// The bytes a connection sends first: the HTTP/2 client preface, or more than the shortest HTTP/1.1 request head.
const PREFACE_LEN: usize = 24;

/// How a connection is being closed.
enum Closing {
    /// Not asked to close.
    Open,
    /// Asked to close because it was idle: it is dropped once it has had no call in flight for the grace period, so that a call it
    /// took while the close was announced runs to its end.
    Idle,
    /// Asked to close because the server shuts down: it is dropped at the end of the grace period, whatever runs on it.
    Shutdown(std::pin::Pin<Box<tokio::time::Sleep>>),
}

fn accept(tcp: TcpStream, a: Accepted) {
    let Accepted {
        remote,
        acceptor,
        service,
        guard,
        mut closing,
        certs,
        idle_timeout,
        preface_timeout,
    } = a;
    tokio::spawn(async move {
        let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                // A client may have refused a certificate that was replaced on disk: read the files again.
                tracing::debug!(%remote, error = %e, "TLS handshake failed");
                certs.kick.notify_one();
                return;
            }
            Err(_) => {
                tracing::debug!(%remote, "TLS handshake timed out");
                return;
            }
        };
        let (_, session) = stream.get_ref();
        let tls = Arc::new(TlsState {
            version: session.protocol_version().map_or(0, u16::from),
            alpn: session.alpn_protocol().map(<[u8]>::to_vec),
            peer_certificates: session
                .peer_certificates()
                .map(|c| c.iter().map(|d| d.to_vec()).collect())
                .unwrap_or_default(),
        });
        let activity = Arc::new(Activity::new());
        let calls = activity.clone();
        let svc = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
            let active = calls.start();
            let (service, guard, tls) = (service.clone(), guard.clone(), tls.clone());
            async move {
                let mut req = req;
                let verdict = guard.check(&mut req, &tls, remote).await;
                let res = checked(service, req, verdict).await?;
                Ok::<_, std::convert::Infallible>(res.map(|body| Tracked {
                    body,
                    _active: active,
                }))
            }
        });
        let mut builder = AutoBuilder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HANDSHAKE_TIMEOUT)
            .max_buf_size(usize::try_from(MAX_HEADER_BYTES * 2).unwrap_or(usize::MAX));
        builder.http2().max_header_list_size(MAX_HEADER_BYTES);
        let read = Arc::new(AtomicUsize::new(0));
        let conn = builder
            .serve_connection(
                TokioIo::new(Counted {
                    inner: stream,
                    read: read.clone(),
                }),
                svc,
            )
            .into_owned();
        tokio::pin!(conn);
        // The connection ends by itself, or is asked to close when the server shuts down or when it has had no call in flight for the
        // idle limit. One asked to close by the shutdown is dropped after the grace period; one asked to close as idle is dropped
        // once it has had no call in flight for the grace period. One that has sent neither a preface nor a call when the preface
        // time is up is dropped, as the Go listener drops it.
        let mut state = Closing::Open;
        let mut preface = Some(Box::pin(tokio::time::sleep(preface_timeout)));
        loop {
            tokio::select! {
                done = conn.as_mut() => {
                    if let Err(e) = done {
                        tracing::debug!(error = %e, "connection ended with an error");
                    }
                    break;
                }
                () = async { if let Some(s) = preface.as_mut() { s.await } }, if preface.is_some() => {
                    preface = None;
                    if read.load(Ordering::SeqCst) < PREFACE_LEN && !activity.started() {
                        tracing::debug!(%remote, "connection dropped: no preface");
                        break;
                    }
                }
                _ = closing.changed(), if !matches!(state, Closing::Shutdown(_)) => {
                    if matches!(state, Closing::Open) {
                        conn.as_mut().graceful_shutdown();
                    }
                    state = Closing::Shutdown(Box::pin(tokio::time::sleep(GRACE)));
                }
                () = activity.idle_for(idle_timeout), if matches!(state, Closing::Open) => {
                    tracing::debug!(%remote, "idle connection closed");
                    conn.as_mut().graceful_shutdown();
                    activity.touch();
                    state = Closing::Idle;
                }
                () = activity.idle_for(GRACE), if matches!(state, Closing::Idle) => {
                    tracing::debug!(%remote, "idle connection dropped after it was asked to close");
                    break;
                }
                () = async { if let Closing::Shutdown(s) = &mut state { s.await } }, if matches!(state, Closing::Shutdown(_)) => {
                    tracing::debug!(%remote, "connection dropped after the grace period of the shutdown");
                    break;
                }
            }
        }
        drop(closing);
    });
}

/// The calls in flight on one connection, and when the last one ended.
struct Activity {
    active: AtomicUsize,
    started: AtomicBool,
    last: Mutex<Instant>,
    quiet: Notify,
}

impl Activity {
    fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            started: AtomicBool::new(false),
            last: Mutex::new(Instant::now()),
            quiet: Notify::new(),
        }
    }

    /// A call starts; it ends when the guard is dropped, with the body of its answer.
    fn start(self: &Arc<Self>) -> Active {
        self.started.store(true, Ordering::SeqCst);
        self.active.fetch_add(1, Ordering::SeqCst);
        Active(self.clone())
    }

    /// Whether a call has ever started on the connection.
    fn started(&self) -> bool {
        self.started.load(Ordering::SeqCst)
    }

    /// Counts the time with no call in flight from now.
    fn touch(&self) {
        *self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }

    /// Resolves once the connection has had no call in flight for `d`.
    async fn idle_for(&self, d: Duration) {
        loop {
            let quiet = self.quiet.notified();
            if self.active.load(Ordering::SeqCst) == 0 {
                let since = self
                    .last
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .elapsed();
                if since >= d {
                    return;
                }
                tokio::time::sleep(d - since).await;
            } else {
                quiet.await;
            }
        }
    }
}

/// The stream of a connection, counting the bytes read from it.
struct Counted<S> {
    inner: S,
    read: Arc<AtomicUsize>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Counted<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        if n > 0 {
            self.read.fetch_add(n, Ordering::SeqCst);
        }
        polled
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One call in flight on a connection.
struct Active(Arc<Activity>);

impl Drop for Active {
    fn drop(&mut self) {
        *self
            .0
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
        if self.0.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.quiet.notify_one();
        }
    }
}

/// The body of an answer, which holds its call in flight until it is sent or dropped.
struct Tracked {
    body: connectrpc::ConnectRpcBody,
    _active: Active,
}

impl hyper::body::Body for Tracked {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, Self::Error>>> {
        std::pin::Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// The check of the network listener: who is the caller (the authenticator), and is it admitted (the host's rule). It runs on the
/// request head, before a byte of the body is read.
struct NetGuard {
    auth: Arc<dyn Authenticator>,
    rule: AdmitCaller,
    on_refused: Option<OnRefused>,
}

impl NetGuard {
    /// Decides one request; an admitted one gets its [`Caller`] and remote address in its extensions.
    async fn check<B>(
        &self,
        req: &mut http::Request<B>,
        tls: &TlsState,
        remote: SocketAddr,
    ) -> Result<(), Refuse> {
        let procedure = req.uri().path().to_owned();
        let verified = self.auth.authenticate(req.headers(), tls).await;
        let w = match verified {
            Ok(w) => w,
            Err(detail) => {
                let (code, reason) = if detail == DETAIL_KEYS {
                    (ErrorCode::Unavailable, REASON_KEYS)
                } else {
                    (ErrorCode::Unauthenticated, REASON_TOKEN)
                };
                return Err(self.refuse(code, reason, procedure, None, remote, Some(detail)));
            }
        };
        let c = Caller::Workload(w);
        if let Err(reason) = self.rule.decide(&c, &procedure) {
            return Err(self.refuse(
                ErrorCode::PermissionDenied,
                reason,
                procedure,
                Some(c),
                remote,
                None,
            ));
        }
        req.extensions_mut().insert(c);
        req.extensions_mut().insert(Remote(remote));
        Ok(())
    }

    /// Logs a refusal and tells the observer. The path is what the caller sent, so it is not logged, and neither is a claim that did
    /// not verify.
    fn refuse(
        &self,
        code: ErrorCode,
        reason: &'static str,
        procedure: String,
        caller: Option<Caller>,
        remote: SocketAddr,
        detail: Option<&'static str>,
    ) -> Refuse {
        let remote = Some(remote);
        let name = caller
            .as_ref()
            .and_then(Caller::workload)
            .map(ToString::to_string);
        tracing::info!(
            reason,
            remote = remote.map(|r| r.to_string()),
            detail,
            caller = name,
            "call refused"
        );
        if let Some(observe) = &self.on_refused {
            observe.tell(&Refused {
                reason,
                peer: None,
                procedure,
                caller,
                remote,
                detail,
            });
        }
        Refuse { code, reason }
    }
}

/// The server's certificate, read again from its files.
struct CertReloader {
    cert_file: PathBuf,
    key_file: PathBuf,
    provider: Arc<CryptoProvider>,
    cur: RwLock<Option<Arc<CertifiedKey>>>,
    /// The bytes of the files the current pair was read from.
    read: Mutex<(Vec<u8>, Vec<u8>)>,
    kick: Notify,
}

impl fmt::Debug for CertReloader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertReloader")
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .finish_non_exhaustive()
    }
}

impl CertReloader {
    /// Reads the pair, and takes it when the two match and the certificate is valid now.
    fn load(&self) -> anyhow::Result<()> {
        let cert_pem = std::fs::read(&self.cert_file)
            .with_context(|| format!("read {}", self.cert_file.display()))?;
        let key_pem = std::fs::read(&self.key_file)
            .with_context(|| format!("read {}", self.key_file.display()))?;
        {
            let read = self
                .read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let have = self
                .cur
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some();
            if have && read.0 == cert_pem && read.1 == key_pem {
                return Ok(());
            }
        }
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<_, _>>()
            .context("the certificate file is not PEM")?;
        let Some(leaf) = chain.first() else {
            bail!("no certificate in the certificate file");
        };
        let (not_before, not_after) =
            crate::der::validity(leaf).context("the certificate's validity cannot be read")?;
        let now = SystemTime::now();
        if now < not_before || now > not_after {
            bail!("the certificate is not valid now");
        }
        let key = PrivateKeyDer::from_pem_slice(&key_pem).context("the key file is not PEM")?;
        let key = self.provider.key_provider.load_private_key(key)?;
        let certified = CertifiedKey::new(chain, key);
        certified
            .keys_match()
            .context("the certificate and the key do not match")?;
        let first = {
            let mut cur = self
                .cur
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let first = cur.is_none();
            *cur = Some(Arc::new(certified));
            first
        };
        *self
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (cert_pem, key_pem);
        if !first {
            tracing::info!(not_after = ?not_after, "server certificate reloaded");
        }
        Ok(())
    }

    /// Reads the files every interval and after a failed handshake (at most once a second).
    async fn run(self: Arc<Self>, every: Duration) {
        let mut tick = tokio::time::interval(every);
        tick.tick().await;
        let mut last_kick: Option<Instant> = None;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                () = self.kick.notified() => {
                    if last_kick.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
                        continue;
                    }
                    last_kick = Some(Instant::now());
                }
            }
            if let Err(e) = self.load() {
                tracing::warn!(error = %format!("{e:#}"), "server certificate not reloaded; the old one is kept");
            }
        }
    }
}

impl ResolvesServerCert for CertReloader {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.cur
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}
