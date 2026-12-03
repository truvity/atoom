//! The network listener (record 0027): TLS 1.3 over TCP, an authenticator before the message is decoded, the host's rule over the
//! [`Caller`], and the handler with the caller in its extensions. The Rust half of the Go `socket.ServeTLS`.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, bail};
use connectrpc::error::ErrorCode;
use connectrpc::interceptor::{
    Interceptor, Next, NextStream, PayloadStream, StreamRequest, StreamResponse, UnaryRequest,
    UnaryResponse, async_trait,
};
use connectrpc::{ConnectError, ConnectRpcService, DeadlinePolicy, RequestContext, Router};
use futures::future::BoxFuture;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tower::Service;

use atoom_common::refusal::new as refusal;

use crate::call::Inherit;
use crate::guard::{
    AdmitCaller, Allow, Caller, OnRefused, REASON_CALLER, Refused, Remote, Workload,
};
use crate::satoken;
use crate::server::DEFAULT_DEADLINE;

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
/// The time a TLS handshake, and then the head of a request over HTTP/1.1, may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The bound of a request's header block: a token of at most 16 KiB, with room.
const MAX_HEADER_BYTES: u32 = 32 << 10;
/// How long a graceful shutdown waits for calls in flight.
const GRACE: Duration = Duration::from_secs(5);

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
    /// The host's interceptors, run after the guard admitted a call.
    interceptors: Vec<Arc<dyn Interceptor>>,
    /// How often the certificate is read again: 30 seconds; shorter in a test.
    pub(crate) reload_every: Duration,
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
            interceptors: Vec::new(),
            reload_every: RELOAD_EVERY,
        }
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

    let mut service = ConnectRpcService::new(router)
        .with_deadline_policy(DeadlinePolicy::new().with_default_timeout(cfg.default_deadline));
    service = service.with_interceptor(NetGuard {
        auth,
        rule,
        on_refused: cfg.on_refused.clone(),
    });
    for i in cfg.interceptors {
        service = service.with_interceptor_arc(i);
    }
    service = service.with_interceptor(Inherit);
    tracing::info!(listen = %cfg.listen, "listening with TLS");

    let reload = tokio::spawn(certs.clone().run(cfg.reload_every));
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);
    let result = loop {
        tokio::select! {
            () = &mut shutdown => break Ok(()),
            accepted = listener.accept() => match accepted {
                Ok((stream, remote)) => {
                    accept(stream, remote, acceptor.clone(), service.clone(), graceful.watcher(), certs.clone());
                }
                Err(e) => break Err(e).context("accept"),
            },
        }
    };
    drop(listener);
    reload.abort();
    if tokio::time::timeout(GRACE, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("calls still running after the grace period");
    }
    result
}

/// What the server knows of the connection a request came on.
#[derive(Clone)]
struct Conn {
    remote: SocketAddr,
    tls: Arc<TlsState>,
}

fn accept(
    tcp: TcpStream,
    remote: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    service: ConnectRpcService,
    watcher: hyper_util::server::graceful::Watcher,
    certs: Arc<CertReloader>,
) {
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
        let conn = Conn {
            remote,
            tls: Arc::new(TlsState {
                version: session.protocol_version().map_or(0, u16::from),
                alpn: session.alpn_protocol().map(<[u8]>::to_vec),
                peer_certificates: session
                    .peer_certificates()
                    .map(|c| c.iter().map(|d| d.to_vec()).collect())
                    .unwrap_or_default(),
            }),
        };
        let svc =
            hyper::service::service_fn(move |mut req: http::Request<hyper::body::Incoming>| {
                req.extensions_mut().insert(conn.clone());
                let mut service = service.clone();
                async move { service.call(req).await }
            });
        let mut builder = AutoBuilder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HANDSHAKE_TIMEOUT)
            .max_buf_size(usize::try_from(MAX_HEADER_BYTES * 2).unwrap_or(usize::MAX));
        builder.http2().max_header_list_size(MAX_HEADER_BYTES);
        let served = builder
            .serve_connection(TokioIo::new(stream), svc)
            .into_owned();
        if let Err(e) = watcher.watch(served).await {
            tracing::debug!(error = %e, "connection ended with an error");
        }
    });
}

/// The check of the network listener: who is the caller (the authenticator), and is it admitted (the host's rule).
struct NetGuard {
    auth: Arc<dyn Authenticator>,
    rule: AdmitCaller,
    on_refused: Option<OnRefused>,
}

impl NetGuard {
    async fn check(&self, ctx: &mut RequestContext) -> Result<(), ConnectError> {
        let procedure = ctx.path().unwrap_or("").to_owned();
        let Some(conn) = ctx.extensions().get::<Conn>().cloned() else {
            // Not a request of this listener's connections: nobody to name.
            return Err(self.refuse(
                ErrorCode::PermissionDenied,
                REASON_CALLER,
                procedure,
                None,
                None,
                None,
            ));
        };
        let verified = self.auth.authenticate(ctx.headers(), &conn.tls).await;
        let w = match verified {
            Ok(w) => w,
            Err(detail) => {
                let (code, reason) = if detail == DETAIL_KEYS {
                    (ErrorCode::Unavailable, REASON_KEYS)
                } else {
                    (ErrorCode::Unauthenticated, REASON_TOKEN)
                };
                return Err(self.refuse(
                    code,
                    reason,
                    procedure,
                    None,
                    Some(conn.remote),
                    Some(detail),
                ));
            }
        };
        let c = Caller::Workload(w);
        if let Err(reason) = self.rule.decide(&c, &procedure) {
            return Err(self.refuse(
                ErrorCode::PermissionDenied,
                reason,
                procedure,
                Some(c),
                Some(conn.remote),
                None,
            ));
        }
        ctx.extensions_mut().insert(c);
        ctx.extensions_mut().insert(Remote(conn.remote));
        Ok(())
    }

    /// Logs a refusal, tells the observer and makes the error. The path is what the caller sent, so it is not logged, and neither is a
    /// claim that did not verify.
    fn refuse(
        &self,
        code: ErrorCode,
        reason: &'static str,
        procedure: String,
        caller: Option<Caller>,
        remote: Option<SocketAddr>,
        detail: Option<&'static str>,
    ) -> ConnectError {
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
        refusal(code, reason, "")
    }
}

#[async_trait]
impl Interceptor for NetGuard {
    async fn intercept_unary(
        &self,
        mut req: UnaryRequest,
        next: Next<'_>,
    ) -> Result<UnaryResponse, ConnectError> {
        self.check(&mut req.ctx).await?;
        next.run(req).await
    }

    async fn intercept_streaming(
        &self,
        mut req: StreamRequest,
        inbound: PayloadStream,
        next: NextStream<'_>,
    ) -> Result<StreamResponse, ConnectError> {
        self.check(&mut req.ctx).await?;
        next.run(req, inbound).await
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
