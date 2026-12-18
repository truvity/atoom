//! The guard of a socket: who may call, decided from the kernel's word about the peer (or, on the network listener, from what the
//! authenticator verified), before the message is decoded.

use connectrpc::error::ErrorCode;
use connectrpc::interceptor::{
    Interceptor, Next, NextStream, PayloadStream, StreamRequest, StreamResponse, UnaryRequest,
    UnaryResponse, async_trait,
};
use connectrpc::{ConnectError, RequestContext};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UnixStream;

use atoom_common::refusal::new as refusal;

/// The reason of the refusal of a caller the guard does not admit (`atoom.common.v1alpha1.Refusal`).
pub const REASON_CALLER: &str = "caller";

/// The caller of a call: what the kernel said about the process at the other end of the connection (`SO_PEERCRED` on Linux,
/// `getpeereid` on macOS), read once when the connection was accepted. A handler reads it with [`peer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The uid of the peer process.
    pub uid: u32,
    /// The gid of the peer process.
    pub gid: u32,
    /// The pid of the peer process (`None` where the platform does not say, as macOS does not).
    pub pid: Option<i32>,
}

impl Peer {
    /// Reads the credentials of the connection's peer.
    pub(crate) fn read(stream: &UnixStream) -> std::io::Result<Self> {
        let c = stream.peer_cred()?;
        Ok(Self {
            uid: c.uid(),
            gid: c.gid(),
            pid: c.pid(),
        })
    }
}

/// The caller of the call being served, set by the server from the connection's peer credentials. `None` outside a handler of a
/// server built by [`serve`](crate::serve), or when the platform could not read them (only a server that admits any uid serves such a
/// connection).
#[must_use]
pub fn peer(ext: &http::Extensions) -> Option<&Peer> {
    ext.get::<Peer>()
}

/// Who called: a UNIX peer the kernel reported, or a workload an authenticator verified on the network listener (record 0027). It sits
/// beside [`Peer`], which does not change: a rule written for uids ([`Allow::check`]) never sees a workload, and so never reads one as
/// uid 0. A handler reads it with [`caller`]; a host's rule over it is [`Allow::check_caller`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Caller {
    /// A process at the other end of a UNIX socket: what the kernel reported.
    Unix(Peer),
    /// A workload at the other end of the network listener ([`serve_tls`](crate::serve_tls)): what the authenticator verified.
    Workload(Workload),
}

impl Caller {
    /// The kind, for a log: `unix` or `workload`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Unix(_) => "unix",
            Self::Workload(_) => "workload",
        }
    }

    /// The workload, when the caller is one.
    #[must_use]
    pub fn workload(&self) -> Option<&Workload> {
        match self {
            Self::Workload(w) => Some(w),
            Self::Unix(_) => None,
        }
    }

    /// The peer, when the caller is a UNIX one.
    #[must_use]
    pub fn peer(&self) -> Option<&Peer> {
        match self {
            Self::Unix(p) => Some(p),
            Self::Workload(_) => None,
        }
    }
}

/// What an authenticator verified about a caller on the network listener: for a projected Kubernetes ServiceAccount token, its claims
/// ([`satoken`](crate::satoken)). A field the authenticator does not know is `None`. [`Workload::new`] makes one with the three names
/// that every authenticator has; a host's own authenticator, or a test, sets the others.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Workload {
    /// The token's `iss`, equal to the configured issuer.
    pub issuer: String,
    /// `kubernetes.io.namespace`.
    pub namespace: String,
    /// `kubernetes.io.serviceaccount.name`.
    pub service_account: String,
    /// `kubernetes.io.serviceaccount.uid`.
    pub service_account_uid: Option<String>,
    /// `kubernetes.io.pod.name`: always present for a token (record 0027, Q4).
    pub pod: Option<String>,
    /// `kubernetes.io.pod.uid`.
    pub pod_uid: Option<String>,
    /// `kubernetes.io.node.name`, when the cluster sets it.
    pub node: Option<String>,
    /// `kubernetes.io.node.uid`, when the cluster sets it.
    pub node_uid: Option<String>,
    /// `jti`, when the cluster sets it: for the record of a call, not for a rule.
    pub token_id: Option<String>,
}

impl Workload {
    /// A workload of this issuer, namespace and ServiceAccount, with nothing else known.
    #[must_use]
    pub fn new(
        issuer: impl Into<String>,
        namespace: impl Into<String>,
        service_account: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            namespace: namespace.into(),
            service_account: service_account.into(),
            ..Self::default()
        }
    }
}

impl fmt::Display for Workload {
    /// `sa:<namespace>/<name>`: the name for a log, and for a host that keys its rules by it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sa:{}/{}", self.namespace, self.service_account)
    }
}

/// The caller of the call being served: on the UNIX socket a [`Caller::Unix`] around the [`peer`] (`None` when the platform could not
/// read the credentials), on the network listener the [`Caller::Workload`] the authenticator verified. `None` outside a handler of a
/// server built by [`serve`](crate::serve) or [`serve_tls`](crate::serve_tls).
#[must_use]
pub fn caller(ext: &http::Extensions) -> Option<Caller> {
    ext.get::<Caller>()
        .cloned()
        .or_else(|| peer(ext).map(|p| Caller::Unix(*p)))
}

/// The remote address of the call being served on the network listener, for a log only. `None` on the UNIX socket.
#[must_use]
pub fn remote(ext: &http::Extensions) -> Option<SocketAddr> {
    ext.get::<Remote>().map(|r| r.0)
}

/// The remote address of a connection of the network listener, in the request's extensions.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Remote(pub(crate) SocketAddr);

/// Who may call a socket. The file mode of the socket is the first wall and this is the second: a process that can open the socket
/// is still refused (`permission_denied`, reason `caller`) unless its uid is admitted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Allow {
    /// Only the uid this process runs as. The default: with the default mode 0600 it is what the file system allowed already, with
    /// the one difference that root is refused too.
    #[default]
    SameUid,
    /// Exactly these uids, and no other: the uid of this process is not in the set unless it is listed. An empty list admits nobody.
    Uids(Vec<u32>),
    /// Every uid that can open the socket: the file permission is the only guard. A host that wants the plain behaviour says so.
    Any,
    /// The host's own rule ([`Allow::check`]): asked for every call with the peer the kernel reported and the procedure, before the
    /// message is decoded. A call whose peer could not be read is refused with the reason `caller` without asking it.
    Check(Admit),
    /// The host's own rule over a [`Caller`] ([`Allow::check_caller`]), on the UNIX socket and on the network listener alike. It is the
    /// only kind that [`serve_tls`](crate::serve_tls) takes.
    CheckCaller(AdmitCaller),
}

impl Allow {
    /// The host's own rule of who may call: `rule(peer, procedure)` returns `Ok(())` to admit the call, or `Err(reason)` to refuse
    /// it with `permission_denied` and a `Refusal` of that reason (an empty reason is `caller`). The procedure is the path the
    /// caller sent, so it names what was asked, not who asked. The rule runs on the task of the request: it decides from what it
    /// is handed, and does not block.
    #[must_use]
    pub fn check(
        rule: impl Fn(&Peer, &str) -> Result<(), &'static str> + Send + Sync + 'static,
    ) -> Self {
        Self::Check(Admit(Arc::new(rule)))
    }

    /// The host's own rule of who may call, over a [`Caller`]: on the UNIX socket it is asked with a [`Caller::Unix`] around the peer
    /// the kernel reported, on the network listener with the [`Caller::Workload`] the authenticator verified, and the procedure, before
    /// the message is decoded. It returns `Ok(())` to admit the call, or `Err(reason)` to refuse it with `permission_denied` and a
    /// `Refusal` of that reason (an empty reason is `caller`). One rule serves both listeners. A call whose caller is not known is
    /// refused with the reason `caller` without asking it. The rule runs on the task of the request and does not block.
    #[must_use]
    pub fn check_caller(
        rule: impl Fn(&Caller, &str) -> Result<(), &'static str> + Send + Sync + 'static,
    ) -> Self {
        Self::CheckCaller(AdmitCaller(Arc::new(rule)))
    }

    /// Whether a caller with this uid is admitted, by a process that runs as `own`. A [`Allow::Check`] rule is asked with a peer
    /// that carries only the uid (gid 0, no pid) and an empty procedure, and a [`Allow::CheckCaller`] rule with a [`Caller::Unix`]
    /// around that peer; the server asks them with the whole peer.
    #[must_use]
    pub fn admits(&self, uid: u32, own: u32) -> bool {
        let peer = Peer {
            uid,
            gid: 0,
            pid: None,
        };
        self.decide(&peer, own, "").is_ok()
    }

    /// The decision for one call: `Ok(())`, or the reason of the refusal.
    fn decide(&self, peer: &Peer, own: u32, procedure: &str) -> Result<(), &'static str> {
        let admitted = match self {
            Self::SameUid => peer.uid == own,
            Self::Uids(set) => set.contains(&peer.uid),
            Self::Any => true,
            Self::Check(rule) => {
                return (rule.0)(peer, procedure).map_err(or_caller);
            }
            Self::CheckCaller(rule) => {
                return rule.decide(&Caller::Unix(*peer), procedure);
            }
        };
        if admitted { Ok(()) } else { Err(REASON_CALLER) }
    }
}

/// An empty reason is `caller`.
fn or_caller(reason: &'static str) -> &'static str {
    if reason.is_empty() {
        REASON_CALLER
    } else {
        reason
    }
}

/// The rule of [`Allow::check_caller`]. Two rules are equal when they are the same rule (the same allocation), not when they decide
/// alike.
#[derive(Clone)]
pub struct AdmitCaller(Arc<CallerRule>);

/// A rule over a caller: the caller and the procedure in, `Ok(())` or the reason of the refusal out.
type CallerRule = dyn Fn(&Caller, &str) -> Result<(), &'static str> + Send + Sync;

impl AdmitCaller {
    pub(crate) fn decide(&self, c: &Caller, procedure: &str) -> Result<(), &'static str> {
        (self.0)(c, procedure).map_err(or_caller)
    }
}

impl fmt::Debug for AdmitCaller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdmitCaller(..)")
    }
}

impl PartialEq for AdmitCaller {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for AdmitCaller {}

/// The rule of [`Allow::check`]. Two rules are equal when they are the same rule (the same allocation), not when they decide alike.
#[derive(Clone)]
pub struct Admit(Arc<Rule>);

/// A rule: the peer and the procedure in, `Ok(())` or the reason of the refusal out.
type Rule = dyn Fn(&Peer, &str) -> Result<(), &'static str> + Send + Sync;

impl fmt::Debug for Admit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Admit(..)")
    }
}

impl PartialEq for Admit {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Admit {}

/// A call the guard refused, as the host's observer ([`OnRefused`]) is told of it: the reason, the peer the kernel reported (`None`
/// when its credentials could not be read, and on the network listener) and the procedure the caller sent. Never a byte of the
/// message.
///
/// `caller` is the caller in the shape of [`caller`]: on the UNIX socket a [`Caller::Unix`] around the peer; on the network listener
/// the [`Caller::Workload`] only when the authenticator verified it (a refusal by the host's rule), so that a claim that did not verify
/// is never handed on as an identity. `remote` is the remote address on the network listener. `detail` is the authenticator's fixed
/// word when it refused (`missing`, `signature`, `expired`, `keys`, ...); the client is told only the reason.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Refused {
    /// The reason of the `Refusal`: `caller`, `token`, `keys`, or the reason the host's rule gave.
    pub reason: &'static str,
    /// The caller, as the kernel reported it.
    pub peer: Option<Peer>,
    /// The path of the call, as the caller sent it: what was asked, not a name the host can trust.
    pub procedure: String,
    /// The caller, when it is known: the peer on the UNIX socket, a verified workload on the network listener.
    pub caller: Option<Caller>,
    /// The remote address of the connection on the network listener.
    pub remote: Option<SocketAddr>,
    /// The authenticator's word when it refused the call.
    pub detail: Option<&'static str>,
}

/// The host's observer of the calls the guard refuses (`ServerConfig::on_refused`, `TlsConfig::on_refused`), for an audit of refusals. It runs on the task of
/// the refused request, after the decision and before the answer: it must not block, and a host that does slow work with a refusal
/// (writes it somewhere, counts it past a rate) hands it to a task of its own.
#[derive(Clone)]
pub struct OnRefused(Arc<dyn Fn(&Refused) + Send + Sync>);

impl OnRefused {
    /// An observer that calls `f` for every refused call.
    #[must_use]
    pub fn new(f: impl Fn(&Refused) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    /// Tells the observer of one refusal.
    pub(crate) fn tell(&self, r: &Refused) {
        (self.0)(r);
    }
}

impl fmt::Debug for OnRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnRefused(..)")
    }
}

/// The check of the UNIX socket, asked for every request by the server before the request reaches the Connect service, so before a
/// byte of its body is read ([`refused_request`]).
pub(crate) struct Guard {
    allow: Allow,
    own: u32,
    on_refused: Option<OnRefused>,
}

impl Guard {
    pub(crate) fn new(allow: Allow, on_refused: Option<OnRefused>) -> Self {
        Self {
            allow,
            own: rustix::process::geteuid().as_raw(),
            on_refused,
        }
    }

    /// Decides one request of the peer `found` (`None` when its credentials could not be read) for `procedure`, the path it sent; a
    /// refusal is logged and told to the observer.
    pub(crate) fn check(&self, found: Option<Peer>, procedure: &str) -> Result<(), Refuse> {
        let decided = match &found {
            Some(p) => self.allow.decide(p, self.own, procedure),
            // Without credentials the caller cannot be named, and no rule is asked.
            None => Err(REASON_CALLER),
        };
        let Err(reason) = decided else {
            return Ok(());
        };
        tracing::info!(
            procedure,
            caller_uid = found.map(|p| p.uid),
            reason,
            "call refused"
        );
        if let Some(observe) = &self.on_refused {
            (observe.0)(&Refused {
                reason,
                peer: found,
                procedure: procedure.to_owned(),
                caller: found.map(Caller::Unix),
                remote: None,
                detail: None,
            });
        }
        Err(Refuse {
            code: ErrorCode::PermissionDenied,
            reason,
        })
    }
}

/// A refusal the server decided before the request reached the Connect service: the code and the reason of its `Refusal`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Refuse {
    pub(crate) code: ErrorCode,
    pub(crate) reason: &'static str,
}

/// The request that answers a refusal: the same path, headers and extensions with the [`Refuse`] in them, and no byte of the body
/// the caller sent. The body is replaced by the smallest one the protocol takes (nothing for a Connect unary call, one empty envelope
/// for the enveloped shapes), the compression headers are dropped and a Connect `GET` becomes a `POST` of its codec, so that the Connect
/// service reaches the first interceptor, [`Refuser`], at once, and the answer has the shape of the protocol the caller spoke. The
/// body the caller sent is dropped unread, and the observer has been told already.
pub(crate) fn refused_request<B>(req: http::Request<B>, r: Refuse) -> http::Request<OneChunk> {
    let (mut parts, _unread) = req.into_parts();
    let ct = parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let enveloped = ct.starts_with("application/grpc") || ct.starts_with("application/connect+");
    if parts.method == http::Method::GET {
        let json = parts
            .uri
            .query()
            .is_some_and(|q| q.split('&').any(|p| p == "encoding=json"));
        parts.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static(if json {
                "application/json"
            } else {
                "application/proto"
            }),
        );
    }
    parts.method = http::Method::POST;
    if let Ok(path) = parts.uri.path().parse() {
        parts.uri = path;
    }
    for h in [
        "content-encoding",
        "connect-content-encoding",
        "grpc-encoding",
        "content-length",
        "transfer-encoding",
    ] {
        parts.headers.remove(h);
    }
    parts.extensions.insert(r);
    let body = if enveloped {
        // One message of no bytes, not compressed: flags 0 and a length of 0.
        bytes::Bytes::from_static(&[0, 0, 0, 0, 0])
    } else {
        bytes::Bytes::new()
    };
    http::Request::from_parts(parts, OneChunk(Some(body)))
}

/// A body of one chunk, for [`refused_request`].
pub(crate) struct OneChunk(Option<bytes::Bytes>);

impl hyper::body::Body for OneChunk {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, Self::Error>>> {
        std::task::Poll::Ready(
            self.get_mut()
                .0
                .take()
                .filter(|b| !b.is_empty())
                .map(|b| Ok(hyper::body::Frame::data(b))),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.0.as_ref().is_none_or(bytes::Bytes::is_empty)
    }
}

/// The first interceptor of a server: it answers a request that carries a [`Refuse`] with its refusal, before any other interceptor
/// and before the handler, and lets every other request pass.
pub(crate) struct Refuser;

impl Refuser {
    fn check(ctx: &RequestContext) -> Result<(), ConnectError> {
        match ctx.extensions().get::<Refuse>() {
            Some(r) => Err(refusal(r.code, r.reason, "")),
            None => Ok(()),
        }
    }
}

#[async_trait]
impl Interceptor for Refuser {
    async fn intercept_unary(
        &self,
        req: UnaryRequest,
        next: Next<'_>,
    ) -> Result<UnaryResponse, ConnectError> {
        Self::check(&req.ctx)?;
        next.run(req).await
    }

    async fn intercept_streaming(
        &self,
        req: StreamRequest,
        inbound: PayloadStream,
        next: NextStream<'_>,
    ) -> Result<StreamResponse, ConnectError> {
        Self::check(&req.ctx)?;
        next.run(req, inbound).await
    }
}
