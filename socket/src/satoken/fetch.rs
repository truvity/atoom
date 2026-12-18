//! The fetch of the key set: through the issuer's discovery document, or at the configured URL, over https only.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{Request, Uri};
use hyper::body::Body as _;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};

use super::claims::{ALG_ES256, ALG_RS256};
use super::{FETCH_TIMEOUT, Keys, MAX_KEY_SET_SIZE, MAX_MAX_AGE, Options, PublicKey};

/// The most entries a key set may have, as the Go verifier's `jwks.MaxKeys`.
pub(crate) const MAX_KEYS: usize = 64;

/// Whether a resolved address is outside what a key fetch may reach, by the rule of the Go verifier for an issuer that allows private
/// addresses (satoken's does, since the key endpoint is the cluster's API server): unspecified, multicast, link-local (the metadata
/// address among them), `0.0.0.0/8`, `240.0.0.0/4` and the IPv6 forms that embed another IPv4 address (NAT64 `64:ff9b::/96`, 6to4
/// `2002::/16`, Teredo `2001::/32`) are refused always; loopback and private addresses are taken.
pub(crate) fn blocked_address(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_link_local()
                || o[0] == 0
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0])
                || s[0] == 0x2002
                || (s[0] == 0x2001 && s[1] == 0)
        }
    }
}

/// Resolves `host` and connects to the first of its addresses that is not refused ([`blocked_address`]): the address is checked after
/// the name is resolved, on every attempt, as the Go verifier's dialer does.
async fn connect(host: &str, port: u16) -> anyhow::Result<tokio::net::TcpStream> {
    let mut last = None;
    for addr in tokio::net::lookup_host((host, port)).await? {
        if blocked_address(addr.ip()) {
            last.get_or_insert_with(|| anyhow!("the address is refused"));
            continue;
        }
        match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e.into()),
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("the host has no address")))
}

/// The `host:port` of an https URL with a host, or `None`.
pub(crate) fn https_authority(url: &str) -> Option<String> {
    let u: Uri = url.parse().ok()?;
    if u.scheme_str() != Some("https") {
        return None;
    }
    let a = u.authority()?;
    if a.host().is_empty() {
        return None;
    }
    Some(a.as_str().to_owned())
}

/// Reads a PEM file of CA certificates.
pub(crate) fn roots_of(path: &Path) -> anyhow::Result<rustls::RootCertStore> {
    let pem = std::fs::read(path).context("satoken: the key-set CA file")?;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&pem) {
        let Ok(c) = c else { continue };
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        bail!("satoken: the key-set CA file holds no certificate");
    }
    Ok(roots)
}

/// The system's roots, read once.
fn system_roots() -> anyhow::Result<Arc<rustls::RootCertStore>> {
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    if let Some(r) = ROOTS.get() {
        return Ok(r.clone());
    }
    let found = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    for c in found.certs {
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        bail!("no system roots");
    }
    Ok(ROOTS.get_or_init(|| Arc::new(roots)).clone())
}

/// Reads a small file whose content is a token.
fn read_secret_file(path: &Path) -> anyhow::Result<String> {
    let s = std::fs::read_to_string(path)?;
    let s = s.trim();
    if s.is_empty() {
        bail!("the bearer token file is empty");
    }
    Ok(s.to_owned())
}

/// Fetches the key set and returns its usable keys by kid and the `max-age` of its answer.
pub(crate) async fn fetch(
    o: &Options,
    src_authority: &str,
) -> anyhow::Result<(Keys, Option<Duration>)> {
    tokio::time::timeout(FETCH_TIMEOUT, fetch_inner(o, src_authority))
        .await
        .map_err(|_| anyhow!("timed out after {FETCH_TIMEOUT:?}"))?
}

async fn fetch_inner(o: &Options, src_authority: &str) -> anyhow::Result<(Keys, Option<Duration>)> {
    let roots = match &o.jwks_ca_file {
        Some(ca) => Arc::new(roots_of(ca)?),
        None => system_roots()?,
    };
    let tls = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    );
    let bearer = match &o.jwks_bearer_file {
        Some(f) => Some(read_secret_file(f).context("the bearer token file")?),
        None => None,
    };
    let g = Getter {
        tls,
        bearer,
        src_authority,
    };
    let jwks_url = match &o.jwks_url {
        Some(u) => u.clone(),
        None => {
            let (body, _) = g
                .get(&format!(
                    "{}/.well-known/openid-configuration",
                    o.issuer.trim_end_matches('/')
                ))
                .await
                .context("the discovery document")?;
            let doc: serde_json::Value = serde_json::from_slice(&body)
                .map_err(|_| anyhow!("the discovery document is not JSON"))?;
            if doc.get("issuer").and_then(|v| v.as_str()) != Some(o.issuer.as_str()) {
                bail!("the discovery document names another issuer");
            }
            let uri = doc.get("jwks_uri").and_then(|v| v.as_str()).unwrap_or("");
            if https_authority(uri).is_none() {
                bail!("the discovery document's jwks_uri is not an https URL");
            }
            uri.to_owned()
        }
    };
    let (body, max_age) = g.get(&jwks_url).await.context("the key set")?;
    Ok((parse_key_set(&body)?, max_age))
}

struct Getter<'a> {
    tls: Arc<rustls::ClientConfig>,
    bearer: Option<String>,
    src_authority: &'a str,
}

impl Getter<'_> {
    /// Fetches one document over https: a status of 200, at most [`MAX_KEY_SET_SIZE`] bytes. No redirect is followed: the answer of a
    /// redirect is not a 200 and is refused, as the Go verifier does. The bearer token goes only to the host of the configured source.
    async fn get(&self, url: &str) -> anyhow::Result<(Bytes, Option<Duration>)> {
        let res = self.once(url).await?;
        let status = res.status();
        if status != http::StatusCode::OK {
            bail!("status {}", status.as_u16());
        }
        let max_age = max_age_of(
            res.headers()
                .get(http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
        );
        let body = read_limited(res.into_body()).await?;
        Ok((body, max_age))
    }

    async fn once(&self, url: &str) -> anyhow::Result<http::Response<hyper::body::Incoming>> {
        let uri: Uri = url.parse().context("a URL")?;
        if uri.scheme_str() != Some("https") {
            bail!("not an https URL");
        }
        let authority = uri.authority().context("a URL with no host")?.clone();
        if authority.as_str().contains('@') {
            bail!("not an https URL");
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let port = authority.port_u16().unwrap_or(443);
        let tcp = connect(host, port).await?;
        let name = ServerName::try_from(host.to_owned()).context("the host's name")?;
        let mut tls = (*self.tls).clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, tcp)
            .await?;
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        let mut req = Request::get(path)
            .header(http::header::HOST, authority.as_str())
            .header(http::header::ACCEPT, "application/json");
        if let Some(b) = &self.bearer
            && authority.as_str() == self.src_authority
        {
            req = req.header(http::header::AUTHORIZATION, format!("Bearer {b}"));
        }
        let req = req.body(http_body_empty())?;
        Ok(send.send_request(req).await?)
    }
}

/// An empty request body.
fn http_body_empty() -> EmptyBody {
    EmptyBody
}

/// An empty body for a GET.
struct EmptyBody;

impl hyper::body::Body for EmptyBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        std::task::Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }
}

/// Reads a body of at most [`MAX_KEY_SET_SIZE`] bytes.
async fn read_limited(mut body: hyper::body::Incoming) -> anyhow::Result<Bytes> {
    let mut out = Vec::new();
    loop {
        let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await;
        match frame {
            None => break,
            Some(f) => {
                if let Ok(data) = f?.into_data() {
                    out.extend_from_slice(&data);
                    if out.len() > MAX_KEY_SET_SIZE {
                        bail!("larger than 256 KiB");
                    }
                }
            }
        }
    }
    Ok(out.into())
}

/// The `max-age` of a `Cache-Control` header, when it has a sane one.
pub(crate) fn max_age_of(h: &str) -> Option<Duration> {
    for d in h.split(',') {
        let Some((k, v)) = d.trim().split_once('=') else {
            continue;
        };
        if !k.eq_ignore_ascii_case("max-age") {
            continue;
        }
        let n: u64 = v.trim_matches('"').parse().ok()?;
        if n == 0 || n > MAX_MAX_AGE.as_secs() * 2 {
            return None;
        }
        return Some(Duration::from_secs(n));
    }
    None
}

/// The usable keys of a key set: RSA keys of 2048 bits or more for RS256, P-256 keys for ES256, each with a kid, for signatures. A key
/// that is not usable is left out; a set with no usable key, or with more than [`MAX_KEYS`] entries, is a failure, so that the last
/// good one is kept.
pub(crate) fn parse_key_set(body: &[u8]) -> anyhow::Result<Keys> {
    let set: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| anyhow!("the key set is not JSON"))?;
    let Some(keys) = set.get("keys").and_then(|k| k.as_array()) else {
        bail!("the key set is not JSON");
    };
    if keys.len() > MAX_KEYS {
        bail!("the key set has too many keys");
    }
    let mut out = Keys::new();
    for k in keys {
        let Some((kid, pk)) = usable(k) else { continue };
        out.entry(kid).or_default().push(pk);
    }
    if out.is_empty() {
        bail!("the key set has no usable key");
    }
    Ok(out)
}

/// One key of a JSON Web Key Set, when it is usable. Every member that is there is a string, as the Go verifier reads it.
fn usable(k: &serde_json::Value) -> Option<(String, PublicKey)> {
    let obj = k.as_object()?;
    let field = |name: &str| -> Option<Option<&str>> {
        match obj.get(name) {
            None | Some(serde_json::Value::Null) => Some(None),
            Some(serde_json::Value::String(s)) => Some(Some(s.as_str())),
            Some(_) => None,
        }
    };
    let (kty, kid, use_, alg) = (field("kty")?, field("kid")?, field("use")?, field("alg")?);
    let (n, e, crv, x, y) = (
        field("n")?,
        field("e")?,
        field("crv")?,
        field("x")?,
        field("y")?,
    );
    let kid = kid.filter(|k| !k.is_empty())?;
    if use_.is_some_and(|u| !u.is_empty() && u != "sig") {
        return None;
    }
    let alg = alg.unwrap_or("");
    let b64 = |s: Option<&str>| URL_SAFE_NO_PAD.decode(s.unwrap_or("")).ok();
    match kty? {
        "RSA" => {
            if !alg.is_empty() && alg != ALG_RS256 {
                return None;
            }
            let (n, e) = (b64(n)?, b64(e)?);
            if e.is_empty() || e.len() > 4 {
                return None;
            }
            // A modulus that is missing, empty or all zero has no first byte, and is no key.
            let n = strip_zeros(&n);
            let first = n.first()?;
            let bits = n.len() * 8 - first.leading_zeros() as usize;
            let ev = e.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
            if bits < 2048 || ev < 3 || ev % 2 == 0 {
                return None;
            }
            Some((
                kid.to_owned(),
                PublicKey::Rsa {
                    n: n.to_vec(),
                    e: strip_zeros(&e).to_vec(),
                },
            ))
        }
        "EC" => {
            if (!alg.is_empty() && alg != ALG_ES256) || crv != Some("P-256") {
                return None;
            }
            let (x, y) = (b64(x)?, b64(y)?);
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut point = Vec::with_capacity(65);
            point.push(4);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            // A point that is not on the curve is no key.
            aws_lc_rs::signature::ParsedPublicKey::new(
                &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
                &point,
            )
            .ok()?;
            Some((kid.to_owned(), PublicKey::Ec(point)))
        }
        _ => None,
    }
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[i..]
}
