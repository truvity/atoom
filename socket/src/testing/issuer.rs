//! A TEST ONLY fake of a cluster's ServiceAccount token issuer, as the Go `sockettest.NewIssuer` is: an https server on the loopback
//! with the discovery document (`/.well-known/openid-configuration`) and the key set (`/openid/v1/jwks`), and a minter of tokens with
//! every header field and claim settable. A path under `/redirect` answers 302 to the same path without the prefix, for a test that a
//! verifier follows no redirect.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};

use super::pki::Ca;

/// A signing key of the issuer.
enum Signer {
    Rsa(RsaKeyPair),
    Ec(EcdsaKeyPair),
}

struct Key {
    kid: String,
    alg: &'static str,
    signer: Signer,
    published: bool,
}

#[derive(Default)]
struct State {
    keys: Vec<Key>,
    failing: bool,
    bearer: Option<String>,
    max_age: Option<Duration>,
    fetches: usize,
}

/// A TEST ONLY fake issuer. It starts with one RSA key (`rsa-1`, RS256) and one P-256 key (`ec-1`, ES256). The server stops when the
/// issuer is dropped.
pub struct Issuer {
    /// The issuer: the server's https URL, also the `iss` of the tokens it mints.
    pub url: String,
    ca: Ca,
    state: Arc<Mutex<State>>,
    task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuer")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl Drop for Issuer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// What to mint.
#[derive(Clone, Debug, Default)]
pub struct Token {
    /// The key that signs; the default is `rsa-1`. The header's `kid` is this one unless `header` sets another.
    pub kid: Option<String>,
    /// Header fields set over the default ones (`alg` of the key, `kid`, no `typ`); a `None` removes a field.
    pub header: Vec<(String, Option<Value>)>,
    /// The payload, as [`Issuer::claims`] makes it.
    pub claims: Value,
    /// The JSON of the header as it is sent, in place of `header`: for a header that is malformed on purpose.
    pub raw_header: Option<Vec<u8>>,
    /// The JSON of the payload as it is sent, in place of `claims`.
    pub raw_claims: Option<Vec<u8>>,
}

impl Token {
    /// A token of these claims, signed by `rsa-1`.
    #[must_use]
    pub fn of(claims: Value) -> Self {
        Self {
            claims,
            ..Self::default()
        }
    }

    /// The same token with a header field set (`Some`) or removed (`None`).
    #[must_use]
    pub fn with_header(mut self, name: &str, value: Option<Value>) -> Self {
        self.header.push((name.to_owned(), value));
        self
    }

    /// The same token signed by the key of `kid`.
    #[must_use]
    pub fn signed_by(mut self, kid: &str) -> Self {
        self.kid = Some(kid.to_owned());
        self
    }
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Issuer {
    /// Starts a fake issuer on the loopback. It needs a Tokio runtime.
    ///
    /// # Panics
    ///
    /// When the server cannot listen or a key cannot be made.
    pub async fn start() -> Self {
        let ca = Ca::new("atoom testing issuer CA");
        let pair = ca.issue(&super::pki::Leaf::server(&["127.0.0.1"]));
        let certs: Vec<CertificateDer<'static>> = vec![CertificateDer::from(pair.cert_der)];
        let key = PrivateKeyDer::from_pem_slice(pair.key_pem.as_bytes()).expect("the issuer's key");
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("the issuer's certificate");
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port on the loopback");
        let url = format!("https://{}", listener.local_addr().expect("its address"));
        let state = Arc::new(Mutex::new(State::default()));
        let (st, u) = (state.clone(), url.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, st, u) = (acceptor.clone(), st.clone(), u.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let svc = hyper::service::service_fn(move |req| {
                        let res = serve(&st, &u, &req);
                        async move { Ok::<_, std::convert::Infallible>(res) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        let i = Self {
            url,
            ca,
            state,
            task,
        };
        i.add_key("rsa-1", "RS256");
        i.add_key("ec-1", "ES256");
        i
    }

    /// The PEM file of the CA of the server's certificate: what a verifier takes as its key-set CA file.
    #[must_use]
    pub fn ca_file(&self) -> &Path {
        self.ca.file()
    }

    /// The URL of the key set, for a verifier configured with it in place of the discovery.
    #[must_use]
    pub fn jwks_url(&self) -> String {
        format!("{}/openid/v1/jwks", self.url)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Makes a key of `alg` (`RS256`: RSA 2048; `ES256`: P-256) under `kid` and publishes it in the key set.
    ///
    /// # Panics
    ///
    /// For another algorithm.
    pub fn add_key(&self, kid: &str, alg: &str) {
        let (alg, signer) = match alg {
            "RS256" => (
                "RS256",
                Signer::Rsa(
                    RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).expect("an RSA key"),
                ),
            ),
            "ES256" => (
                "ES256",
                Signer::Ec(
                    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("a P-256 key"),
                ),
            ),
            other => panic!("testing: no key of {other:?}"),
        };
        self.lock().keys.push(Key {
            kid: kid.to_owned(),
            alg,
            signer,
            published: true,
        });
    }

    /// Leaves the key of `kid` out of the key set; the issuer can still sign with it.
    pub fn unpublish(&self, kid: &str) {
        for k in &mut self.lock().keys {
            if k.kid == kid {
                k.published = false;
            }
        }
    }

    /// Makes every request answer 503 (`true`) or be served again (`false`).
    pub fn set_failing(&self, failing: bool) {
        self.lock().failing = failing;
    }

    /// Makes the server answer 401 to a request without `Authorization: Bearer <token>`; `None` requires nothing.
    pub fn require_bearer(&self, token: Option<&str>) {
        self.lock().bearer = token.map(str::to_owned);
    }

    /// Makes the key set's answer carry `Cache-Control: max-age` (`None`: none).
    pub fn set_max_age(&self, d: Option<Duration>) {
        self.lock().max_age = d;
    }

    /// How many times the key set was requested.
    #[must_use]
    pub fn fetches(&self) -> usize {
        self.lock().fetches
    }

    /// The claims of a good projected token of the issuer for `audience`, of the ServiceAccount `namespace/name` in a pod, issued at
    /// `now` for an hour, with a node and a `jti`: what a kubelet projects. A test changes or removes members to break one rule.
    #[must_use]
    pub fn claims(&self, audience: &str, namespace: &str, name: &str, now: SystemTime) -> Value {
        let now = secs(now);
        json!({
            "iss": self.url,
            "aud": [audience],
            "sub": format!("system:serviceaccount:{namespace}:{name}"),
            "iat": now,
            "nbf": now,
            "exp": now + 3600,
            "jti": format!("jti-{namespace}-{name}"),
            "kubernetes.io": {
                "namespace": namespace,
                "serviceaccount": {"name": name, "uid": format!("sa-uid-{name}")},
                "pod": {"name": format!("{name}-pod"), "uid": format!("pod-uid-{name}")},
                "node": {"name": "node-1", "uid": "node-uid-1"},
            },
        })
    }

    /// Signs a token.
    ///
    /// # Panics
    ///
    /// When the key of the token's kid is not the issuer's.
    #[must_use]
    pub fn mint(&self, t: &Token) -> String {
        let kid = t.kid.clone().unwrap_or_else(|| "rsa-1".to_owned());
        let s = self.lock();
        let key = s
            .keys
            .iter()
            .find(|k| k.kid == kid)
            .unwrap_or_else(|| panic!("testing: no key {kid:?}"));
        let header = t.raw_header.clone().unwrap_or_else(|| {
            let mut h = serde_json::Map::new();
            h.insert("alg".to_owned(), json!(key.alg));
            h.insert("kid".to_owned(), json!(kid));
            for (name, v) in &t.header {
                match v {
                    Some(v) => {
                        h.insert(name.clone(), v.clone());
                    }
                    None => {
                        h.remove(name);
                    }
                }
            }
            serde_json::to_vec(&h).expect("the header's JSON")
        });
        let claims = t
            .raw_claims
            .clone()
            .unwrap_or_else(|| serde_json::to_vec(&t.claims).expect("the claims' JSON"));
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let rng = SystemRandom::new();
        let sig = match &key.signer {
            Signer::Rsa(k) => {
                let mut sig = vec![0; k.public_modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig)
                    .expect("an RSA signature");
                sig
            }
            Signer::Ec(k) => k
                .sign(&rng, input.as_bytes())
                .expect("an ECDSA signature")
                .as_ref()
                .to_vec(),
        };
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

/// The JWK of a published key.
fn jwk(k: &Key) -> Value {
    let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    match &k.signer {
        Signer::Rsa(r) => {
            let p = r.public_key();
            json!({
                "kty": "RSA", "kid": k.kid, "use": "sig", "alg": k.alg,
                "n": b64(p.modulus().big_endian_without_leading_zero()),
                "e": b64(p.exponent().big_endian_without_leading_zero()),
            })
        }
        Signer::Ec(e) => {
            let raw = e.public_key().as_ref(); // 0x04 || X || Y
            json!({
                "kty": "EC", "kid": k.kid, "use": "sig", "alg": k.alg, "crv": "P-256",
                "x": b64(&raw[1..33]), "y": b64(&raw[33..]),
            })
        }
    }
}

fn serve(
    state: &Mutex<State>,
    url: &str,
    req: &http::Request<hyper::body::Incoming>,
) -> http::Response<Full<Bytes>> {
    let mut s = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = req.uri().path();
    if path == "/openid/v1/jwks" {
        s.fetches += 1;
    }
    let answer = |status: u16, body: String| {
        http::Response::builder()
            .status(status)
            .body(Full::new(Bytes::from(body)))
            .expect("a response")
    };
    if s.failing {
        return answer(503, "failing".to_owned());
    }
    if let Some(b) = &s.bearer {
        let want = format!("Bearer {b}");
        if req
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            != Some(want.as_str())
        {
            return answer(401, "unauthorized".to_owned());
        }
    }
    if let Some(rest) = path.strip_prefix("/redirect") {
        let mut r = answer(302, String::new());
        r.headers_mut().insert(
            http::header::LOCATION,
            http::HeaderValue::from_str(&format!("{url}{rest}")).expect("a header value"),
        );
        return r;
    }
    match path {
        "/.well-known/openid-configuration" => answer(
            200,
            json!({
                "issuer": url,
                "jwks_uri": format!("{url}/openid/v1/jwks"),
                "response_types_supported": ["id_token"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256", "ES256"],
            })
            .to_string(),
        ),
        "/openid/v1/jwks" => {
            let keys: Vec<Value> = s.keys.iter().filter(|k| k.published).map(jwk).collect();
            let mut r = answer(200, json!({ "keys": keys }).to_string());
            if let Some(d) = s.max_age {
                r.headers_mut().insert(
                    http::header::CACHE_CONTROL,
                    http::HeaderValue::from_str(&format!("max-age={}", d.as_secs()))
                        .expect("a header value"),
                );
            }
            r
        }
        _ => answer(404, "not found".to_owned()),
    }
}
