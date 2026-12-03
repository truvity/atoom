//! The client of the network listener (record 0027): TLS 1.3, the server verified against a CA file and a server name, and the token
//! of a file on every call. The Rust half of the Go `socket.DialTLS`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use connectrpc::ConnectError;
use connectrpc::client::{Http2Connection, SharedHttp2Connection};
use connectrpc::error::ErrorCode;
use http::HeaderValue;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};

use crate::client::{Client, Inner, Transport};
use crate::net::RELOAD_EVERY;

/// The configuration of a client of the network listener ([`dial_tls`]).
#[derive(Clone, Debug)]
pub struct DialConfig {
    /// The TCP address dialled, `host:port`: what the network reaches, such as a Service name inside the cluster
    /// (`seal.example.svc:8443`).
    pub address: String,
    /// The name the server's certificate must carry, when it is not the host of `address`: a certificate is verified against this
    /// name and no other, so a certificate valid only for the dialled host is refused when it is set. `None` means the host of
    /// `address` (an IP address is then checked against the certificate's IP addresses).
    pub server_name: Option<String>,
    /// The PEM file of the certificates that sign the server's certificate. It is read at the start and again every 30 seconds, at the
    /// next connection, so that a rotation of the CA needs no restart; a read that fails keeps the old set and is logged. There is no
    /// switch that skips the verification.
    pub ca_file: PathBuf,
    /// The file of the token sent as `Authorization: Bearer` (a projected ServiceAccount token, which the kubelet replaces
    /// atomically). It is read at each call; a file that is missing or empty fails the call on the client, before anything is sent.
    pub token_file: PathBuf,
    /// How often the CA file is read again: 30 seconds; shorter in a test.
    pub(crate) reload_every: Duration,
}

impl DialConfig {
    /// A configuration that dials `address`, verifies the server against `ca_file` and the host of `address`, and sends the token of
    /// `token_file`.
    #[must_use]
    pub fn new(
        address: impl Into<String>,
        ca_file: impl Into<PathBuf>,
        token_file: impl Into<PathBuf>,
    ) -> Self {
        Self {
            address: address.into(),
            server_name: None,
            ca_file: ca_file.into(),
            token_file: token_file.into(),
            reload_every: RELOAD_EVERY,
        }
    }

    /// The same configuration with the name the server's certificate must carry.
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }
}

/// A Connect client of a server on the network listener ([`serve_tls`](crate::serve_tls)): TLS 1.3 only, the server's certificate
/// verified against `cfg.ca_file` and the server name, HTTP/2 (ALPN `h2`), and the token of `cfg.token_file` on every call. Every call
/// goes to `cfg.address`; the base URI of [`Client::config`] is `https://<server name>`. The connection is made at the first call, so
/// no server has to run yet, and is made again when it ends.
///
/// # Errors
///
/// When the address is not `host:port`, when the CA file or the token file is not named, or when the CA file holds no certificate.
pub fn dial_tls(cfg: DialConfig) -> anyhow::Result<Client> {
    let Some((host, port)) = cfg.address.rsplit_once(':') else {
        bail!("dial_tls: the address {:?} is not host:port", cfg.address);
    };
    if host.is_empty() || port.parse::<u16>().is_err() {
        bail!("dial_tls: the address {:?} is not host:port", cfg.address);
    }
    if cfg.ca_file.as_os_str().is_empty() {
        bail!("dial_tls needs a CA file");
    }
    if cfg.token_file.as_os_str().is_empty() {
        bail!("dial_tls needs a token file");
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let name = cfg.server_name.clone().unwrap_or_else(|| host.to_owned());
    let server_name = ServerName::try_from(name.clone())
        .with_context(|| format!("dial_tls: the server name {name:?}"))?;
    let roots =
        CaReloader::new(cfg.ca_file.clone(), cfg.reload_every).context("dial_tls: the CA file")?;
    let authority = if name.contains(':') {
        format!("[{name}]")
    } else {
        name
    };
    let base: http::Uri = format!("https://{authority}")
        .parse()
        .context("dial_tls: the server name is no URI authority")?;
    Ok(Client {
        transport: Transport {
            inner: Inner::Tls(Arc::new(TlsDial {
                address: cfg.address,
                server_name,
                roots: Arc::new(roots),
                token_file: cfg.token_file,
                base,
                conn: OnceLock::new(),
            })),
        },
    })
}

/// What a client of [`dial_tls`] holds.
pub(crate) struct TlsDial {
    address: String,
    server_name: ServerName<'static>,
    roots: Arc<CaReloader>,
    token_file: PathBuf,
    pub(crate) base: http::Uri,
    conn: OnceLock<SharedHttp2Connection>,
}

impl TlsDial {
    /// The bearer token of the token file, read now.
    pub(crate) fn bearer(&self) -> Result<HeaderValue, ConnectError> {
        let raw = std::fs::read_to_string(&self.token_file).map_err(|e| {
            ConnectError::new(
                ErrorCode::Unavailable,
                format!("socket: the token file: {e}"),
            )
        })?;
        let token = raw.trim();
        if token.is_empty() {
            return Err(ConnectError::new(
                ErrorCode::Unavailable,
                "socket: the token file is empty",
            ));
        }
        HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
            ConnectError::new(
                ErrorCode::Unavailable,
                "socket: the token file holds no header value",
            )
        })
    }

    /// The connection, made at the first call inside the runtime.
    pub(crate) fn connection(&self) -> SharedHttp2Connection {
        self.conn
            .get_or_init(|| {
                let address = self.address.clone();
                let name = self.server_name.clone();
                let roots = self.roots.clone();
                let connector = tower::service_fn(move |_: http::Uri| {
                    let address = address.clone();
                    let name = name.clone();
                    let roots = roots.clone();
                    async move {
                        let tcp = tokio::net::TcpStream::connect(&address).await?;
                        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                            rustls::crypto::aws_lc_rs::default_provider(),
                        ))
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .map_err(std::io::Error::other)?
                        .with_root_certificates(roots.roots())
                        .with_no_client_auth();
                        tls.alpn_protocols = vec![b"h2".to_vec()];
                        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
                            .connect(name, tcp)
                            .await?;
                        if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                            return Err(std::io::Error::other("the server did not agree to h2"));
                        }
                        Ok::<_, std::io::Error>(TokioIo::new(stream))
                    }
                });
                Http2Connection::lazy_with_connector(connector, self.base.clone()).shared(1024)
            })
            .clone()
    }
}

/// The client's CA certificates, read again from their file every interval, at the next connection.
struct CaReloader {
    file: PathBuf,
    every: Duration,
    cur: Mutex<(Arc<rustls::RootCertStore>, Instant)>,
}

impl CaReloader {
    fn new(file: PathBuf, every: Duration) -> anyhow::Result<Self> {
        let roots = Self::read(&file)?;
        Ok(Self {
            file,
            every,
            cur: Mutex::new((Arc::new(roots), Instant::now())),
        })
    }

    fn read(file: &std::path::Path) -> anyhow::Result<rustls::RootCertStore> {
        let pem = std::fs::read(file)?;
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(&pem) {
            let Ok(c) = c else { continue };
            let _ = roots.add(c);
        }
        if roots.is_empty() {
            bail!("no certificate in the file");
        }
        Ok(roots)
    }

    fn roots(&self) -> Arc<rustls::RootCertStore> {
        let stale = {
            let mut cur = self
                .cur
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let stale = cur.1.elapsed() >= self.every;
            if stale {
                cur.1 = Instant::now(); // one reader per interval
            }
            stale
        };
        if stale {
            match Self::read(&self.file) {
                Ok(r) => {
                    self.cur
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .0 = Arc::new(r);
                }
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "CA file not reloaded; the old certificates are kept");
                }
            }
        }
        self.cur
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            .clone()
    }
}
