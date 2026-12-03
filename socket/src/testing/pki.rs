//! A TEST ONLY certificate authority: it writes CA files and certificate pairs, as the Go `sockettest.NewCA` does.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SerialNumber,
};

/// A TEST ONLY certificate authority. Its key lives in memory; its certificate is written to [`Ca::file`], in a directory that lives
/// as long as the CA.
pub struct Ca {
    /// The CA's certificate, PEM.
    pub pem: String,
    issuer: Issuer<'static, KeyPair>,
    file: PathBuf,
    dirs: Mutex<Vec<tempfile::TempDir>>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca")
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

/// What a certificate the CA issues holds.
#[derive(Clone, Debug, Default)]
pub struct Leaf {
    /// DNS names or IP addresses (an entry that parses as an IP address is one).
    pub names: Vec<String>,
    /// The start of the validity: an hour ago by default.
    pub not_before: Option<SystemTime>,
    /// The end of the validity: a day from now by default.
    pub not_after: Option<SystemTime>,
}

impl Leaf {
    /// A server certificate for these names, valid from an hour ago to a day from now.
    #[must_use]
    pub fn server(names: &[&str]) -> Self {
        Self {
            names: names.iter().map(|n| (*n).to_owned()).collect(),
            ..Self::default()
        }
    }
}

/// An issued certificate and its key, PEM.
#[derive(Clone, Debug)]
pub struct Pair {
    /// The certificate, PEM.
    pub cert_pem: String,
    /// The certificate, DER.
    pub cert_der: Vec<u8>,
    /// The key, PKCS #8 PEM.
    pub key_pem: String,
}

impl Pair {
    /// Writes the pair to `cert_file` and `key_file`, each replaced atomically (written beside and renamed), as a Secret volume is: the
    /// key first.
    ///
    /// # Panics
    ///
    /// When a file cannot be written.
    pub fn write(&self, cert_file: &Path, key_file: &Path) {
        write_file(key_file, self.key_pem.as_bytes());
        write_file(cert_file, self.cert_pem.as_bytes());
    }
}

impl Ca {
    /// A CA named `name`, whose certificate is written to a file in a fresh directory.
    ///
    /// # Panics
    ///
    /// When the key or the certificate cannot be made, or the file written.
    #[must_use]
    pub fn new(name: &str) -> Self {
        let key = KeyPair::generate().expect("a CA key");
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, name);
        p.serial_number = Some(serial());
        set_validity(&mut p, None, None);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = p.self_signed(&key).expect("the CA's certificate");
        let pem = cert.pem();
        let dir = tempfile::tempdir().expect("a directory for the CA file");
        let file = dir.path().join("ca.pem");
        write_file(&file, pem.as_bytes());
        Self {
            pem,
            issuer: Issuer::new(p, key),
            file,
            dirs: Mutex::new(vec![dir]),
        }
    }

    /// The path of the CA's certificate, PEM: what a client takes as its CA file.
    #[must_use]
    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Makes a certificate of `l`, signed by the CA.
    ///
    /// # Panics
    ///
    /// When a name is not a DNS name or an IP address, or the certificate cannot be made.
    #[must_use]
    pub fn issue(&self, l: &Leaf) -> Pair {
        let key = KeyPair::generate().expect("a leaf key");
        let mut p = CertificateParams::new(l.names.clone()).expect("names of a certificate");
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name
            .push(DnType::CommonName, "atoom testing leaf");
        p.serial_number = Some(serial());
        set_validity(&mut p, l.not_before, l.not_after);
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.use_authority_key_identifier_extension = true;
        let cert = p.signed_by(&key, &self.issuer).expect("a leaf certificate");
        Pair {
            cert_pem: cert.pem(),
            cert_der: cert.der().to_vec(),
            key_pem: key.serialize_pem(),
        }
    }

    /// Issues a server certificate for `names` and writes it, with its key, to a fresh directory that lives as long as the CA:
    /// `(cert_file, key_file)`.
    ///
    /// # Panics
    ///
    /// As [`Ca::issue`] does, or when the files cannot be written.
    #[must_use]
    pub fn server_files(&self, names: &[&str]) -> (PathBuf, PathBuf) {
        let dir = tempfile::tempdir().expect("a directory for the pair");
        let (cert, key) = (dir.path().join("tls.crt"), dir.path().join("tls.key"));
        self.issue(&Leaf::server(names)).write(&cert, &key);
        self.dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(dir);
        (cert, key)
    }
}

/// Sets the validity: from `not_before` (an hour ago) to `not_after` (a day from now).
fn set_validity(
    p: &mut CertificateParams,
    not_before: Option<SystemTime>,
    not_after: Option<SystemTime>,
) {
    let now = SystemTime::now();
    let nb = not_before.unwrap_or(now - Duration::from_secs(3600));
    let na = not_after.unwrap_or(now + Duration::from_secs(24 * 3600));
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let since = |t: SystemTime| t.duration_since(UNIX_EPOCH).expect("a time after 1970");
    p.not_before = epoch + since(nb);
    p.not_after = epoch + since(na);
}

/// A random serial number of 62 bits.
fn serial() -> SerialNumber {
    let mut b = [0u8; 8];
    aws_lc_rs::rand::fill(&mut b).expect("random bytes");
    b[0] &= 0x3f;
    SerialNumber::from_slice(&b)
}

/// Replaces the file at `path` with `b` atomically: written beside under another name, then renamed.
///
/// # Panics
///
/// When the file cannot be written.
pub fn write_file(path: &Path, b: &[u8]) {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, b).expect("write a file beside");
    std::fs::rename(&tmp, path).expect("rename it into place");
}
