//! The verifier against the fake issuer of `testing::issuer`: the cases of the Go `socket/satoken` tests.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use super::*;
use crate::testing::issuer::{Issuer, Token};

const AUDIENCE: &str = "seal-test";

/// A clock the test moves.
#[derive(Clone)]
struct TestClock(Arc<Mutex<SystemTime>>);

impl TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }

    fn add(&self, d: Duration) {
        *self.0.lock().unwrap() += d;
    }

    fn clock(&self) -> Clock {
        let c = self.clone();
        Arc::new(move || c.now())
    }
}

struct Env {
    iss: Issuer,
    clock: TestClock,
    v: Verifier,
}

impl Env {
    fn claims(&self) -> Value {
        self.iss.claims(AUDIENCE, "ns1", "writer", self.clock.now())
    }

    async fn verify(&self, token: &str) -> Result<Identity, Error> {
        let mut h = http::HeaderMap::new();
        h.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        self.v.verify(&h).await
    }
}

async fn wait_ready(v: &Verifier) {
    for _ in 0..1000 {
        if v.ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("no key set in 5 seconds");
}

/// A verifier of a fake issuer, through its discovery document, after its first key set.
async fn ready(change: impl FnOnce(&mut Options)) -> Env {
    let iss = Issuer::start().await;
    let clock = TestClock(Arc::new(Mutex::new(SystemTime::now())));
    let mut o = Options::new(iss.url.clone(), AUDIENCE);
    o.jwks_ca_file = Some(iss.ca_file().to_path_buf());
    o.now = Some(clock.clock());
    change(&mut o);
    let v = Verifier::new(o).unwrap();
    wait_ready(&v).await;
    Env { iss, clock, v }
}

fn set(c: &mut Value, path: &[&str], v: Value) {
    let (last, parents) = path.split_last().unwrap();
    let mut at = c;
    for p in parents {
        at = at.get_mut(*p).unwrap();
    }
    at.as_object_mut().unwrap().insert((*last).to_owned(), v);
}

fn remove(c: &mut Value, path: &[&str]) {
    let (last, parents) = path.split_last().unwrap();
    let mut at = c;
    for p in parents {
        at = at.get_mut(*p).unwrap();
    }
    at.as_object_mut().unwrap().remove(*last);
}

fn unix(t: SystemTime) -> i64 {
    i64::try_from(t.duration_since(UNIX_EPOCH).unwrap().as_secs()).unwrap()
}

#[tokio::test]
async fn a_good_token_of_either_algorithm_verifies() {
    let e = ready(|_| {}).await;
    for kid in ["rsa-1", "ec-1"] {
        let id = e
            .verify(&e.iss.mint(&Token::of(e.claims()).signed_by(kid)))
            .await
            .unwrap_or_else(|err| panic!("{kid}: {err}"));
        let want = Identity {
            issuer: e.iss.url.clone(),
            namespace: "ns1".into(),
            service_account: "writer".into(),
            service_account_uid: "sa-uid-writer".into(),
            pod: "writer-pod".into(),
            pod_uid: "pod-uid-writer".into(),
            node: Some("node-1".into()),
            node_uid: Some("node-uid-1".into()),
            token_id: Some("jti-ns1-writer".into()),
            expiry: UNIX_EPOCH
                + Duration::from_secs(
                    u64::try_from(unix(e.clock.now() + Duration::from_secs(3600))).unwrap(),
                ),
        };
        assert_eq!(id, want, "{kid}");
    }
    // typ JWT, an audience as a string, a token with no node and no jti, no nbf: all accepted.
    let mut c = e.claims();
    set(&mut c, &["aud"], json!(AUDIENCE));
    remove(&mut c, &["jti"]);
    remove(&mut c, &["nbf"]);
    remove(&mut c, &["kubernetes.io", "node"]);
    let id = e
        .verify(
            &e.iss
                .mint(&Token::of(c).with_header("typ", Some(json!("JWT")))),
        )
        .await
        .unwrap();
    assert_eq!((id.node, id.token_id), (None, None));
}

/// Each row of the table of record 0027, broken one at a time.
#[tokio::test]
async fn each_rule_refuses_with_its_word() {
    let e = ready(|_| {}).await;
    e.iss.add_key("rogue", "RS256");
    e.iss.unpublish("rogue");
    let now = e.clock.now();
    let good = e.iss.mint(&Token::of(e.claims()));
    let parts: Vec<&str> = good.split('.').collect();
    let claims = |f: &dyn Fn(&mut Value)| {
        let mut c = e.claims();
        f(&mut c);
        Token::of(c)
    };
    let h = |name: &str, v: Option<Value>| Token::of(e.claims()).with_header(name, v);
    let raw_header = |raw: &str| Token {
        raw_header: Some(raw.as_bytes().to_vec()),
        claims: e.claims(),
        ..Token::default()
    };
    let raw_claims = |raw: &str| Token {
        raw_claims: Some(raw.as_bytes().to_vec()),
        ..Token::default()
    };
    let at = |d: i64| json!(unix(now) + d);
    let rows: Vec<(&str, Result<String, Token>, Error)> = vec![
        // Size and shape.
        (
            "larger than 16 KiB",
            Ok("a".repeat(MAX_TOKEN_SIZE + 1)),
            Error::Malformed,
        ),
        (
            "two parts",
            Ok(format!("{}.{}", parts[0], parts[1])),
            Error::Malformed,
        ),
        ("four parts", Ok(format!("{good}.x")), Error::Malformed),
        (
            "padding",
            Ok(format!("{}=.{}.{}", parts[0], parts[1], parts[2])),
            Error::Malformed,
        ),
        (
            "standard base64",
            Ok(format!(
                "{}+.{}.{}",
                parts[0].replace('-', "+"),
                parts[1],
                parts[2]
            )),
            Error::Malformed,
        ),
        (
            "an empty signature",
            Ok(format!("{}.{}.", parts[0], parts[1])),
            Error::Malformed,
        ),
        // Header.
        (
            "alg none",
            Err(h("alg", Some(json!("none")))),
            Error::Malformed,
        ),
        (
            "alg HS256",
            Err(h("alg", Some(json!("HS256")))),
            Error::Malformed,
        ),
        (
            "alg RS384",
            Err(h("alg", Some(json!("RS384")))),
            Error::Malformed,
        ),
        ("no alg", Err(h("alg", None)), Error::Malformed),
        ("no kid", Err(h("kid", None)), Error::Malformed),
        (
            "an empty kid",
            Err(h("kid", Some(json!("")))),
            Error::Malformed,
        ),
        (
            "a kid that is no string",
            Err(h("kid", Some(json!(1)))),
            Error::Malformed,
        ),
        (
            "typ at+jwt",
            Err(h("typ", Some(json!("at+jwt")))),
            Error::Malformed,
        ),
        ("crit", Err(h("crit", Some(json!(["x"])))), Error::Malformed),
        (
            "jku",
            Err(h("jku", Some(json!("https://elsewhere.example")))),
            Error::Malformed,
        ),
        ("jwk", Err(h("jwk", Some(json!({})))), Error::Malformed),
        (
            "x5u",
            Err(h("x5u", Some(json!("https://elsewhere.example")))),
            Error::Malformed,
        ),
        ("x5c", Err(h("x5c", Some(json!(["AA"])))), Error::Malformed),
        (
            "a header member twice",
            Err(raw_header(r#"{"alg":"RS256","kid":"rsa-1","kid":"rsa-1"}"#)),
            Error::Malformed,
        ),
        (
            "something after the header",
            Err(raw_header(r#"{"alg":"RS256","kid":"rsa-1"}{}"#)),
            Error::Malformed,
        ),
        (
            "a header that is no object",
            Err(raw_header(r#"["RS256"]"#)),
            Error::Malformed,
        ),
        // Key.
        (
            "an unknown kid",
            Err(h("kid", Some(json!("made-up")))),
            Error::Kid,
        ),
        (
            "a kid of another algorithm",
            Err(h("kid", Some(json!("rsa-1"))).signed_by("ec-1")),
            Error::Kid,
        ),
        // Signature.
        (
            "a key that is not the kid's",
            Err(h("kid", Some(json!("rsa-1"))).signed_by("rogue")),
            Error::Signature,
        ),
        (
            "a changed payload",
            Ok(format!(
                "{}.{}.{}",
                parts[0],
                URL_SAFE_NO_PAD.encode(br#"{"iss":"x"}"#),
                parts[2]
            )),
            Error::Signature,
        ),
        // Claims.
        (
            "payload that is no object",
            Err(raw_claims(r#""x""#)),
            Error::Malformed,
        ),
        (
            "a claim twice",
            Err(raw_claims(r#"{"iss":"a","iss":"b"}"#)),
            Error::Malformed,
        ),
        (
            "another issuer",
            Err(claims(&|c| {
                set(c, &["iss"], json!("https://other.example"))
            })),
            Error::Issuer,
        ),
        (
            "no issuer",
            Err(claims(&|c| remove(c, &["iss"]))),
            Error::Issuer,
        ),
        (
            "another audience",
            Err(claims(&|c| {
                set(c, &["aud"], json!(["https://kubernetes.default.svc"]))
            })),
            Error::Audience,
        ),
        (
            "another audience as a string",
            Err(claims(&|c| set(c, &["aud"], json!("other")))),
            Error::Audience,
        ),
        (
            "no audience",
            Err(claims(&|c| remove(c, &["aud"]))),
            Error::Audience,
        ),
        // An ID token is not an access token: a nonce or an at_hash, of any value, refuses it (the Go jwks ErrIDToken).
        (
            "a nonce",
            Err(claims(&|c| set(c, &["nonce"], json!("n-1")))),
            Error::Claims,
        ),
        (
            "a nonce that is null",
            Err(claims(&|c| set(c, &["nonce"], Value::Null))),
            Error::Claims,
        ),
        (
            "an at_hash",
            Err(claims(&|c| set(c, &["at_hash"], json!("h")))),
            Error::Claims,
        ),
        (
            "no exp (a legacy Secret token)",
            Err(claims(&|c| remove(c, &["exp"]))),
            Error::Claims,
        ),
        (
            "no iat",
            Err(claims(&|c| remove(c, &["iat"]))),
            Error::Claims,
        ),
        (
            "an exp that is no number",
            Err(claims(&|c| set(c, &["exp"], json!("soon")))),
            Error::Claims,
        ),
        (
            "expired past the skew",
            Err(claims(&|c| {
                set(c, &["iat"], at(-7200));
                set(c, &["nbf"], at(-7200));
                set(c, &["exp"], at(-61));
            })),
            Error::Expired,
        ),
        (
            "issued after now and the skew",
            Err(claims(&|c| {
                set(c, &["iat"], at(120));
                set(c, &["exp"], at(3600));
            })),
            Error::NotYetValid,
        ),
        (
            "a lifetime of a year",
            Err(claims(&|c| set(c, &["exp"], at(365 * 24 * 3600)))),
            Error::Lifetime,
        ),
        (
            "a lifetime of 24 hours and a second",
            Err(claims(&|c| set(c, &["exp"], at(24 * 3600 + 1)))),
            Error::Lifetime,
        ),
        (
            "nbf after now and the skew",
            Err(claims(&|c| set(c, &["nbf"], at(120)))),
            Error::NotYetValid,
        ),
        (
            "a sub of another account",
            Err(claims(&|c| {
                set(c, &["sub"], json!("system:serviceaccount:ns1:reader"))
            })),
            Error::Claims,
        ),
        (
            "no sub",
            Err(claims(&|c| remove(c, &["sub"]))),
            Error::Claims,
        ),
        (
            "no kubernetes.io",
            Err(claims(&|c| remove(c, &["kubernetes.io"]))),
            Error::Claims,
        ),
        (
            "an empty namespace",
            Err(claims(&|c| {
                set(c, &["kubernetes.io", "namespace"], json!(""))
            })),
            Error::Claims,
        ),
        (
            "a namespace that disagrees with sub",
            Err(claims(&|c| {
                set(c, &["kubernetes.io", "namespace"], json!("ns2"))
            })),
            Error::Claims,
        ),
        (
            "no serviceaccount uid",
            Err(claims(&|c| {
                set(
                    c,
                    &["kubernetes.io", "serviceaccount"],
                    json!({"name": "writer"}),
                );
            })),
            Error::Claims,
        ),
        (
            "no pod (a token not bound to a pod)",
            Err(claims(&|c| remove(c, &["kubernetes.io", "pod"]))),
            Error::Claims,
        ),
        (
            "a pod with no uid",
            Err(claims(&|c| {
                set(c, &["kubernetes.io", "pod"], json!({"name": "p"}))
            })),
            Error::Claims,
        ),
        (
            "a node with no uid",
            Err(claims(&|c| {
                set(c, &["kubernetes.io", "node"], json!({"name": "n"}))
            })),
            Error::Claims,
        ),
    ];
    for (what, token, want) in rows {
        let token = token.unwrap_or_else(|t| e.iss.mint(&t));
        assert_eq!(e.verify(&token).await.err(), Some(want), "{what}");
    }
    // Within the skew is still good: expired 30 seconds ago, issued 30 seconds ahead.
    for (what, t) in [
        (
            "expired within the skew",
            claims(&|c| {
                set(c, &["iat"], at(-3600));
                set(c, &["exp"], at(-30));
            }),
        ),
        (
            "issued within the skew",
            claims(&|c| {
                set(c, &["iat"], at(30));
                set(c, &["nbf"], at(30));
            }),
        ),
        (
            "a lifetime of 24 hours",
            claims(&|c| set(c, &["exp"], at(24 * 3600))),
        ),
    ] {
        if let Err(err) = e.verify(&e.iss.mint(&t)).await {
            panic!("{what}: {err}");
        }
    }
}

#[tokio::test]
async fn the_authorization_header() {
    let e = ready(|_| {}).await;
    let good = e.iss.mint(&Token::of(e.claims()));
    let cases: Vec<(&str, Vec<String>, Result<(), Error>)> = vec![
        ("absent", vec![], Err(Error::Missing)),
        (
            "not Bearer",
            vec![format!("Basic {good}")],
            Err(Error::Malformed),
        ),
        (
            "no space",
            vec![format!("Bearer{good}")],
            Err(Error::Malformed),
        ),
        (
            "twice",
            vec![format!("Bearer {good}"), format!("Bearer {good}")],
            Err(Error::Malformed),
        ),
        (
            "too large",
            vec![format!("Bearer {}", "a".repeat(MAX_TOKEN_SIZE))],
            Err(Error::Malformed),
        ),
        ("a lower bearer", vec![format!("bearer {good}")], Ok(())),
    ];
    for (what, values, want) in cases {
        let mut h = http::HeaderMap::new();
        for v in values {
            h.append(http::header::AUTHORIZATION, v.parse().unwrap());
        }
        assert_eq!(e.v.verify(&h).await.map(|_| ()), want, "{what}");
    }
}

#[tokio::test]
async fn an_unknown_kid_is_fetched_once_and_then_found() {
    let e = ready(|_| {}).await;
    let before = e.iss.fetches();
    e.iss.add_key("rsa-2", "RS256");
    let tok = e.iss.mint(&Token::of(e.claims()).signed_by("rsa-2"));
    e.verify(&tok).await.expect("a new key was not fetched");
    e.verify(&tok).await.unwrap();
    assert_eq!(e.iss.fetches() - before, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_made_up_kids_makes_one_fetch_per_interval() {
    let e = Arc::new(ready(|_| {}).await);
    let before = e.iss.fetches();
    let mut tasks = Vec::new();
    for n in 0..64 {
        let e = e.clone();
        tasks.push(tokio::spawn(async move {
            let tok = e.iss.mint(
                &Token::of(e.claims()).with_header("kid", Some(json!(format!("made-up-{n}")))),
            );
            e.verify(&tok).await.err()
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), Some(Error::Kid));
    }
    assert_eq!(e.iss.fetches() - before, 1, "fetches for a flood");
    e.clock.add(Duration::from_secs(29));
    let tok = e
        .iss
        .mint(&Token::of(e.claims()).with_header("kid", Some(json!("made-up-again"))));
    assert_eq!(e.verify(&tok).await.err(), Some(Error::Kid));
    assert_eq!(e.iss.fetches() - before, 1, "fetches within the interval");
    e.clock.add(Duration::from_secs(1));
    let tok = e
        .iss
        .mint(&Token::of(e.claims()).with_header("kid", Some(json!("made-up-after"))));
    assert_eq!(e.verify(&tok).await.err(), Some(Error::Kid));
    assert_eq!(e.iss.fetches() - before, 2, "fetches after the interval");
}

#[tokio::test]
async fn a_failed_refresh_keeps_the_last_set_for_a_day_then_answers_keys() {
    let e = ready(|_| {}).await;
    e.iss.set_failing(true);
    e.clock.add(Duration::from_secs(60));
    // The refetch of an unknown kid fails; the set that was fetched still verifies.
    let tok = e
        .iss
        .mint(&Token::of(e.claims()).with_header("kid", Some(json!("made-up"))));
    assert_eq!(e.verify(&tok).await.err(), Some(Error::Kid));
    e.verify(&e.iss.mint(&Token::of(e.claims())))
        .await
        .expect("the last set was not kept");
    e.clock.add(DEFAULT_KEEP_LAST_GOOD);
    assert!(!e.v.ready(), "ready with a set older than a day");
    assert_eq!(
        e.verify(&e.iss.mint(&Token::of(e.claims()))).await.err(),
        Some(Error::Keys)
    );
}

#[tokio::test]
async fn the_keys_are_unavailable_until_the_first_fetch() {
    let iss = Issuer::start().await;
    iss.set_failing(true);
    let mut o = Options::new(iss.url.clone(), AUDIENCE);
    o.jwks_ca_file = Some(iss.ca_file().to_path_buf());
    let v = Verifier::new(o).unwrap();
    for _ in 0..1000 {
        if iss.fetches() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!v.ready(), "ready without a key set");
    let tok = iss.mint(&Token::of(iss.claims(
        AUDIENCE,
        "ns",
        "a",
        SystemTime::now(),
    )));
    assert_eq!(v.verify_token(&tok).await.err(), Some(Error::Keys));
}

#[tokio::test]
async fn a_key_set_url_with_a_ca_and_a_bearer_file() {
    let iss = Issuer::start().await;
    iss.require_bearer(Some("the-pods-own-token"));
    let dir = tempfile::tempdir().unwrap();
    let bearer = dir.path().join("token");
    crate::testing::pki::write_file(&bearer, b"the-pods-own-token\n");
    // The issuer is not a URL here (any string a cluster is configured with): the key set is at the configured URL.
    let options = |bearer_file: Option<std::path::PathBuf>| {
        let mut o = Options::new("kubernetes-issuer", AUDIENCE);
        o.jwks_url = Some(iss.jwks_url());
        o.jwks_ca_file = Some(iss.ca_file().to_path_buf());
        o.jwks_bearer_file = bearer_file;
        o
    };
    let v = Verifier::new(options(Some(bearer))).unwrap();
    wait_ready(&v).await;
    let mut c = iss.claims(AUDIENCE, "ns", "a", SystemTime::now());
    set(&mut c, &["iss"], json!("kubernetes-issuer"));
    v.verify_token(&iss.mint(&Token::of(c))).await.unwrap();
    // Without the bearer file the key set is not served, and the verifier stays unready.
    let before = iss.fetches();
    let v2 = Verifier::new(options(None)).unwrap();
    while iss.fetches() == before {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!v2.ready(), "ready without the bearer token");
}

#[tokio::test]
async fn a_discovery_document_of_another_issuer_is_refused() {
    let iss = Issuer::start().await;
    // The discovery document of iss.url names iss.url, not iss.url + "/".
    let mut o = Options::new(format!("{}/", iss.url), AUDIENCE);
    o.jwks_ca_file = Some(iss.ca_file().to_path_buf());
    let v = Verifier::new(o).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!v.ready() && iss.fetches() == 0, "a key set was fetched");
}

#[tokio::test]
async fn a_server_the_ca_did_not_sign_is_not_fetched_from() {
    let iss = Issuer::start().await;
    let other = crate::testing::pki::Ca::new("other");
    let mut o = Options::new(iss.url.clone(), AUDIENCE);
    o.jwks_ca_file = Some(other.file().to_path_buf());
    let v = Verifier::new(o).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !v.ready(),
        "a key set was taken from a server the CA did not sign"
    );
}

#[tokio::test]
async fn new_refuses_what_is_not_right() {
    let iss = Issuer::start().await;
    let good = || {
        let mut o = Options::new(iss.url.clone(), AUDIENCE);
        o.jwks_ca_file = Some(iss.ca_file().to_path_buf());
        o
    };
    type Change = Box<dyn Fn(&mut Options)>;
    let changes: Vec<(&str, Change)> = vec![
        ("no issuer", Box::new(|o| o.issuer = String::new())),
        ("no audience", Box::new(|o| o.audience = String::new())),
        (
            "an issuer that is no URL",
            Box::new(|o| o.issuer = "kubernetes".into()),
        ),
        (
            "an http issuer",
            Box::new(|o| o.issuer = "http://issuer.example".into()),
        ),
        (
            "an http key-set URL",
            Box::new(|o| o.jwks_url = Some("http://issuer.example/keys".into())),
        ),
        (
            "a skew over 5 minutes",
            Box::new(|o| o.skew = Duration::from_secs(6 * 60)),
        ),
        (
            "a CA file that is missing",
            Box::new(|o| o.jwks_ca_file = Some("/nonexistent/ca.pem".into())),
        ),
    ];
    for (what, change) in changes {
        let mut o = good();
        change(&mut o);
        assert!(Verifier::new(o).is_err(), "{what}: taken");
    }
}

#[test]
fn the_refresh_follows_max_age_within_its_bounds() {
    for (h, want) in [
        ("", REFRESH_EVERY),
        ("no-cache", REFRESH_EVERY),
        ("max-age=60", REFRESH_EVERY), // under 5 minutes
        ("max-age=300", Duration::from_secs(300)),
        ("public, max-age=3600", Duration::from_secs(3600)),
        ("max-age=86400", Duration::from_secs(86400)),
        ("max-age=86401", REFRESH_EVERY), // over 24 hours
        ("max-age=x", REFRESH_EVERY),
        (
            r#"max-age="600", must-revalidate"#,
            Duration::from_secs(600),
        ),
    ] {
        assert_eq!(next_refresh(fetch::max_age_of(h)), want, "{h:?}");
    }
}

#[test]
fn only_usable_keys_are_kept() {
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        KeyPair as _, RsaKeyPair,
    };
    let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    let rsa = |size| {
        let k = RsaKeyPair::generate(size).unwrap();
        let p = k.public_key();
        json!({"kty": "RSA",
            "n": b64(p.modulus().big_endian_without_leading_zero()),
            "e": b64(p.exponent().big_endian_without_leading_zero())})
    };
    let ec = |alg, crv: &str| {
        let k = EcdsaKeyPair::generate(alg).unwrap();
        let raw = k.public_key().as_ref().to_vec();
        let n = (raw.len() - 1) / 2;
        json!({"kty": "EC", "crv": crv, "x": b64(&raw[1..=n]), "y": b64(&raw[1 + n..])})
    };
    let with = |k: &Value, kv: &[(&str, &str)]| {
        let mut k = k.clone();
        for (a, b) in kv {
            k[*a] = json!(b);
        }
        k
    };
    let good = rsa(aws_lc_rs::rsa::KeySize::Rsa2048);
    let padded = format!("{}=", good["n"].as_str().unwrap());
    let keys = json!([
        with(&good, &[("kid", "good-rsa")]),
        with(
            &ec(&ECDSA_P256_SHA256_FIXED_SIGNING, "P-256"),
            &[("kid", "good-ec"), ("use", "sig"), ("alg", "ES256")]
        ),
        with(
            &rsa(aws_lc_rs::rsa::KeySize::Rsa2048),
            &[("kid", "small"), ("n", &b64(&[0xc5; 128]))]
        ),
        with(
            &ec(&ECDSA_P384_SHA384_FIXED_SIGNING, "P-384"),
            &[("kid", "p384")]
        ),
        good.clone(),                                       // no kid
        with(&good, &[("kid", "enc"), ("use", "enc")]),     // not for signatures
        with(&good, &[("kid", "ps256"), ("alg", "PS256")]), // another algorithm
        with(&good, &[("kid", "oct"), ("kty", "oct")]),
        with(&good, &[("kid", "padded"), ("n", &padded)]),
        with(
            &ec(&ECDSA_P256_SHA256_FIXED_SIGNING, "P-256"),
            &[("kid", "off-curve"), ("y", &b64(&[1; 32]))]
        ),
        // A modulus that is missing, empty or all zero has no bits, and is no key.
        json!({"kty": "RSA", "kid": "no-n", "e": "AQAB"}),
        json!({"kty": "RSA", "kid": "empty-n", "n": "", "e": "AQAB"}),
        json!({"kty": "RSA", "kid": "zero-n", "n": b64(&[0; 256]), "e": "AQAB"}),
    ]);
    let set = fetch::parse_key_set(json!({ "keys": keys }).to_string().as_bytes()).unwrap();
    let mut kept: Vec<_> = set.keys().cloned().collect();
    kept.sort();
    assert_eq!(kept, ["good-ec", "good-rsa"]);
    assert_eq!(set["good-rsa"][0].alg(), ALG_RS256);
    assert_eq!(set["good-ec"][0].alg(), ALG_ES256);
    assert!(
        fetch::parse_key_set(br#"{"keys":[]}"#).is_err(),
        "a set with no usable key"
    );
    assert!(
        fetch::parse_key_set(b"not json").is_err(),
        "a set that is no JSON"
    );
    assert!(
        fetch::parse_key_set(br#"{"keys":[{"kty":"RSA","kid":"k","e":"AQAB"}]}"#).is_err(),
        "a set whose only key has no modulus is no set, so that the last good one is kept"
    );
}

#[test]
fn a_key_set_of_more_than_64_keys_is_refused() {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    let k = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let raw = k.public_key().as_ref().to_vec();
    let set = |n: usize| {
        let keys: Vec<Value> = (0..n)
            .map(|i| {
                json!({"kty": "EC", "crv": "P-256", "kid": format!("k{i}"),
                    "x": URL_SAFE_NO_PAD.encode(&raw[1..33]), "y": URL_SAFE_NO_PAD.encode(&raw[33..])})
            })
            .collect();
        json!({ "keys": keys }).to_string()
    };
    assert_eq!(
        fetch::parse_key_set(set(64).as_bytes()).unwrap().len(),
        64,
        "64 keys are taken"
    );
    assert!(
        fetch::parse_key_set(set(65).as_bytes()).is_err(),
        "a set of 65 keys was taken"
    );
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    // The key-set URL answers 302 to the key set of the same server: a verifier that followed it would be ready.
    let iss = Issuer::start().await;
    let mut o = Options::new("kubernetes-issuer", AUDIENCE);
    o.jwks_url = Some(format!("{}/redirect/openid/v1/jwks", iss.url));
    o.jwks_ca_file = Some(iss.ca_file().to_path_buf());
    let err = fetch::fetch(&o, "")
        .await
        .expect_err("a redirect was followed");
    assert!(format!("{err:#}").contains("status 302"), "{err:#}");
    assert_eq!(iss.fetches(), 0, "the key set was fetched");
    let v = Verifier::new(o).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !v.ready() && iss.fetches() == 0,
        "a verifier took a key set through a redirect"
    );
}

#[tokio::test]
async fn a_key_endpoint_on_a_refused_address_is_not_dialled() {
    // 0.0.0.0 reaches the loopback on Linux; it is refused before any connection, whatever answers there.
    let iss = Issuer::start().await;
    let port = iss.url.rsplit(':').next().unwrap();
    for host in [
        "0.0.0.0",
        "[::]",
        "169.254.169.254",
        "[fe80::1]",
        "224.0.0.1",
    ] {
        let mut o = Options::new("kubernetes-issuer", AUDIENCE);
        o.jwks_url = Some(format!("https://{host}:{port}/openid/v1/jwks"));
        o.jwks_ca_file = Some(iss.ca_file().to_path_buf());
        let err = fetch::fetch(&o, "")
            .await
            .expect_err("a refused address was fetched from");
        assert!(
            format!("{err:#}").contains("the address is refused"),
            "{host}: {err:#}"
        );
    }
    assert_eq!(iss.fetches(), 0);
}

#[test]
fn the_refused_addresses_are_the_go_verifiers() {
    // The rule of the Go jwks fetch for an issuer that allows private addresses, as satoken's does (the API server of the cluster).
    for (ip, refused) in [
        ("0.0.0.0", true),
        ("0.1.2.3", true),
        ("::", true),
        ("169.254.169.254", true),
        ("::ffff:169.254.169.254", true),
        ("fe80::1", true),
        ("224.0.0.1", true),
        ("ff02::1", true),
        ("240.0.0.1", true),
        ("255.255.255.255", true),
        ("64:ff9b::a9fe:a9fe", true),
        ("2002:a9fe:a9fe::1", true),
        ("2001:0:4136:e378::1", true),
        ("127.0.0.1", false),
        ("::1", false),
        ("::ffff:127.0.0.1", false),
        ("10.0.0.1", false),
        ("172.16.0.1", false),
        ("192.168.1.1", false),
        ("fd00::1", false),
        ("100.64.0.1", false),
        ("198.18.0.1", false),
        ("93.184.216.34", false),
        ("2001:db8::1", false),
        ("2606:4700::1111", false),
    ] {
        assert_eq!(fetch::blocked_address(ip.parse().unwrap()), refused, "{ip}");
    }
}
