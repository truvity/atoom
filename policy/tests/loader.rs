//! The loading rules over a source served in-process (the Go twin is loader_test.go): the cold start, the swap, the last good set,
//! the refusal of a signed document and the refresh.

#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine

use std::sync::{Arc, Mutex};
use std::time::Duration;

use atoom_policy::cedar_policy::Context;
use atoom_policy::{
    Class, DEFAULT_NAME, LoadError, Loader, MAX_DOCUMENT, Options, Outcome, Pass, uid,
};
use atoom_source::atoom::source::v1alpha1::{
    CapabilitiesRequest, CapabilitiesResponse, ReadRequest, ReadResponse, SourceService,
    SourceServiceExt, SourceWatchRequest, SourceWatchResponse, Watch,
};
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream,
};
use tokio::sync::broadcast;

struct State {
    doc: Option<Vec<u8>>,
    version: u64,
    down: bool,
    reads: usize,
}

/// A source with one name: a document the test replaces, a version label per document, and a watch that says when it changed.
#[derive(Clone)]
struct Fake {
    watch: Watch,
    poll_after: Option<Duration>,
    state: Arc<Mutex<State>>,
    changed: broadcast::Sender<()>,
}

impl Fake {
    fn new(watch: Watch) -> Self {
        Self {
            watch,
            poll_after: None,
            state: Arc::new(Mutex::new(State {
                doc: None,
                version: 0,
                down: false,
                reads: 0,
            })),
            changed: broadcast::channel(64).0,
        }
    }

    fn set(&self, doc: Vec<u8>) {
        {
            let mut s = self.state.lock().unwrap();
            s.doc = Some(doc);
            s.version += 1;
        }
        let _ = self.changed.send(());
    }

    fn down(&self, down: bool) {
        self.state.lock().unwrap().down = down;
    }

    fn reads(&self) -> usize {
        self.state.lock().unwrap().reads
    }

    fn client(&self) -> atoom_socket::Client {
        let router: Router = Arc::new(self.clone()).register(Router::new());
        atoom_socket::in_process(router)
    }
}

impl SourceService for Fake {
    async fn capabilities(
        &self,
        _ctx: RequestContext,
        _r: ServiceRequest<'_, CapabilitiesRequest>,
    ) -> ServiceResult<CapabilitiesResponse> {
        Response::ok(CapabilitiesResponse {
            watch: self.watch.into(),
            ..CapabilitiesResponse::default()
        })
    }

    async fn read(
        &self,
        _ctx: RequestContext,
        r: ServiceRequest<'_, ReadRequest>,
    ) -> ServiceResult<ReadResponse> {
        let mut s = self.state.lock().unwrap();
        s.reads += 1;
        if s.down {
            return Err(ConnectError::new(ErrorCode::Unavailable, "down"));
        }
        let Some(doc) = s.doc.clone().filter(|_| r.name == DEFAULT_NAME) else {
            return Err(ConnectError::new(ErrorCode::NotFound, "no such name"));
        };
        let label = format!("v{}", s.version);
        let mut resp = ReadResponse {
            version: label.clone(),
            ..ReadResponse::default()
        };
        if let Some(d) = self.poll_after {
            resp.poll_after = buffa_types::google::protobuf::Duration {
                seconds: 0,
                nanos: i32::try_from(d.as_nanos()).unwrap(),
                ..Default::default()
            }
            .into();
        }
        if r.if_none_match == label {
            resp.unchanged = true;
        } else {
            resp.data = doc;
        }
        Response::ok(resp)
    }

    async fn watch(
        &self,
        _ctx: RequestContext,
        r: ServiceRequest<'_, SourceWatchRequest>,
    ) -> ServiceResult<ServiceStream<SourceWatchResponse>> {
        let name = r.name.to_owned();
        let rx = self.changed.subscribe();
        Response::stream_ok(futures::stream::unfold(
            (rx, name),
            |(mut rx, name)| async move {
                match rx.recv().await {
                    Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        let item = SourceWatchResponse {
                            name: name.clone(),
                            ..SourceWatchResponse::default()
                        };
                        Some((Ok(item), (rx, name)))
                    }
                    Err(broadcast::error::RecvError::Closed) => None,
                }
            },
        ))
    }
}

/// The shape of a JWS in the general serialisation, as a source that still serves a signed document would: the signature is not one,
/// since the loader refuses the shape before anything else.
fn jws() -> Vec<u8> {
    br#"{"payload":"eyJzY2hlbWEiOiIifQ","signatures":[{"protected":"eyJhbGciOiJFUzM4NCJ9","signature":"AAAA"}]}"#.to_vec()
}

const SCHEMA: &str = r#"entity User; entity Route; action "GET" appliesTo { principal: [User], resource: [Route] };"#;

fn bundle(policies: &[(&str, &str)]) -> Vec<u8> {
    let p: serde_json::Map<String, serde_json::Value> = policies
        .iter()
        .map(|(k, v)| ((*k).to_owned(), serde_json::Value::from(*v)))
        .collect();
    serde_json::to_vec(&serde_json::json!({"schema": SCHEMA, "policies": p})).unwrap()
}

/// What a refused reload must have said.
type Check = fn(&LoadError) -> bool;

const PERMIT: &[(&str, &str)] = &[("all", "permit (principal, action, resource);")];
const FORBID: &[(&str, &str)] = &[("none", "forbid (principal, action, resource);")];

fn sha384(b: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, b)
        .as_ref()
        .iter()
        .fold(String::new(), |mut s, x| {
            s.push_str(&format!("{x:02x}"));
            s
        })
}

fn allowed(l: &Loader) -> bool {
    let set = l.current();
    let d = set
        .decide(
            uid("User", "alice").unwrap(),
            uid("Action", "GET").unwrap(),
            uid("Route", "home").unwrap(),
            Context::empty(),
            &set.entities(Vec::new()).unwrap(),
        )
        .unwrap();
    assert_eq!(d.digest, set.digest());
    d.allow
}

#[tokio::test]
async fn a_plain_document_is_loaded() {
    let f = Fake::new(Watch::NONE);
    let doc = bundle(PERMIT);
    f.set(doc.clone());
    let l = Loader::start(Options::new(f.client())).await.unwrap();
    assert!(allowed(&l), "the plain bundle does not permit");
    assert_eq!(
        l.current().digest(),
        sha384(&doc),
        "the digest is the SHA-384 of the bytes"
    );
}

#[tokio::test]
async fn a_cold_start_without_a_valid_set_is_refused() {
    let cases: Vec<(&str, Option<Vec<u8>>, Check)> = vec![
        ("no document", None, |e| {
            matches!(e, LoadError::Unavailable(_))
        }),
        ("a signed document", Some(jws()), |e| {
            *e == LoadError::NotPlain
        }),
        (
            "a bundle that does not compile",
            Some(bundle(&[("bad", "permit (")])),
            |e| matches!(e, LoadError::Bundle(f) if f.class == Class::Policy),
        ),
        (
            "not an object",
            Some(br#"["a"]"#.to_vec()),
            |e| matches!(e, LoadError::Bundle(f) if f.class == Class::Payload),
        ),
        (
            "not JSON",
            Some(b"not json".to_vec()),
            |e| matches!(e, LoadError::Bundle(f) if f.class == Class::Payload),
        ),
        (
            "an unknown member",
            Some(br#"{"schema":"x","policies":{},"extra":1}"#.to_vec()),
            |e| matches!(e, LoadError::Bundle(f) if f.class == Class::Payload),
        ),
        (
            "a duplicate member",
            Some(br#"{"schema":"x","policies":{},"policies":{}}"#.to_vec()),
            |e| matches!(e, LoadError::Bundle(f) if f.class == Class::Payload),
        ),
        ("too large", Some(vec![b' '; MAX_DOCUMENT + 1]), |e| {
            *e == LoadError::TooLarge
        }),
    ];
    for (name, doc, want) in cases {
        let f = Fake::new(Watch::NONE);
        if let Some(d) = doc {
            f.set(d);
        }
        match Loader::start(Options::new(f.client())).await {
            Ok(_) => panic!("{name}: started"),
            Err(e) => assert!(want(&e), "{name}: {e:?}"),
        }
    }
    assert!(
        LoadError::NotPlain
            .to_string()
            .contains("not a plain document")
    );
}

#[tokio::test]
async fn the_reload_rules() {
    let f = Fake::new(Watch::NONE);
    let first = bundle(PERMIT);
    f.set(first.clone());
    let seen: Arc<Mutex<Vec<Outcome>>> = Arc::default();
    let mut opts = Options::new(f.client());
    let s2 = seen.clone();
    opts.on_reload = Some(Arc::new(move |o: &Outcome| {
        s2.lock().unwrap().push(o.clone())
    }));
    let l = Loader::start(opts).await.unwrap();
    assert_eq!(l.current().digest(), sha384(&first));
    assert!(allowed(&l));

    assert_eq!(l.reload().await.pass, Pass::Unchanged, "the same version");

    let second = bundle(FORBID);
    f.set(second.clone());
    let out = l.reload().await;
    assert_eq!(
        (out.pass, out.digest.as_str()),
        (Pass::Applied, sha384(&second).as_str())
    );
    assert!(!allowed(&l));

    let refused: Vec<(&str, Vec<u8>, Check)> = vec![
        ("a signed document", jws(), |e| *e == LoadError::NotPlain),
        (
            "not JSON",
            b"not json".to_vec(),
            |e| matches!(e, LoadError::Bundle(f) if f.class == Class::Payload),
        ),
        (
            "a bundle that fails validation",
            bundle(&[(
                "x",
                "permit (principal, action, resource) when { principal.nope };",
            )]),
            |e| matches!(e, LoadError::Bundle(f) if f.class == Class::Validation && f.id == "x"),
        ),
        ("too large", vec![b' '; MAX_DOCUMENT + 1], |e| {
            *e == LoadError::TooLarge
        }),
    ];
    for (name, doc, want) in refused {
        f.set(doc);
        let out = l.reload().await;
        assert_eq!(out.pass, Pass::Rejected, "{name}");
        assert!(want(out.error.as_ref().unwrap()), "{name}: {:?}", out.error);
        assert_eq!(
            out.digest,
            sha384(&second),
            "{name}: the set in force changed"
        );
        assert!(!allowed(&l));
    }

    f.set(second.clone());
    assert_eq!(
        l.reload().await.pass,
        Pass::Unchanged,
        "the same bytes under a new version label"
    );

    f.down(true);
    let out = l.reload().await;
    assert_eq!(
        (out.pass, out.digest.as_str()),
        (Pass::Unavailable, sha384(&second).as_str())
    );
    f.down(false);

    // No seq floor: the document before replaces the set again.
    f.set(first.clone());
    let out = l.reload().await;
    assert_eq!(
        (out.pass, out.digest.as_str()),
        (Pass::Applied, sha384(&first).as_str())
    );
    assert!(allowed(&l));

    let got: Vec<Pass> = seen.lock().unwrap().iter().map(|o| o.pass).collect();
    assert_eq!(
        got,
        vec![
            Pass::Applied,
            Pass::Applied,
            Pass::Rejected,
            Pass::Rejected,
            Pass::Rejected,
            Pass::Rejected,
            Pass::Unavailable,
            Pass::Applied
        ]
    );
}

async fn wait_for(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..1000 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_follows_the_source() {
    for watch in [Watch::NOTIFY, Watch::POLL] {
        let mut f = Fake::new(watch);
        f.poll_after = Some(Duration::from_millis(10));
        f.set(bundle(PERMIT));
        let mut opts = Options::new(f.client());
        opts.min_interval = Duration::from_millis(10);
        let l = Arc::new(Loader::start(opts).await.unwrap());
        let runner = {
            let l = l.clone();
            tokio::spawn(async move { l.run().await })
        };
        let decider = {
            let l = l.clone();
            tokio::spawn(async move {
                for _ in 0..2000 {
                    let _ = allowed(&l);
                    tokio::task::yield_now().await;
                }
            })
        };
        let second = sha384(&bundle(FORBID));
        f.set(bundle(FORBID));
        wait_for("the new set", || l.current().digest() == second).await;
        f.set(bundle(&[("bad", "permit (")]));
        let again = &[("again", "permit (principal, action, resource);")];
        let fourth = sha384(&bundle(again));
        f.set(bundle(again));
        wait_for("the set after a refused one", || {
            l.current().digest() == fourth
        })
        .await;
        decider.await.unwrap();
        runner.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_keeps_the_minimum_interval() {
    let f = Fake::new(Watch::NOTIFY);
    f.set(bundle(PERMIT));
    let mut opts = Options::new(f.client());
    opts.min_interval = Duration::from_millis(200);
    let l = Arc::new(Loader::start(opts).await.unwrap());
    let runner = {
        let l = l.clone();
        tokio::spawn(async move { l.run().await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let before = f.reads();
    for i in 0..10 {
        let id = format!("p{i}");
        f.set(bundle(&[(&id, "permit (principal, action, resource);")]));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let n = f.reads() - before;
    assert!(
        n <= 5,
        "{n} reads in 500 ms at a minimum interval of 200 ms"
    );
    runner.abort();
}

#[tokio::test]
async fn run_returns_for_a_source_that_never_changes() {
    let f = Fake::new(Watch::NONE);
    f.set(bundle(PERMIT));
    let l = Loader::start(Options::new(f.client())).await.unwrap();
    l.run().await.unwrap();
}

#[test]
fn entities_built_by_the_set_hold_the_actions() {
    let set =
        atoom_policy::Set::compile(&atoom_policy::Bundle::parse(&bundle(PERMIT)).unwrap()).unwrap();
    let e = set.entities(Vec::new()).unwrap();
    assert!(
        e.as_entities()
            .get(&uid("Action", "GET").unwrap())
            .is_some()
    );
}
