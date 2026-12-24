//! The kit's cases of config and secrets (record 0028, "The kit"; records 0032 and 0052), over a source the kit serves in its own
//! process: the served forms, the refusals of a start, the reload all or nothing, the watch of a config kind, the caller's own ids, the
//! secret read by its derived name, the offline check, and the names kept one minor release for the mode that was removed.

#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use atoom_socket::Client;
use atoom_source::atoom::source::v1alpha1::{
    CapabilitiesRequest, CapabilitiesResponse, ReadRequest, ReadResponse, SourceService,
    SourceServiceExt, SourceWatchRequest, SourceWatchResponse, Watch,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream,
};

use super::cases::{
    Host, KitRules, READER, Setup, TUNER, WATCHER, addr, declaration, get, identify, new_scope,
    refused,
};
use super::{Case, run_case};
use crate::atoom::state::v1alpha1::{ChangeType, GetRequest, ListRequest, WatchRequest};
use crate::config::{ConfigBinding, Reloaded, check_dir};
use crate::hooks::{ConfigSet, Event, Snapshot};
use crate::{Binding, Options, StartError, start};

/// The binary encoding of the kit's `rate` item `default` ({"name": "std", "limit": 10, "burst": 5, "window": "3600s"}), written out
/// by hand from the message in testdata/kit, so that the kit does not trust the encoder it checks.
pub(super) const RATE_BYTES: &[u8] = &[
    0x0a, 3, b's', b't', b'd', 0x10, 10, 0x18, 5, 0x22, 3, 0x08, 0x90, 0x1c,
];
/// The opaque document's payload, served as it is.
const NOTICE: &[u8] = b"permit(principal, action, resource);\n";
/// The secret the kit's source holds for the kind `token` and the id `api`, under the derived name `token--api`.
pub(super) const SECRET: &[u8] = b"not-a-real-secret";
/// The item of `plan` that the kit's config set check refuses.
const FORBIDDEN: &str = "forbidden";

/// A source of names to bytes that the kit changes as it goes, and the names it was asked for. Its capability is `NONE`: the kit
/// reloads by hand.
#[derive(Clone, Default)]
pub(super) struct KitSource {
    values: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    reads: Arc<Mutex<Vec<String>>>,
}

impl KitSource {
    pub(super) fn set(&self, name: &str, value: Vec<u8>) {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), value);
    }

    fn remove(&self, name: &str) {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
    }

    pub(super) fn value(&self, name: &str) -> Option<Vec<u8>> {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    fn reads_of(&self, name: &str) -> usize {
        self.reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|n| *n == name)
            .count()
    }

    pub(super) fn client(&self) -> Client {
        atoom_socket::in_process(self.router())
    }

    /// The source as a handler, to call in process or to serve on a socket.
    pub(super) fn router(&self) -> Router {
        Arc::new(self.clone()).register(Router::new())
    }
}

impl SourceService for KitSource {
    async fn capabilities(
        &self,
        _ctx: RequestContext,
        _r: ServiceRequest<'_, CapabilitiesRequest>,
    ) -> ServiceResult<CapabilitiesResponse> {
        Response::ok(CapabilitiesResponse {
            watch: Watch::NONE.into(),
            ..CapabilitiesResponse::default()
        })
    }

    async fn read(
        &self,
        _ctx: RequestContext,
        r: ServiceRequest<'_, ReadRequest>,
    ) -> ServiceResult<ReadResponse> {
        let name = r.name.to_owned();
        self.reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(name.clone());
        let Some(data) = self.value(&name) else {
            return Err(ConnectError::new(ErrorCode::NotFound, "no such name"));
        };
        Response::ok(ReadResponse {
            data,
            version: "kit".into(),
            ..ReadResponse::default()
        })
    }

    async fn watch(
        &self,
        _ctx: RequestContext,
        _r: ServiceRequest<'_, SourceWatchRequest>,
    ) -> ServiceResult<ServiceStream<SourceWatchResponse>> {
        Err(ConnectError::new(
            ErrorCode::Unimplemented,
            "the kit's source does not watch",
        ))
    }
}

/// The payload of the kit's untyped config kind `plan` at a version: its members are out of order on purpose, so that the canonical
/// form shows.
pub(super) fn plan_payload(seats: u32) -> Vec<u8> {
    format!(
        r#"{{"pro": {{"seats": {seats}, "name": "p"}}, "basic": {{"seats": 5, "name": "b"}}, "tuner/limits": {{"name": "t"}}}}"#
    )
    .into_bytes()
}

const RATE_PAYLOAD: &[u8] =
    br#"{"default": {"name": "std", "limit": 10, "burst": 5, "window": "3600s"}}"#;

/// A signed document (a JWS in its JSON form) over `payload`, as a publisher made them before record 0052: the block refuses it as not
/// a plain document. Its signature is not one, since only the shape is read.
pub(super) fn jws(payload: &[u8]) -> Vec<u8> {
    let protected = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES384","kid":"kit","seq":1}"#);
    format!(
        r#"{{"payload": "{}", "signatures": [{{"protected": "{protected}", "signature": "AAAA"}}]}}"#,
        URL_SAFE_NO_PAD.encode(payload)
    )
    .into_bytes()
}

/// The kit's config source: every config kind's plain document and the secret `token--api`.
pub(super) struct KitConfig {
    pub(super) source: KitSource,
}

impl KitConfig {
    pub(super) fn new() -> anyhow::Result<Self> {
        let c = Self {
            source: KitSource::default(),
        };
        c.put("plan", &plan_payload(20));
        c.put("rate", RATE_PAYLOAD);
        c.put("notice", NOTICE);
        c.source.set("token--api", SECRET.to_vec());
        Ok(c)
    }

    /// Puts the document of the config kind at `segment`: the payload as it is.
    pub(super) fn put(&self, segment: &str, payload: &[u8]) {
        self.source.set(segment, payload.to_vec());
    }

    pub(super) fn binding(&self) -> ConfigBinding {
        ConfigBinding::new(self.source.client())
    }
}

/// The kit's config set check: refuses a snapshot whose `plan` holds the item `forbidden`.
pub(super) struct KitConfigSet;

impl ConfigSet for KitConfigSet {
    fn check(&self, snapshot: &Snapshot) -> Result<(), String> {
        if snapshot
            .items("plan")
            .is_some_and(|items| items.contains_key(FORBIDDEN))
        {
            return Err("kit-config-set".into());
        }
        Ok(())
    }
}

/// Runs the cases of this slice, each future on the heap: a case of this slice holds several calls at once, and the whole suite on
/// the stack of the test's thread would overflow it in a debug build.
pub(super) async fn suite(store: &Client) -> Vec<Case> {
    vec![
        run_case("config_typed_item", Box::pin(typed_item(store))).await,
        run_case(
            "config_untyped_item_is_canonical_json",
            Box::pin(untyped_item(store)),
        )
        .await,
        run_case("config_opaque_item", Box::pin(opaque_item(store))).await,
        run_case("config_list", Box::pin(list(store))).await,
        run_case("config_start_refusals", Box::pin(start_refusals(store))).await,
        run_case("config_reload_all_or_nothing", Box::pin(reload(store))).await,
        run_case("config_watch", Box::pin(watch(store))).await,
        run_case("config_own_ids", Box::pin(own_ids(store))).await,
        run_case("secret_by_derived_name", Box::pin(secret(store))).await,
        run_case("config_offline_check", Box::pin(offline())).await,
        run_case("config_deprecated_names", Box::pin(deprecated_names(store))).await,
    ]
}

/// A typed config kind serves its item as the message's binary encoding, at the document's revision.
async fn typed_item(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.rpc(Some(READER));
    let r = get(&w, addr("", "rate", "default")).await?;
    let item = r.item.as_option().context("no item")?;
    ensure!(
        item.value == RATE_BYTES,
        "served {:?}, want the message's bytes",
        item.value
    );
    ensure!(
        item.version == 1,
        "version {}, want the first revision",
        item.version
    );
    let again = w
        .get(GetRequest {
            address: addr("", "rate", "default").into(),
            if_none_match: 1,
            ..GetRequest::default()
        })
        .await?
        .into_owned();
    ensure!(
        again.unchanged,
        "if_none_match at the revision is not unchanged"
    );
    Ok(())
}

/// An untyped config kind serves its item as canonical JSON; an absent id is `not_found`/`absent`.
async fn untyped_item(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.rpc(Some(READER));
    let r = get(&w, addr("", "plan", "basic")).await?;
    let value = r.item.as_option().context("no item")?.value.clone();
    ensure!(
        value == br#"{"name":"b","seats":5}"#,
        "served {}",
        String::from_utf8_lossy(&value)
    );
    refused(
        get(&w, addr("", "plan", "nothing")).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
}

/// An opaque config kind serves its payload as it is, as the item `default`.
async fn opaque_item(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let r = get(&h.rpc(Some(READER)), addr("", "notice", "default")).await?;
    ensure!(
        r.item.as_option().is_some_and(|i| i.value == NOTICE),
        "the opaque payload changed"
    );
    Ok(())
}

/// A listing of a config kind: its items by id, in pages, with no resume point; a page token of another document is refused.
async fn list(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.rpc(Some(WATCHER));
    let page = |token: &str| ListRequest {
        kind: "plan".into(),
        page_size: 1,
        page_token: token.into(),
        ..ListRequest::default()
    };
    let (mut ids, mut token) = (Vec::new(), String::new());
    loop {
        let r = w.list(page(&token)).await?.into_owned();
        ensure!(
            r.resume_point == 0 && r.log_epoch == 0,
            "a config listing names a resume point"
        );
        ids.extend(
            r.items
                .iter()
                .filter_map(|i| i.address.as_option().map(|a| a.id.clone())),
        );
        token = r.next_page_token;
        if token.is_empty() {
            break;
        }
    }
    ensure!(ids == ["basic", "pro", "tuner/limits"], "listed {ids:?}");
    let first = w.list(page("")).await?.into_owned().next_page_token;
    h.config.put("plan", &plan_payload(30));
    ensure!(
        matches!(h.reloader()?.reload().await, Reloaded::Applied(_)),
        "the reload did not apply"
    );
    refused(
        w.list(page(&first)).await,
        ErrorCode::InvalidArgument,
        "schema",
        "page_token",
    )
    .context("a page token of the document before")
}

/// What refuses a start: a signed document, each fault of a document or an item, a missing document, and the host's config set check.
/// The refusal names the kind.
async fn start_refusals(store: &Client) -> anyhow::Result<()> {
    type Spoil = Box<dyn Fn(&KitConfig)>;
    let cases: Vec<(&str, &str, Spoil)> = vec![
        (
            "a signed document",
            "Plan",
            Box::new(|c| c.source.set("plan", jws(&plan_payload(20)))),
        ),
        (
            "a duplicate member",
            "Plan",
            Box::new(|c| c.put("plan", br#"{"basic": {"a": 1}, "basic": {"a": 2}}"#)),
        ),
        (
            "an item that is not an object",
            "Plan",
            Box::new(|c| c.put("plan", br#"{"basic": 5}"#)),
        ),
        (
            "an id that is not an id",
            "Plan",
            Box::new(|c| c.put("plan", br#"{"a//b": {}}"#)),
        ),
        (
            "an unknown field",
            "Rate",
            Box::new(|c| {
                c.put(
                    "rate",
                    br#"{"default": {"name": "std", "limit": 10, "window": "60s", "extra": 1}}"#,
                );
            }),
        ),
        (
            "a duration as a number",
            "Rate",
            Box::new(|c| {
                c.put(
                    "rate",
                    br#"{"default": {"name": "std", "limit": 10, "window": 60}}"#,
                );
            }),
        ),
        (
            "a standard rule broken",
            "Rate",
            Box::new(|c| {
                c.put(
                    "rate",
                    br#"{"default": {"name": "std", "limit": 0, "window": "60s"}}"#,
                );
            }),
        ),
        (
            "a CEL rule broken",
            "Rate",
            Box::new(|c| {
                c.put(
                    "rate",
                    br#"{"default": {"name": "std", "limit": 1, "burst": 2, "window": "60s"}}"#,
                );
            }),
        ),
        (
            "a missing document",
            "Notice",
            Box::new(|c| c.source.remove("notice")),
        ),
    ];
    for (what, kind, spoil) in cases {
        let c = KitConfig::new()?;
        spoil(&c);
        match Host::start_with(
            store,
            Setup {
                config: Some(c),
                ..Setup::default()
            },
        )
        .await
        {
            Err(e) => {
                let text = format!("{e:#}");
                ensure!(
                    text.contains(&format!("{kind:?}")),
                    "{what}: the refusal does not name {kind}: {text}"
                );
            }
            Ok(_) => bail!("{what}: started"),
        }
    }
    let c = KitConfig::new()?;
    c.put("plan", br#"{"forbidden": {"name": "f"}}"#);
    match Host::start_with(
        store,
        Setup {
            config: Some(c),
            ..Setup::default()
        },
    )
    .await
    {
        Err(e) => ensure!(
            format!("{e:#}").contains("kit-config-set"),
            "the config set check's refusal is not named: {e:#}"
        ),
        Ok(_) => bail!("started with a set the host's check refuses"),
    }
    // A declaration that still names a JSON Schema, or names a message its descriptors do not hold, refuses the start (record 0032).
    type Bend = Box<dyn Fn(&mut crate::atoom::state::v1alpha1::KindDeclaration)>;
    let bends: Vec<(&str, Bend)> = vec![
        (
            "a JSON Schema",
            #[allow(deprecated)]
            Box::new(|k| k.schema = "{}".into()),
        ),
        (
            "a message the descriptors do not hold",
            Box::new(|k| k.message = "atoom.statekit.v1.Nothing".into()),
        ),
    ];
    for (what, bend) in bends {
        let mut d = declaration();
        for k in &mut d.kinds {
            if k.segment == "rate" {
                bend(k);
            }
        }
        let c = KitConfig::new()?;
        let r = start(
            Options::new(new_scope(), KitRules, identify)
                .declare(d)
                .durable(Binding::new(store.clone()).allow_lossy_for_durable())
                .temp(Binding::new(store.clone()))
                .config(c.binding())
                .secrets(c.source.client()),
        )
        .await;
        match r {
            Err(StartError::Declaration(e)) if e.kind.as_deref() == Some("Rate") => {}
            Err(e) => bail!("{what}: refused for another reason: {e}"),
            Ok(_) => bail!("{what}: started"),
        }
    }
    // A config kind with no config binding refuses the start, as a durable kind with no durable binding does.
    let r = start(
        Options::new(new_scope(), KitRules, identify)
            .declare(declaration())
            .durable(Binding::new(store.clone()).allow_lossy_for_durable())
            .temp(Binding::new(store.clone())),
    )
    .await;
    match r {
        Err(StartError::Unbound {
            class: "config", ..
        }) => Ok(()),
        Err(e) => bail!("refused for another reason: {e}"),
        Ok(_) => bail!("started with a config kind and no config binding"),
    }
}

/// A reload is all or nothing (record 0052): a signed document, a broken item and the host's refusal each keep the set in force, and
/// are heard; any other valid document applies at once, is heard with the digest of its bytes and moves the revision, and an earlier
/// document applies too, since there is no `seq` floor.
async fn reload(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let r = h.reloader()?;
    let value = |kind: &'static str, id: &'static str| {
        let w = h.rpc(Some(READER));
        async move {
            let got = get(&w, addr("", kind, id)).await?;
            let item = got.item.as_option().context("no item")?;
            anyhow::Ok((item.value.clone(), item.version))
        }
    };
    ensure!(
        matches!(r.reload().await, Reloaded::Unchanged),
        "a reload of the same documents changed something"
    );
    h.heard.take();
    type Spoil<'a> = Box<dyn Fn() + 'a>;
    let spoils: Vec<(&str, &str, Spoil<'_>)> = vec![
        (
            "a signed document",
            "not a plain document",
            Box::new(|| h.config.source.set("plan", jws(&plan_payload(99)))),
        ),
        (
            "a rule of an item broken",
            "",
            Box::new(|| {
                h.config.put("plan", &plan_payload(99));
                h.config.put(
                    "rate",
                    br#"{"default": {"name": "", "limit": 10, "window": "60s"}}"#,
                );
            }),
        ),
        (
            "the host's check",
            "kit-config-set",
            Box::new(|| {
                h.config.put("rate", RATE_PAYLOAD);
                h.config.put("plan", br#"{"forbidden": {"name": "f"}}"#);
            }),
        ),
    ];
    for (what, reason, spoil) in spoils {
        spoil();
        match r.reload().await {
            Reloaded::Refused(e) => ensure!(e.reason.contains(reason), "{what}: refused for {e}"),
            other => bail!("{what}: {other:?}"),
        }
        ensure!(
            value("plan", "pro").await? == (br#"{"name":"p","seats":20}"#.to_vec(), 1),
            "{what}: the set in force changed"
        );
        ensure!(
            h.heard
                .take()
                .iter()
                .any(|e| matches!(e, Event::ConfigRefused { .. })),
            "{what}: the refusal was not heard"
        );
    }
    // Another valid document applies (the rate document is the one in force again), with the digest of its bytes and the next revision.
    let thirty = plan_payload(30);
    h.config.put("plan", &thirty);
    ensure!(
        matches!(r.reload().await, Reloaded::Applied(_)),
        "a new valid set did not apply"
    );
    ensure!(
        value("plan", "pro").await? == (br#"{"name":"p","seats":30}"#.to_vec(), 2),
        "the new snapshot is not served at the next revision"
    );
    let want = sha384_hex(&thirty);
    ensure!(
        h.heard.take().iter().any(|e| matches!(
            e,
            Event::Loaded { documents }
                if documents.iter().any(|d| d.kind == "Plan" && d.seq == 2 && d.sha384 == want)
        )),
        "the applied reload was not heard with its revision and the digest of the bytes"
    );
    ensure!(
        value("rate", "default").await? == (RATE_BYTES.to_vec(), 1),
        "the revision of a document that did not change moved"
    );
    // No seq floor: the document before replaces it.
    h.config.put("plan", &plan_payload(20));
    ensure!(
        matches!(r.reload().await, Reloaded::Applied(_)),
        "an earlier document was refused"
    );
    ensure!(
        value("plan", "pro").await? == (br#"{"name":"p","seats":20}"#.to_vec(), 3),
        "the earlier document is not served"
    );
    Ok(())
}

/// A watch of a config kind sends every item in force, then what a reload adds, changes or removes.
async fn watch(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let mut s = h
        .rpc(Some(WATCHER))
        .watch(WatchRequest {
            kind: "plan".into(),
            ..WatchRequest::default()
        })
        .await?;
    let mut next = async || -> anyhow::Result<(ChangeType, String, u64)> {
        let m = tokio::time::timeout(Duration::from_secs(10), s.message())
            .await
            .context("no change in 10 seconds")??
            .context("the stream ended")?
            .to_owned_message();
        ensure!(m.resume_point == 0, "a config change names a resume point");
        let item = m.item.as_option().context("no item")?;
        let id = item
            .address
            .as_option()
            .map(|a| a.id.clone())
            .unwrap_or_default();
        Ok((m.r#type.as_known().unwrap_or_default(), id, item.version))
    };
    let mut first = Vec::new();
    for _ in 0..3 {
        first.push(next().await?);
    }
    ensure!(
        first
            .iter()
            .all(|(t, _, v)| *t == ChangeType::CHANGE_TYPE_PUT && *v == 1),
        "the items in force: {first:?}"
    );
    h.config.put(
        "plan",
        br#"{"pro": {"seats": 50, "name": "p"}, "basic": {"seats": 5, "name": "b"}}"#,
    );
    ensure!(
        matches!(h.reloader()?.reload().await, Reloaded::Applied(_)),
        "the reload did not apply"
    );
    let mut changes = vec![next().await?, next().await?];
    changes.sort_by(|a, b| a.1.cmp(&b.1));
    ensure!(
        changes
            == [
                (ChangeType::CHANGE_TYPE_PUT, "pro".to_owned(), 2),
                (ChangeType::CHANGE_TYPE_DELETE, "tuner/limits".to_owned(), 1),
            ],
        "the changes: {changes:?}"
    );
    Ok(())
}

/// A caller the rules allow its own ids only (record 0031) lists and watches its own ids of a config kind, and is refused another id.
async fn own_ids(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let t = h.rpc(Some(TUNER));
    let r = t
        .list(ListRequest {
            kind: "plan".into(),
            ..ListRequest::default()
        })
        .await?
        .into_owned();
    let ids: Vec<_> = r
        .items
        .iter()
        .filter_map(|i| i.address.as_option().map(|a| a.id.clone()))
        .collect();
    ensure!(ids == ["tuner/limits"], "listed {ids:?}");
    get(&t, addr("", "plan", "tuner/limits")).await?;
    refused(
        get(&t, addr("", "plan", "basic")).await,
        ErrorCode::PermissionDenied,
        "rule",
        "address.id",
    )
}

/// A secret is read by the name derived from its kind and id, `token--api`, once, and held; an absent one is `not_found`, an id that
/// cannot name one is refused, and a secret kind is neither listed nor watched.
async fn secret(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.rpc(Some(READER));
    for _ in 0..2 {
        let r = get(&w, addr("", "token", "api")).await?;
        ensure!(
            r.item.as_option().is_some_and(|i| i.value == SECRET),
            "the secret's bytes"
        );
    }
    ensure!(
        h.config.source.reads_of("token--api") == 1,
        "the secret was read {} times; once, then held",
        h.config.source.reads_of("token--api")
    );
    refused(
        get(&w, addr("", "token", "nothing")).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
    .context("an absent secret")?;
    refused(
        get(&w, addr("", "token", "a/b")).await,
        ErrorCode::InvalidArgument,
        "address",
        "address.id",
    )
    .context("an id of two parts")?;
    let watcher = h.rpc(Some(WATCHER));
    refused(
        watcher
            .list(ListRequest {
                kind: "token".into(),
                ..ListRequest::default()
            })
            .await,
        ErrorCode::InvalidArgument,
        "address",
        "kind",
    )
    .context("a list of a secret kind")?;
    // A stream's refusal comes as its first message.
    let opened = match watcher
        .watch(WatchRequest {
            kind: "token".into(),
            ..WatchRequest::default()
        })
        .await
    {
        Ok(mut stream) => stream.message().await.map(|_| ()),
        Err(e) => Err(e),
    };
    refused(opened, ErrorCode::InvalidArgument, "address", "kind")
        .context("a watch of a secret kind")
}

/// Writes the kit's documents to a directory laid out as the file driver reads it, calls `run` on it, and removes it. The files keep
/// the `.jws` name the driver serves; their bytes are the plain documents.
fn with_dir(
    c: &KitConfig,
    what: &str,
    run: impl FnOnce(&std::path::Path) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join(format!("{}-{what}", new_scope()));
    std::fs::create_dir_all(&dir)?;
    let r = (|| {
        for seg in ["plan", "rate", "notice"] {
            std::fs::write(
                dir.join(format!("{seg}.jws")),
                c.source.value(seg).context("a document")?,
            )?;
        }
        run(&dir)
    })();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// The offline check reads a directory laid out as the file driver reads it and says what a start would load, with the digest of each
/// file, or the first fault: a broken item, an id that is not one, and a signed document. An id may hold a colon (record 0060).
async fn offline() -> anyhow::Result<()> {
    let c = KitConfig::new()?;
    with_dir(&c, "offline", |dir| {
        let loaded = check_dir("kit", &[declaration()], dir, Some(&KitConfigSet))
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let kinds: Vec<_> = loaded.iter().map(|l| (l.kind.as_str(), l.seq)).collect();
        ensure!(
            kinds == [("Plan", 1), ("Rate", 1), ("Notice", 1)],
            "{kinds:?}"
        );
        ensure!(
            loaded[0].sha384 == sha384_hex(&plan_payload(20)),
            "the offline digest is not the SHA-384 of the file"
        );
        std::fs::write(
            dir.join("rate.jws"),
            br#"{"default": {"name": "", "limit": 1, "window": "1s"}}"#,
        )?;
        match check_dir("kit", &[declaration()], dir, None) {
            Err(e) => ensure!(e.kind.as_deref() == Some("Rate"), "{e}"),
            Ok(_) => bail!("a broken item passed the offline check"),
        }
        std::fs::write(
            dir.join("rate.jws"),
            br#"{"aws:reports:admin": {"name": "r", "limit": 1, "window": "1s"}}"#,
        )?;
        check_dir("kit", &[declaration()], dir, None)
            .map_err(|e| anyhow::anyhow!("an id with a colon: {e}"))?;
        std::fs::write(
            dir.join("rate.jws"),
            br#"{"aws::admin": {"name": "r", "limit": 1, "window": "1s"}}"#,
        )?;
        match check_dir("kit", &[declaration()], dir, None) {
            Err(e) => ensure!(e.kind.as_deref() == Some("Rate"), "{e}"),
            Ok(_) => bail!("a doubled colon passed the offline check"),
        }
        std::fs::write(dir.join("rate.jws"), RATE_PAYLOAD)?;
        std::fs::write(dir.join("plan.jws"), jws(&plan_payload(20)))?;
        match check_dir("kit", &[declaration()], dir, None) {
            Err(e) => ensure!(
                e.kind.as_deref() == Some("Plan") && e.reason.contains("not a plain document"),
                "{e}"
            ),
            Ok(_) => bail!("a signed document passed the offline check"),
        }
        Ok(())
    })
}

/// The SHA-384 of `bytes` in lower-case hex, as `sha384sum` shows it.
fn sha384_hex(bytes: &[u8]) -> String {
    crate::config::hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes).as_ref())
}

/// The names the signed mode left, kept one minor release (record 0052) as deprecated aliases: `ConfigBinding::trusted_source` and
/// `check_dir_with_trust` behave as the plain path does.
#[allow(deprecated)]
async fn deprecated_names(store: &Client) -> anyhow::Result<()> {
    let c = KitConfig::new()?;
    let source = c.source.clone();
    let h = Box::pin(start(
        Options::new(new_scope(), KitRules, identify)
            .declare(declaration())
            .durable(Binding::new(store.clone()).allow_lossy_for_durable())
            .temp(Binding::new(store.clone()))
            .config(ConfigBinding::trusted_source(source.client()))
            .secrets(source.client()),
    ))
    .await
    .map_err(|e| anyhow::anyhow!("trusted_source did not start: {e}"))?;
    drop(h);
    with_dir(&c, "deprecated", |dir| {
        let loaded = crate::config::check_dir_with_trust(
            "kit",
            &[declaration()],
            crate::config::Trust::Source,
            &[],
            dir,
            None,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let kinds: Vec<_> = loaded.iter().map(|l| l.kind.as_str()).collect();
        ensure!(kinds == ["Plan", "Rate", "Notice"], "{kinds:?}");
        Ok(())
    })
}
