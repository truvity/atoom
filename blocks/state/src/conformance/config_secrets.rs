//! The kit's cases of signed config and secrets (record 0028, "The kit"; record 0032), over a source the kit serves in its own process
//! and a key it makes for the run: the served forms, the refusals of a start, the reload all or nothing, the watch of a config kind,
//! `GetSignedConfig`, the caller's own ids, the secret read by its derived name, and the offline check.

#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use atoom_signed::Publisher;
use atoom_socket::Client;
use atoom_source::atoom::source::v1alpha1::{
    CapabilitiesRequest, CapabilitiesResponse, ReadRequest, ReadResponse, SourceService,
    SourceServiceExt, SourceWatchRequest, SourceWatchResponse, Watch,
};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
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
use crate::atoom::state::v1alpha1::{
    ChangeType, GetRequest, GetSignedConfigRequest, ListRequest, WatchRequest,
};
use crate::config::{ConfigBinding, Reloaded, Trust, check_dir, check_dir_with_trust};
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

/// A key made for the run and thrown away after it, which signs the kit's documents.
pub(super) struct Signer {
    kid: String,
    key: EcdsaKeyPair,
}

impl Signer {
    pub(super) fn new(kid: &str) -> anyhow::Result<Self> {
        Ok(Self {
            kid: kid.to_owned(),
            key: EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING)
                .map_err(|_| anyhow::anyhow!("a P-384 key"))?,
        })
    }

    /// The DER of the key's SubjectPublicKeyInfo, as a publishers file pins it.
    pub(super) fn spki(&self) -> Vec<u8> {
        // The DER of a P-384 SubjectPublicKeyInfo up to its 97-byte uncompressed point.
        let mut der = vec![
            0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
        ];
        der.extend_from_slice(self.key.public_key().as_ref());
        der
    }

    pub(super) fn kid(&self) -> &str {
        &self.kid
    }

    pub(super) fn publisher(&self) -> anyhow::Result<Publisher> {
        Publisher::from_point(&self.kid, self.key.public_key().as_ref(), Vec::new())
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// A signed document of the kind `kind` at `seq` over `payload`.
    pub(super) fn sign(&self, kind: &str, seq: u64, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        let header = serde_json::json!({"alg": "ES384", "kid": self.kid, "seq": seq, "kind": kind});
        let protected = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let p64 = URL_SAFE_NO_PAD.encode(payload);
        let sig = self
            .key
            .sign(
                &SystemRandom::new(),
                format!("{protected}.{p64}").as_bytes(),
            )
            .map_err(|_| anyhow::anyhow!("sign"))?;
        let doc = serde_json::json!({
            "payload": p64,
            "signatures": [{"protected": protected, "signature": URL_SAFE_NO_PAD.encode(sig.as_ref())}],
        });
        Ok(serde_json::to_vec(&doc)?)
    }
}

/// The payload of the kit's untyped config kind `plan` at a version: its members are out of order on purpose, so that the canonical
/// form shows.
fn plan_payload(seats: u32) -> Vec<u8> {
    format!(
        r#"{{"pro": {{"seats": {seats}, "name": "p"}}, "basic": {{"seats": 5, "name": "b"}}, "tuner/limits": {{"name": "t"}}}}"#
    )
    .into_bytes()
}

const RATE_PAYLOAD: &[u8] =
    br#"{"default": {"name": "std", "limit": 10, "burst": 5, "window": "3600s"}}"#;

/// The kit's config source and its key: every config kind's document at seq 1 and the secret `token--api`.
pub(super) struct KitConfig {
    pub(super) source: KitSource,
    pub(super) signer: Signer,
    /// The documents are plain payloads for a host that trusts its source (record 0051), not signed.
    plain: bool,
}

impl KitConfig {
    pub(super) fn new() -> anyhow::Result<Self> {
        Self::made(false)
    }

    /// The same documents as plain payloads, for a host that trusts its source: `put` keeps the payload and drops the kind and the seq.
    pub(super) fn plain() -> anyhow::Result<Self> {
        Self::made(true)
    }

    fn made(plain: bool) -> anyhow::Result<Self> {
        let c = Self {
            source: KitSource::default(),
            signer: Signer::new("kit-publisher")?,
            plain,
        };
        c.put("plan", "Plan", 1, &plan_payload(20))?;
        c.put("rate", "Rate", 1, RATE_PAYLOAD)?;
        c.put("notice", "Notice", 1, NOTICE)?;
        c.source.set("token--api", SECRET.to_vec());
        Ok(c)
    }

    pub(super) fn put(
        &self,
        segment: &str,
        kind: &str,
        seq: u64,
        payload: &[u8],
    ) -> anyhow::Result<()> {
        if self.plain {
            self.source.set(segment, payload.to_vec());
        } else {
            self.source
                .set(segment, self.signer.sign(kind, seq, payload)?);
        }
        Ok(())
    }

    pub(super) fn binding(&self) -> anyhow::Result<ConfigBinding> {
        if self.plain {
            return Ok(ConfigBinding::trusted_source(self.source.client()));
        }
        Ok(ConfigBinding::new(
            self.source.client(),
            vec![self.signer.publisher()?],
        ))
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
        run_case("signed_config", Box::pin(signed_config(store))).await,
        run_case("config_own_ids", Box::pin(own_ids(store))).await,
        run_case("secret_by_derived_name", Box::pin(secret(store))).await,
        run_case("config_offline_check", Box::pin(offline())).await,
        run_case("config_trusted_source", Box::pin(trusted_source(store))).await,
        run_case(
            "config_trusted_source_refusals",
            Box::pin(trusted_source_refusals(store)),
        )
        .await,
    ]
}

/// A typed config kind serves its item as the message's binary encoding, at the document's `seq`.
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
    ensure!(item.version == 1, "version {}, want the seq", item.version);
    let again = w
        .get(GetRequest {
            address: addr("", "rate", "default").into(),
            if_none_match: 1,
            ..GetRequest::default()
        })
        .await?
        .into_owned();
    ensure!(again.unchanged, "if_none_match at the seq is not unchanged");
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
    h.config.put("plan", "Plan", 2, &plan_payload(30))?;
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

/// What refuses a start: each fault of a document or an item, a missing document, and the host's config set check. The refusal names
/// the kind.
async fn start_refusals(store: &Client) -> anyhow::Result<()> {
    let other = Signer::new("not-pinned")?;
    type Spoil = Box<dyn Fn(&KitConfig) -> anyhow::Result<()>>;
    let cases: Vec<(&str, &str, Spoil)> = vec![
        (
            "a key that is not pinned",
            "Plan",
            Box::new(move |c| {
                c.source
                    .set("plan", other.sign("Plan", 1, &plan_payload(20))?);
                Ok(())
            }),
        ),
        (
            "a header that names another kind",
            "Plan",
            Box::new(|c| c.put("plan", "Rate", 1, &plan_payload(20))),
        ),
        (
            "a duplicate member",
            "Plan",
            Box::new(|c| {
                c.put(
                    "plan",
                    "Plan",
                    1,
                    br#"{"basic": {"a": 1}, "basic": {"a": 2}}"#,
                )
            }),
        ),
        (
            "an item that is not an object",
            "Plan",
            Box::new(|c| c.put("plan", "Plan", 1, br#"{"basic": 5}"#)),
        ),
        (
            "an id that is not an id",
            "Plan",
            Box::new(|c| c.put("plan", "Plan", 1, br#"{"a//b": {}}"#)),
        ),
        (
            "an unknown field",
            "Rate",
            Box::new(|c| {
                c.put(
                    "rate",
                    "Rate",
                    1,
                    br#"{"default": {"name": "std", "limit": 10, "window": "60s", "extra": 1}}"#,
                )
            }),
        ),
        (
            "a duration as a number",
            "Rate",
            Box::new(|c| {
                c.put(
                    "rate",
                    "Rate",
                    1,
                    br#"{"default": {"name": "std", "limit": 10, "window": 60}}"#,
                )
            }),
        ),
        (
            "a standard rule broken",
            "Rate",
            Box::new(|c| {
                c.put(
                    "rate",
                    "Rate",
                    1,
                    br#"{"default": {"name": "std", "limit": 0, "window": "60s"}}"#,
                )
            }),
        ),
        (
            "a CEL rule broken",
            "Rate",
            Box::new(|c| {
                c.put(
                    "rate",
                    "Rate",
                    1,
                    br#"{"default": {"name": "std", "limit": 1, "burst": 2, "window": "60s"}}"#,
                )
            }),
        ),
        (
            "a missing document",
            "Notice",
            Box::new(|c| {
                c.source.remove("notice");
                Ok(())
            }),
        ),
    ];
    for (what, kind, spoil) in cases {
        let c = KitConfig::new()?;
        spoil(&c)?;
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
    c.put("plan", "Plan", 1, br#"{"forbidden": {"name": "f"}}"#)?;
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
                .config(c.binding()?)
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

/// A reload is all or nothing: a bad document, an older `seq`, the same `seq` with another payload and the host's refusal each keep
/// the snapshot in force, and are heard; a newer valid set applies and is heard.
async fn reload(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let r = h.reloader()?;
    let w = h.rpc(Some(READER));
    let seats = |w| async move {
        let v = get(&w, addr("", "plan", "pro")).await?;
        let v = v.item.as_option().context("no item")?.value.clone();
        anyhow::Ok(String::from_utf8(v)?)
    };
    ensure!(
        matches!(r.reload().await, Reloaded::Unchanged),
        "a reload of the same documents changed something"
    );
    h.heard.take();
    let other = Signer::new("not-pinned")?;
    type Spoil<'a> = Box<dyn Fn() -> anyhow::Result<()> + 'a>;
    let spoils: Vec<(&str, Spoil<'_>)> = vec![
        (
            "a document of a key that is not pinned",
            Box::new(|| {
                h.config
                    .source
                    .set("plan", other.sign("Plan", 5, &plan_payload(99))?);
                Ok(())
            }),
        ),
        (
            "the same seq with another payload",
            Box::new(|| h.config.put("plan", "Plan", 1, &plan_payload(99))),
        ),
        (
            "a rule of an item broken",
            Box::new(|| {
                h.config.put("plan", "Plan", 5, &plan_payload(99))?;
                h.config.put(
                    "rate",
                    "Rate",
                    5,
                    br#"{"default": {"name": "", "limit": 10, "window": "60s"}}"#,
                )
            }),
        ),
        (
            "the host's check",
            Box::new(|| {
                h.config.put("rate", "Rate", 5, RATE_PAYLOAD)?;
                h.config
                    .put("plan", "Plan", 5, br#"{"forbidden": {"name": "f"}}"#)
            }),
        ),
    ];
    for (what, spoil) in spoils {
        spoil()?;
        ensure!(
            matches!(r.reload().await, Reloaded::Refused(_)),
            "{what}: the reload applied"
        );
        ensure!(
            seats(h.rpc(Some(READER))).await? == r#"{"name":"p","seats":20}"#,
            "{what}: the snapshot in force changed"
        );
        ensure!(
            h.heard
                .take()
                .iter()
                .any(|e| matches!(e, Event::ConfigRefused { .. })),
            "{what}: the refusal was not heard"
        );
    }
    // A newer valid set applies (the rate document is the one in force again); then an older seq is refused.
    h.config.put("rate", "Rate", 1, RATE_PAYLOAD)?;
    h.config.put("plan", "Plan", 6, &plan_payload(30))?;
    ensure!(
        matches!(r.reload().await, Reloaded::Applied(_)),
        "a newer valid set did not apply"
    );
    ensure!(
        seats(w).await? == r#"{"name":"p","seats":30}"#,
        "the new snapshot is not served"
    );
    ensure!(
        h.heard.take().iter().any(|e| matches!(
            e,
            Event::Loaded { documents } if documents.iter().any(|d| d.kind == "Plan" && d.seq == 6)
        )),
        "the applied reload was not heard with its seq"
    );
    h.config.put("plan", "Plan", 3, &plan_payload(40))?;
    match r.reload().await {
        Reloaded::Refused(e) => ensure!(
            e.kind.as_deref() == Some("Plan") && e.reason.contains("lower seq"),
            "refused for {e}"
        ),
        other => bail!("an older seq: {other:?}"),
    }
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
        "Plan",
        2,
        br#"{"pro": {"seats": 50, "name": "p"}, "basic": {"seats": 5, "name": "b"}}"#,
    )?;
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

/// `GetSignedConfig` gives the document as the source gave it, to a caller the rules allow; a kind that is not config is refused.
async fn signed_config(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let ask = |kind: &str| GetSignedConfigRequest {
        kind: kind.into(),
        ..GetSignedConfigRequest::default()
    };
    let got = h
        .rpc(Some(READER))
        .get_signed_config(ask("plan"))
        .await?
        .into_owned();
    ensure!(
        Some(got.document) == h.config.source.value("plan"),
        "the signed bytes changed"
    );
    refused(
        h.rpc(Some(READER)).get_signed_config(ask("setting")).await,
        ErrorCode::InvalidArgument,
        "address",
        "kind",
    )
    .context("a durable kind")?;
    refused(
        h.rpc(Some("stranger")).get_signed_config(ask("plan")).await,
        ErrorCode::PermissionDenied,
        "kit-rule",
        "",
    )
    .context("a caller the rules do not allow")
}

/// A caller the rules allow its own ids only (record 0031) lists and watches its own ids of a config kind, is refused another id, and
/// is refused the whole signed document.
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
    )?;
    refused(
        t.get_signed_config(GetSignedConfigRequest {
            kind: "plan".into(),
            ..GetSignedConfigRequest::default()
        })
        .await,
        ErrorCode::PermissionDenied,
        "rule",
        "kind",
    )
    .context("the whole document")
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

/// The offline check reads a directory laid out as the file driver reads it and says what a start would load, or the first fault.
async fn offline() -> anyhow::Result<()> {
    let c = KitConfig::new()?;
    let dir = std::env::temp_dir().join(format!("{}-offline", new_scope()));
    std::fs::create_dir_all(&dir)?;
    let run = || -> anyhow::Result<()> {
        for seg in ["plan", "rate", "notice"] {
            std::fs::write(
                dir.join(format!("{seg}.jws")),
                c.source.value(seg).context("a document")?,
            )?;
        }
        let publishers = [c.signer.publisher()?];
        let loaded = check_dir(
            "kit",
            &[declaration()],
            &publishers,
            &dir,
            Some(&KitConfigSet),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let kinds: Vec<_> = loaded.iter().map(|l| (l.kind.as_str(), l.seq)).collect();
        ensure!(
            kinds == [("Plan", 1), ("Rate", 1), ("Notice", 1)],
            "{kinds:?}"
        );
        std::fs::write(
            dir.join("rate.jws"),
            c.signer.sign(
                "Rate",
                1,
                br#"{"default": {"name": "", "limit": 1, "window": "1s"}}"#,
            )?,
        )?;
        match check_dir("kit", &[declaration()], &publishers, &dir, None) {
            Err(e) => ensure!(e.kind.as_deref() == Some("Rate"), "{e}"),
            Ok(_) => bail!("a broken item passed the offline check"),
        }
        Ok(())
    };
    let r = run();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// The SHA-384 of `bytes` in lower-case hex, as `sha384sum` shows it.
fn sha384_hex(bytes: &[u8]) -> String {
    atoom_signed::hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes).as_ref())
}

/// A host that trusts its source (record 0051): plain documents, no publishers, the same served forms; a reload keeps the last good
/// set, applies any other valid document at once (there is no `seq` floor, so an earlier one too), and says the digest of the bytes;
/// a signed document and `GetSignedConfig` are refused.
async fn trusted_source(store: &Client) -> anyhow::Result<()> {
    let h = Host::start_with(
        store,
        Setup {
            config: Some(KitConfig::plain()?),
            ..Setup::default()
        },
    )
    .await?;
    let r = h.reloader()?;
    let w = h.rpc(Some(READER));
    let value = |id: &'static str, kind: &'static str| {
        let w = h.rpc(Some(READER));
        async move {
            let got = get(&w, addr("", kind, id)).await?;
            let item = got.item.as_option().context("no item")?;
            anyhow::Ok((item.value.clone(), item.version))
        }
    };
    let (bytes, version) = value("default", "rate").await?;
    ensure!(bytes == RATE_BYTES, "the typed item changed: {bytes:?}");
    ensure!(version == 1, "version {version}, want the first revision");
    ensure!(
        value("basic", "plan").await?.0 == br#"{"name":"b","seats":5}"#,
        "the untyped item is not canonical JSON"
    );
    ensure!(
        value("default", "notice").await?.0 == NOTICE,
        "the opaque payload changed"
    );
    let seats = async || -> anyhow::Result<String> {
        Ok(String::from_utf8(value("pro", "plan").await?.0)?)
    };
    ensure!(
        matches!(r.reload().await, Reloaded::Unchanged),
        "a reload of the same documents changed something"
    );
    h.heard.take();

    // A different valid document applies, and its digest is the SHA-384 of its bytes.
    let thirty = plan_payload(30);
    h.config.put("plan", "Plan", 0, &thirty)?;
    ensure!(
        matches!(r.reload().await, Reloaded::Applied(_)),
        "a new valid document did not apply"
    );
    ensure!(
        seats().await? == r#"{"name":"p","seats":30}"#,
        "the new document is not served"
    );
    let want = sha384_hex(&thirty);
    ensure!(
        h.heard.take().iter().any(|e| matches!(
            e,
            Event::Loaded { documents } if documents.iter().any(|d| d.kind == "Plan" && d.sha384 == want)
        )),
        "the applied reload was not heard with the digest of the bytes"
    );
    ensure!(
        value("pro", "plan").await?.1 == 2,
        "the revision did not move with the document"
    );

    // No sequence floor: the document before replaces it.
    h.config.put("plan", "Plan", 0, &plan_payload(20))?;
    ensure!(
        matches!(r.reload().await, Reloaded::Applied(_)),
        "an earlier document was refused"
    );
    ensure!(
        seats().await? == r#"{"name":"p","seats":20}"#,
        "the earlier document is not served"
    );

    // A document that fails, and a signed one, keep the last good set, and are heard.
    h.heard.take();
    let signed = h.config.signer.sign("Plan", 9, &plan_payload(99))?;
    for (what, bad, rule) in [
        (
            "an item that is not an object",
            br#"{"basic": 5}"#.to_vec(),
            "not a JSON object",
        ),
        ("a signed document", signed, "not a plain document"),
    ] {
        h.config.source.set("plan", bad);
        match r.reload().await {
            Reloaded::Refused(e) => ensure!(
                e.kind.as_deref() == Some("Plan") && e.reason.contains(rule),
                "{what}: refused for {e}"
            ),
            other => bail!("{what}: {other:?}"),
        }
        ensure!(
            seats().await? == r#"{"name":"p","seats":20}"#,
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

    // There is no signature to give back.
    refused(
        w.get_signed_config(GetSignedConfigRequest {
            kind: "plan".into(),
            ..GetSignedConfigRequest::default()
        })
        .await,
        ErrorCode::FailedPrecondition,
        "unsigned",
        "kind",
    )
    .context("GetSignedConfig of a document trusted by its source")
}

/// What refuses a host that trusts its source: publishers pinned beside it, a cold start with no valid document, and a signed document
/// at the start; the offline check holds the same two rules.
async fn trusted_source_refusals(store: &Client) -> anyhow::Result<()> {
    // The mode and publishers together.
    let c = KitConfig::plain()?;
    let mixed =
        ConfigBinding::new(c.source.client(), vec![c.signer.publisher()?]).trust(Trust::Source);
    let r = Box::pin(start(
        Options::new(new_scope(), KitRules, identify)
            .declare(declaration())
            .durable(Binding::new(store.clone()).allow_lossy_for_durable())
            .temp(Binding::new(store.clone()))
            .config(mixed)
            .secrets(c.source.client()),
    ))
    .await;
    match r {
        Err(StartError::Config(e)) => {
            ensure!(e.reason.contains("not both"), "the mix is refused for {e}")
        }
        Err(e) => bail!("the mix: refused for another reason: {e}"),
        Ok(_) => bail!("the mix: started"),
    }

    // No valid document at the cold start.
    let signed = c.signer.sign("Plan", 1, &plan_payload(20))?;
    for (what, kind, doc, rule) in [
        (
            "a document that is not valid",
            "Plan",
            br#"{"basic": 5}"#.to_vec(),
            "not a JSON object",
        ),
        ("a signed document", "Plan", signed, "not a plain document"),
    ] {
        let c = KitConfig::plain()?;
        c.source.set("plan", doc);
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
                    text.contains(&format!("{kind:?}")) && text.contains(rule),
                    "{what}: refused for {text}"
                );
            }
            Ok(_) => bail!("{what}: started"),
        }
    }

    // The offline check reads plain files with no publishers, and refuses the mix.
    let c = KitConfig::plain()?;
    let dir = std::env::temp_dir().join(format!("{}-trusted", new_scope()));
    std::fs::create_dir_all(&dir)?;
    let run = || -> anyhow::Result<()> {
        for seg in ["plan", "rate", "notice"] {
            std::fs::write(
                dir.join(format!("{seg}.jws")),
                c.source.value(seg).context("a document")?,
            )?;
        }
        let loaded = check_dir_with_trust("kit", &[declaration()], Trust::Source, &[], &dir, None)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let kinds: Vec<_> = loaded.iter().map(|l| l.kind.as_str()).collect();
        ensure!(kinds == ["Plan", "Rate", "Notice"], "{kinds:?}");
        ensure!(
            loaded[0].sha384 == sha384_hex(&plan_payload(20)),
            "the offline digest is not the SHA-384 of the file"
        );
        let publishers = [c.signer.publisher()?];
        match check_dir_with_trust(
            "kit",
            &[declaration()],
            Trust::Source,
            &publishers,
            &dir,
            None,
        ) {
            Err(e) => ensure!(e.reason.contains("not both"), "{e}"),
            Ok(_) => bail!("the offline check accepted the mix"),
        }
        Ok(())
    };
    let r = run();
    let _ = std::fs::remove_dir_all(&dir);
    r
}
