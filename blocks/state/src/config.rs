//! Config (record 0028, "What moves"; record 0032, as record 0052 left it): the documents of the config kinds, read through the source
//! port as the plain payload each source serves, their items parsed under the strict profile and, for a kind that declares its Protobuf
//! message, parsed into the message and validated with its protovalidate rules; the snapshot of every config kind, swapped all or
//! nothing; the reload; and the offline check of a directory.
//!
//! A document is never signed (record 0052): trust in it is who may write its source and which workload may read it. There is no
//! publisher, no signature and no `seq` floor; a signed document (a JWS) is refused as not a plain document.
//!
//! A snapshot is immutable: a read takes the one in force and every item it serves comes from it, so a swap never shows half a set.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use atoom_socket::{Client, Transport};
use atoom_source::atoom::source::v1alpha1::{
    CapabilitiesRequest, ReadRequest, SourceServiceClient, SourceWatchRequest, Watch,
};
use atoom_strictjson::{Json, get, parse};
use aws_lc_rs::digest;
use connectrpc::error::ErrorCode;
use prost::Message as _;
use prost_reflect::{DeserializeOptions, DynamicMessage};
use tokio::sync::{Mutex, watch};

use crate::address;
use crate::atoom::state::v1alpha1::{Class, Declaration, PayloadForm};
use crate::hooks::{ConfigSet, Event, Events, Loaded, Snapshot};
use crate::registry::{DeclarationError, Kind, Registry};

/// The id of the one item of an opaque config kind.
pub const OPAQUE_ID: &str = "default";
/// How long one call to the config source may take.
const CALL: Duration = Duration::from_secs(10);
/// How often [`Reloader::run`] reads a POLL source that gives no `poll_after`, and a NOTIFY source while a watch cannot be opened.
const POLL_EVERY: Duration = Duration::from_secs(30);
/// The least time between two reloads by [`Reloader::run`].
const MIN_INTERVAL: Duration = Duration::from_secs(1);
/// The largest document the block reads: 3 MiB (records 0019 and 0052).
pub const MAX_DOCUMENT: usize = 3 << 20;

/// Bytes in lower-case hex: the digest of a document as `sha384sum` gives it.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 * bytes.len());
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// One item as the block serves it, and the canonical JSON a watch compares across documents (a message's map fields encode in no
/// fixed order, so its bytes are not compared).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Served {
    pub(crate) bytes: Vec<u8>,
    canon: Vec<u8>,
}

impl Served {
    /// Whether two items say the same.
    pub(crate) fn same(&self, other: &Served) -> bool {
        self.canon == other.canon
    }
}

/// One document and its items.
#[derive(Clone, Debug)]
pub(crate) struct Document {
    /// The revision this process counts: 1 at the start, plus 1 for each document of the kind that differs. It is not in the document.
    pub(crate) seq: u64,
    /// The SHA-384 of the bytes.
    pub(crate) digest: [u8; 48],
    /// The items, by id.
    pub(crate) items: BTreeMap<String, Served>,
}

/// The documents in force, by the segment of their kind.
#[derive(Clone, Debug, Default)]
pub(crate) struct Snap {
    pub(crate) docs: BTreeMap<String, Arc<Document>>,
}

impl Snap {
    /// What the host's [`ConfigSet`] hook sees: the served bytes of each item.
    fn for_hook(&self) -> Snapshot {
        Snapshot {
            kinds: self
                .docs
                .iter()
                .map(|(seg, d)| {
                    let items = d
                        .items
                        .iter()
                        .map(|(id, s)| (id.clone(), s.bytes.clone()))
                        .collect();
                    (seg.clone(), items)
                })
                .collect(),
        }
    }

    fn summary(&self, registry: &[Kind]) -> Vec<Loaded> {
        registry
            .iter()
            .filter_map(|k| {
                self.docs.get(&k.segment).map(|d| Loaded {
                    kind: k.name.clone(),
                    seq: d.seq,
                    sha384: hex(&d.digest),
                })
            })
            .collect()
    }
}

/// Why a document, or a set of them, was refused. It names the kind and the rule, never a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    /// The name of the kind at fault; None for the source or the set as a whole.
    pub kind: Option<String>,
    /// The rule that was broken.
    pub reason: String,
    /// The source did not answer: a reload is tried again later.
    pub unreachable: bool,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            Some(k) => write!(f, "config kind {k:?}: {}", self.reason),
            None => write!(f, "config: {}", self.reason),
        }
    }
}

impl std::error::Error for ConfigError {}

fn fault(kind: &Kind, reason: impl Into<String>) -> ConfigError {
    ConfigError {
        kind: Some(kind.name.clone()),
        reason: reason.into(),
        unreachable: false,
    }
}

/// The items of a payload of `kind` under the strict profile (record 0032): for the opaque form, one item `default` with the payload as
/// it is; for the items form, one JSON object (no duplicate member at any depth, at most 64 levels) of ids to JSON objects, each id an id
/// of the address, each item parsed into the kind's message when it declares one (an unknown field is refused) and validated with the
/// message's rules, and served as the message's bytes, or as its canonical JSON when the kind declares none.
fn items_of(
    scope: &str,
    kind: &Kind,
    payload: &[u8],
) -> Result<BTreeMap<String, Served>, ConfigError> {
    if kind.payload == PayloadForm::PAYLOAD_FORM_OPAQUE {
        let served = Served {
            bytes: payload.to_vec(),
            canon: payload.to_vec(),
        };
        return Ok(BTreeMap::from([(OPAQUE_ID.to_owned(), served)]));
    }
    // The strict reader refuses a duplicate member and a deep nesting, which serde_json would accept.
    if parse(payload).is_none() {
        return Err(fault(
            kind,
            "the payload is not one JSON object with no duplicate member",
        ));
    }
    let members: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(payload)
        .map_err(|_| fault(kind, "the payload is not one JSON object"))?;
    let mut out = BTreeMap::new();
    for (id, value) in members {
        if id.is_empty()
            || address::invalid_id_part(&id).is_some()
            || !address::within_limit(scope, "", &kind.segment, &id)
        {
            return Err(fault(kind, "an item's id is not an id of an address"));
        }
        if !value.is_object() {
            return Err(fault(kind, format!("item {id:?} is not a JSON object")));
        }
        // serde_json's map is ordered by name at every level, so this is the canonical JSON of the item.
        let canon = serde_json::to_vec(&value)
            .map_err(|_| fault(kind, format!("item {id:?} cannot be written")))?;
        let bytes = match &kind.typed {
            None => canon.clone(),
            Some(t) => {
                let message = DynamicMessage::deserialize_with_options(
                    t.descriptor.clone(),
                    value,
                    &DeserializeOptions::new(),
                )
                .map_err(|_| fault(kind, format!("item {id:?} is not the kind's message")))?;
                t.validator.validate(&message).map_err(|_| {
                    fault(
                        kind,
                        format!("item {id:?} breaks a protovalidate rule of its message"),
                    )
                })?;
                message.encode_to_vec()
            }
        };
        out.insert(id, Served { bytes, canon });
    }
    Ok(out)
}

/// How the documents of a config source were trusted under record 0051, kept for one minor release so that a host that moved to the
/// source mode builds unchanged: [`Trust::Source`] is the only mode, and it is what every binding does (record 0052).
#[deprecated(
    note = "configuration is never signed (record 0052): every binding reads the plain document; use ConfigBinding::new and config::check_dir. Removed in the next minor release."
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Trust {
    /// The configuration is trusted by its delivery path: each document is the plain payload. The one mode.
    Source,
}

/// The refusal of a signed document.
const NOT_PLAIN: &str =
    "not a plain document: it is a signed document (a JWS), and the block reads the payload itself";

/// Whether `bytes` are a JWS in the general serialisation: a payload string and a signatures list. An items payload holds objects only,
/// so it has neither.
fn looks_signed(bytes: &[u8]) -> bool {
    match parse(bytes) {
        Some(Json::Obj(m)) => {
            matches!(get(&m, "payload"), Some(Json::Str(_)))
                && matches!(get(&m, "signatures"), Some(Json::Arr(_)))
        }
        _ => false,
    }
}

/// One document of `kind` from the bytes a source gave: the bytes are the payload, its digest the SHA-384 of the bytes, and there is no
/// `seq` to hold, so a document with the digest in force is the same (Some(the document in force)) and any other valid one replaces it,
/// an earlier one included. The `seq` it carries is a revision this process counts (1 at the start, plus 1 for each document that
/// differs), so that an item's version, a conditional read and a page token still tell one document from the next.
fn document_of(
    scope: &str,
    kind: &Kind,
    bytes: &[u8],
    in_force: Option<&Arc<Document>>,
) -> Result<Arc<Document>, ConfigError> {
    if bytes.len() > MAX_DOCUMENT {
        return Err(fault(kind, "the document is larger than the bound"));
    }
    if looks_signed(bytes) {
        return Err(fault(kind, NOT_PLAIN));
    }
    let mut sum = [0u8; 48];
    sum.copy_from_slice(digest::digest(&digest::SHA384, bytes).as_ref());
    if let Some(d) = in_force.filter(|d| d.digest == sum) {
        return Ok(Arc::clone(d));
    }
    let items = items_of(scope, kind, bytes)?;
    Ok(Arc::new(Document {
        seq: in_force.map_or(0, |d| d.seq).saturating_add(1),
        digest: sum,
        items,
    }))
}

/// The config kinds of a registry, in its order.
fn config_kinds(registry: &Registry) -> Vec<Kind> {
    registry
        .kinds()
        .iter()
        .filter(|k| k.class == Class::CLASS_CONFIG)
        .cloned()
        .collect()
}

/// The config binding: where the documents are read from. Each document is the plain payload its source serves (record 0052); trust
/// in it is who may write the source and which workload may read it.
#[derive(Clone)]
pub struct ConfigBinding {
    pub(crate) source: Client,
}

impl ConfigBinding {
    /// A driver of the source port that serves the documents, each named by its kind's segment.
    #[must_use]
    pub fn new(source: Client) -> Self {
        Self { source }
    }

    /// The name of [`ConfigBinding::new`] under record 0051, kept for one minor release so that a host that moved to the source mode
    /// builds unchanged; it does exactly what `new` does.
    #[deprecated(
        note = "configuration is never signed (record 0052): use ConfigBinding::new. Removed in the next minor release."
    )]
    #[must_use]
    pub fn trusted_source(source: Client) -> Self {
        Self::new(source)
    }
}

/// What a reload did.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reloaded {
    /// A new snapshot is in force: every document of it.
    Applied(Vec<Loaded>),
    /// Every document is the one in force.
    Unchanged,
    /// The reload was refused; the snapshot in force stays.
    Refused(ConfigError),
}

/// The config of a block: the snapshot in force and how it is read again.
pub(crate) struct Config {
    scope: String,
    kinds: Vec<Kind>,
    source: SourceServiceClient<Transport>,
    check: Option<Arc<dyn ConfigSet>>,
    events: Option<Arc<dyn Events>>,
    current: watch::Sender<Arc<Snap>>,
    /// One reload at a time.
    busy: Mutex<()>,
}

impl Config {
    /// Loads every config kind of the registry, or refuses: the block never serves a config kind without its document.
    pub(crate) async fn start(
        scope: &str,
        registry: &Registry,
        binding: &ConfigBinding,
        check: Option<Arc<dyn ConfigSet>>,
        events: Option<Arc<dyn Events>>,
    ) -> Result<Self, ConfigError> {
        let c = Self {
            scope: scope.to_owned(),
            kinds: config_kinds(registry),
            source: SourceServiceClient::new(binding.source.transport(), binding.source.config()),
            check,
            events,
            current: watch::channel(Arc::new(Snap::default())).0,
            busy: Mutex::new(()),
        };
        let snap = c.load(None).await?;
        c.current.send_replace(Arc::new(snap));
        Ok(c)
    }

    /// Every document in force, as the events hook hears it.
    pub(crate) fn summary(&self) -> Vec<Loaded> {
        self.snapshot().summary(&self.kinds)
    }

    async fn emit(&self, event: Event) {
        if let Some(e) = &self.events {
            e.emit(event).await;
        }
    }

    /// The snapshot in force.
    pub(crate) fn snapshot(&self) -> Arc<Snap> {
        self.current.borrow().clone()
    }

    /// A receiver that sees every snapshot swapped in.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<Snap>> {
        self.current.subscribe()
    }

    async fn read(&self, kind: &Kind) -> Result<Vec<u8>, ConfigError> {
        let read = self.source.read(ReadRequest {
            name: kind.segment.clone(),
            ..ReadRequest::default()
        });
        match tokio::time::timeout(CALL, read).await {
            Ok(Ok(r)) => {
                let r = r.into_owned();
                if r.unchanged {
                    // Nothing was held to be unchanged: a source that says so is outside its contract.
                    return Err(ConfigError {
                        unreachable: true,
                        ..fault(
                            kind,
                            "the source answered unchanged to a read that held nothing",
                        )
                    });
                }
                Ok(r.data)
            }
            Ok(Err(e)) if e.code == ErrorCode::NotFound => {
                Err(fault(kind, "the source has no document of the kind"))
            }
            Ok(Err(e)) => Err(ConfigError {
                unreachable: true,
                ..fault(
                    kind,
                    format!("the source did not answer: {}", e.code.as_str()),
                )
            }),
            Err(_) => Err(ConfigError {
                unreachable: true,
                ..fault(kind, "the source did not answer in time")
            }),
        }
    }

    /// Reads and checks every document, then the set with the host's hook.
    async fn load(&self, in_force: Option<&Snap>) -> Result<Snap, ConfigError> {
        let mut snap = Snap::default();
        for kind in &self.kinds {
            let bytes = self.read(kind).await?;
            let held = in_force.and_then(|s| s.docs.get(&kind.segment));
            let doc = document_of(&self.scope, kind, &bytes, held)?;
            snap.docs.insert(kind.segment.clone(), doc);
        }
        if let Some(check) = &self.check {
            check.check(&snap.for_hook()).map_err(|rule| ConfigError {
                kind: None,
                reason: format!("the host's config set check refused: {rule}"),
                unreachable: false,
            })?;
        }
        Ok(snap)
    }

    /// Reads every document again and swaps the snapshot, all or nothing.
    pub(crate) async fn reload(&self) -> Reloaded {
        let _one = self.busy.lock().await;
        let in_force = self.snapshot();
        let outcome = match self.load(Some(&in_force)).await {
            Err(e) => Reloaded::Refused(e),
            Ok(snap) => {
                let same = snap.docs.len() == in_force.docs.len()
                    && snap
                        .docs
                        .iter()
                        .all(|(k, d)| in_force.docs.get(k).is_some_and(|h| Arc::ptr_eq(h, d)));
                if same {
                    Reloaded::Unchanged
                } else {
                    let documents = snap.summary(&self.kinds);
                    self.current.send_replace(Arc::new(snap));
                    Reloaded::Applied(documents)
                }
            }
        };
        match &outcome {
            Reloaded::Applied(documents) => {
                self.emit(Event::Loaded {
                    documents: documents.clone(),
                })
                .await;
            }
            Reloaded::Refused(e) => {
                self.emit(Event::ConfigRefused {
                    kind: e.kind.clone(),
                    reason: e.reason.clone(),
                })
                .await;
            }
            Reloaded::Unchanged => {}
        }
        outcome
    }

    async fn watch_capability(&self) -> Option<Watch> {
        let caps = tokio::time::timeout(
            CALL,
            self.source.capabilities(CapabilitiesRequest::default()),
        )
        .await
        .ok()?
        .ok()?
        .into_owned();
        Some(caps.watch.as_known().unwrap_or(Watch::POLL))
    }

    /// Follows the source: NOTIFY, a watch of each kind's name and a reload after each message; POLL, a reload every 30 seconds;
    /// NONE, nothing, and it returns at once. Two reloads are at least a second apart. Otherwise it runs until its future is dropped.
    pub(crate) async fn run(&self) {
        let watch = loop {
            if let Some(w) = self.watch_capability().await {
                break w;
            }
            tokio::time::sleep(POLL_EVERY).await;
        };
        match watch {
            Watch::NONE => {}
            Watch::NOTIFY => self.run_notify().await,
            _ => loop {
                tokio::time::sleep(POLL_EVERY).await;
                self.reload().await;
            },
        }
    }

    async fn run_notify(&self) {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
        let mut watchers = tokio::task::JoinSet::new();
        for kind in &self.kinds {
            let source = self.source.clone();
            let name = kind.segment.clone();
            let tx = tx.clone();
            watchers.spawn(async move {
                loop {
                    let opened = source
                        .watch(SourceWatchRequest {
                            name: name.clone(),
                            ..SourceWatchRequest::default()
                        })
                        .await;
                    if let Ok(mut stream) = opened {
                        // A change may have come while nobody watched.
                        let _ = tx.try_send(());
                        while let Ok(Some(_)) = stream.message().await {
                            let _ = tx.try_send(());
                        }
                    }
                    tokio::time::sleep(POLL_EVERY).await;
                    let _ = tx.try_send(());
                }
            });
        }
        drop(tx);
        while rx.recv().await.is_some() {
            tokio::time::sleep(MIN_INTERVAL).await;
            while rx.try_recv().is_ok() {}
            self.reload().await;
        }
    }
}

/// The handle of a block's config: a reload now, or a loop that follows the source. A clone shares the config.
#[derive(Clone)]
pub struct Reloader(pub(crate) Arc<Config>);

impl Reloader {
    /// Reads every document again and swaps the snapshot all or nothing: a document that fails, a signed document, and a refusal by the
    /// host's config set check keep the snapshot in force. There is no `seq` floor: any valid document that differs from the one in force
    /// is applied, an earlier one included. The events hook hears each applied and each refused reload.
    pub async fn reload(&self) -> Reloaded {
        self.0.reload().await
    }

    /// Follows the source until the future is dropped: a NOTIFY source is watched per kind, a POLL source is read every 30 seconds, and
    /// for a NONE source it returns at once.
    pub async fn run(&self) {
        self.0.run().await;
    }
}

/// The offline check of a directory (record 0028, "What moves"): every config kind of the declarations, read from `<dir>/<segment>.jws`
/// as the file driver lays it out (the file name stays; its bytes are the plain payload), its items read and checked as the block would,
/// and the whole set given to `check` when there is one. Nothing is served and no source is called. It answers what a start would load.
///
/// # Errors
///
/// A declaration the registry refuses, or the first document or rule that fails, as a [`ConfigError`].
pub fn check_dir(
    scope: &str,
    declarations: &[Declaration],
    dir: &Path,
    check: Option<&dyn ConfigSet>,
) -> Result<Vec<Loaded>, ConfigError> {
    let registry = Registry::merge(declarations).map_err(|e: DeclarationError| ConfigError {
        kind: e.kind.clone(),
        reason: e.to_string(),
        unreachable: false,
    })?;
    let kinds = config_kinds(&registry);
    let mut snap = Snap::default();
    for kind in &kinds {
        let path = dir.join(format!("{}.jws", kind.segment));
        let bytes = std::fs::read(&path)
            .map_err(|_| fault(kind, "the directory has no readable document of the kind"))?;
        let doc = document_of(scope, kind, &bytes, None)?;
        snap.docs.insert(kind.segment.clone(), doc);
    }
    if let Some(check) = check {
        check.check(&snap.for_hook()).map_err(|rule| ConfigError {
            kind: None,
            reason: format!("the host's config set check refused: {rule}"),
            unreachable: false,
        })?;
    }
    Ok(snap.summary(&kinds))
}

/// The name of [`check_dir`] under record 0051, kept for one minor release so that a host that moved to the source mode builds
/// unchanged: with [`Trust::Source`] and no publishers (the only values it can be given) it does exactly what `check_dir` does.
///
/// # Errors
///
/// As [`check_dir`].
#[deprecated(
    note = "configuration is never signed (record 0052): use config::check_dir(scope, declarations, dir, check). Removed in the next minor release."
)]
#[allow(deprecated)]
pub fn check_dir_with_trust(
    scope: &str,
    declarations: &[Declaration],
    trust: Trust,
    publishers: &[Infallible],
    dir: &Path,
    check: Option<&dyn ConfigSet>,
) -> Result<Vec<Loaded>, ConfigError> {
    // Trust has one value, and a slice of an empty type can hold nothing: there is nothing to check.
    let _ = (trust, publishers);
    check_dir(scope, declarations, dir, check)
}
