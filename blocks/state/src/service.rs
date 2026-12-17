//! `atoom.state.v1alpha1.StateService`: the generic checks and the host's rules on every call, then the store. Moved from sluis store@
//! (`service.rs`): what was sluis's (the rule matrix, the grant, the kinds' own exceptions, the audit facts) is the host's hooks here.
//! The caller is the one the host names from the transport; no request field says who it is, and a request names no scope.

use std::borrow::Cow;
use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use atoom_store::atoom::common::v1alpha1::IndexEntry as StoreIndexEntry;
use atoom_store::atoom::store::v1alpha1::__buffa::oneof::condition::Expect;
use atoom_store::atoom::store::v1alpha1::{
    AddRequest, Condition, Delete, DriverItem, Durability, Put, QueryRequest, TransactRequest,
    TransactResponse,
};
use buffa_types::google::protobuf::Timestamp;
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream,
};

use crate::address::{self, valid_part};
use crate::atoom::common::v1alpha1::IndexEntry;
use crate::atoom::state::v1alpha1::{
    Address, ChangeType, Class, Consistency, CountRequest, CountResponse, Declaration,
    DescribeRequest, DescribeResponse, GetRequest, GetResponse, GetSignedConfigRequest,
    GetSignedConfigResponse, Item, ListRequest, ListResponse, Scope, StateService, StateServiceExt,
    Treatment, Verb as WireVerb, WatchRequest, WatchResponse, WriteRequest, WriteResponse,
};
use crate::config::{Config, ConfigBinding, ConfigError, Reloader, Snap};
use crate::hooks::{Allow, Call, ConfigSet, Event, Events, Identify, Refusal, Rules, Values, Verb};
use crate::lease;
use crate::registry::{DeclarationError, Kind, Registry, duration_of};
use crate::secret::{SecretError, Secrets, secret_name};
use crate::store::{AddError, Binding, Declared, Store, StoreError};
use crate::watch::{self, LogWatch, Slots};

/// A write batch holds at most this many operations.
pub const BATCH_MAX: usize = 64;

/// The version byte of a seal envelope, and its shortest length: version (1), purpose code (1), generation (4), nonce (12), tag (16)
/// (blocks/seal, docs/seal-block.md "The envelope").
const ENVELOPE_VERSION: u8 = 0x01;
const ENVELOPE_MIN: usize = 34;

/// The version of a secret item: a secret does not change under a running instance (record 0032).
const SECRET_VERSION: u64 = 1;

/// How often a write that reads a lease makes its step again when the condition it took from its read fails (another writer got in).
const LEASE_ATTEMPTS: u32 = 3;

/// The default and the largest page of a `List` (the driver's page is at most 500).
const PAGE_DEFAULT: i32 = 100;
const PAGE_MAX: i32 = 500;
/// A page token is good for this long.
const PAGE_TOKEN_TTL: Duration = Duration::from_secs(300);
const PAGE_TOKEN_VERSION: u8 = 1;

/// The clock of the block. The default is `SystemTime::now`.
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// What a host gives the block at the start.
pub struct Options {
    scope: String,
    declarations: Vec<Declaration>,
    rules: Arc<dyn Rules>,
    identify: Identify,
    values: Option<Arc<dyn Values>>,
    config_set: Option<Arc<dyn ConfigSet>>,
    events: Option<Arc<dyn Events>>,
    durable: Option<Binding>,
    temp: Option<Binding>,
    config: Option<ConfigBinding>,
    secrets: Option<atoom_socket::Client>,
    clock: Clock,
    bookmark_every: Duration,
}

impl Options {
    /// The scope this instance serves (a part of an address: sluis passes its boundary), the host's rules, and how the host names the
    /// caller of a call from its context. The rules hook is required: there is no default allow.
    pub fn new(
        scope: impl Into<String>,
        rules: impl Rules,
        identify: impl Fn(&RequestContext) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            scope: scope.into(),
            declarations: Vec::new(),
            rules: Arc::new(rules),
            identify: Arc::new(identify),
            values: None,
            config_set: None,
            events: None,
            durable: None,
            temp: None,
            config: None,
            secrets: None,
            clock: Arc::new(SystemTime::now),
            bookmark_every: watch::BOOKMARK_EVERY,
        }
    }

    /// Adds a declaration of kinds. The block merges every declaration, in the order given.
    #[must_use]
    pub fn declare(mut self, declaration: Declaration) -> Self {
        self.declarations.push(declaration);
        self
    }

    /// Binds the durable class to a store driver. The driver must declare `strict` durability (record 0012), unless the binding says
    /// on purpose that a `lossy` one is accepted ([`Binding::allow_lossy_for_durable`]).
    #[must_use]
    pub fn durable(mut self, binding: Binding) -> Self {
        self.durable = Some(binding);
        self
    }

    /// Binds the temp class to a store driver, of any durability.
    #[must_use]
    pub fn temp(mut self, binding: Binding) -> Self {
        self.temp = Some(binding);
        self
    }

    /// Binds the config class: a source driver that serves each config kind's signed document by the kind's segment, and the keys the
    /// host pins (record 0032). Every config kind is loaded at the start.
    #[must_use]
    pub fn config(mut self, binding: ConfigBinding) -> Self {
        self.config = Some(binding);
        self
    }

    /// Binds the secret class: a source driver that serves each secret by its derived name, `<segment>--<id>` (record 0032).
    #[must_use]
    pub fn secrets(mut self, source: atoom_socket::Client) -> Self {
        self.secrets = Some(source);
        self
    }

    /// The host's check of durable and temp values.
    #[must_use]
    pub fn values(mut self, values: impl Values) -> Self {
        self.values = Some(Arc::new(values));
        self
    }

    /// The host's check of a whole config snapshot, asked before the first snapshot is served and before every swap.
    #[must_use]
    pub fn config_set(mut self, check: impl ConfigSet) -> Self {
        self.config_set = Some(Arc::new(check));
        self
    }

    /// The host's hearing of the start and of every refusal.
    #[must_use]
    pub fn events(mut self, events: impl Events) -> Self {
        self.events = Some(Arc::new(events));
        self
    }

    /// The clock of the block, for tests.
    #[must_use]
    pub fn clock(mut self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// The silence after which a watch stream says its resume point, and the interval at which a caught-up stream renews its claim.
    /// The default is 30 seconds ([`watch::BOOKMARK_EVERY`]); a test shortens it.
    #[must_use]
    pub fn bookmark_every(mut self, every: Duration) -> Self {
        self.bookmark_every = every;
        self
    }
}

/// Why the block did not start.
#[derive(Debug)]
pub enum StartError {
    /// The scope is not a part of an address.
    Scope,
    /// A declaration, or the merge of the declarations, is refused.
    Declaration(DeclarationError),
    /// A declared kind has no binding for its class.
    Unbound {
        /// The class: `durable`, `temp`, `config` or `secret`.
        class: &'static str,
        /// The first kind of that class.
        kind: String,
    },
    /// The durable binding declares a durability that is weaker than durable data needs, or none.
    Durability {
        /// The store as the driver names itself.
        store: String,
        /// What it declares: `lossy` or `none`.
        declared: &'static str,
    },
    /// A counter kind is bound to a store driver that does not serve counters (the store port's `Add`, `Capabilities.counter`;
    /// record 0041).
    Counter {
        /// The class of the binding that holds the kind: `durable` or `temp`.
        class: &'static str,
        /// The first counter kind of that binding.
        kind: String,
        /// The store as the driver names itself; empty for a driver that names none.
        store: String,
    },
    /// A watchable kind is bound to a store driver that keeps no change log (the store port's `TailLog`, `Capabilities.tail_log`): its
    /// writes could not be logged, nor its watches served.
    TailLog {
        /// The class of the binding that holds the kinds: `durable` or `temp`.
        class: &'static str,
        /// Every watchable kind of that binding.
        kinds: Vec<String>,
        /// The store as the driver names itself.
        store: String,
    },
    /// A store driver did not answer at the start.
    Store {
        /// The class of its binding.
        class: &'static str,
    },
    /// The config could not be loaded: a document is absent or refused, an item breaks its kind's rules, or the host's config set
    /// check refused the snapshot (record 0032).
    Config(ConfigError),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Scope => write!(f, "the scope is not a part of an address"),
            StartError::Declaration(e) => write!(f, "{e}"),
            StartError::Unbound { class, kind } => {
                write!(f, "the {class} kind {kind:?} has no binding for its class")
            }
            StartError::Durability { store, declared } => write!(
                f,
                "the durable class needs a strict store; the store {store:?} declares {declared}"
            ),
            StartError::Counter { class, kind, store } => write!(
                f,
                "the counter kind {kind:?} is kept by the {class} binding, whose store {store:?} does not serve counters"
            ),
            StartError::TailLog {
                class,
                kinds,
                store,
            } => write!(
                f,
                "the watchable kinds {kinds:?} are kept by the {class} binding, whose store {store:?} keeps no change log"
            ),
            StartError::Store { class } => {
                write!(f, "the store of the {class} class did not answer")
            }
            StartError::Config(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for StartError {}

/// The block, started: serve its [`router`](StateBlock::router).
pub struct StateBlock {
    scope: String,
    registry: Registry,
    rules: Arc<dyn Rules>,
    identify: Identify,
    values: Option<Arc<dyn Values>>,
    events: Option<Arc<dyn Events>>,
    durable: Option<Store>,
    temp: Option<Store>,
    config: Option<Arc<Config>>,
    secrets: Option<Secrets>,
    clock: Clock,
    /// The watches that are open, by caller (at most [`watch::MAX_WATCHES_PER_CALLER`] each).
    watches: Slots,
    bookmark_every: Duration,
}

/// The longest idempotency key of a `Count`, as the store port bounds it (record 0044).
const MAX_IDEMPOTENCY_KEY: usize = 64;

/// An idempotency key is empty (none) or 1 to 64 bytes of printable ASCII without a space: the store port's rule, which the block holds the
/// call to before it asks the store.
fn valid_idempotency_key(key: &str) -> bool {
    key.len() <= MAX_IDEMPOTENCY_KEY && key.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Checks the options, asks each store driver what it declares, and tells the events hook that the block started.
///
/// # Errors
///
/// A [`StartError`]: a scope that is not a part, a declaration that is refused, a kind with no binding for its class, a durable
/// binding that is not `strict`, a counter kind bound to a driver that does not serve counters, a watchable kind bound to a driver that
/// keeps no change log, a driver that does not answer, or config that does not load.
pub async fn start(o: Options) -> Result<StateBlock, StartError> {
    if !valid_part(&o.scope) {
        return Err(StartError::Scope);
    }
    let registry = Registry::merge(&o.declarations).map_err(StartError::Declaration)?;
    for (class, name, bound) in [
        (Class::CLASS_DURABLE, "durable", o.durable.is_some()),
        (Class::CLASS_TEMP, "temp", o.temp.is_some()),
        (Class::CLASS_CONFIG, "config", o.config.is_some()),
        (Class::CLASS_SECRET, "secret", o.secrets.is_some()),
    ] {
        // A counter kind is held by the binding its TTL names (record 0041).
        if let Some(k) = registry.kinds().iter().find(|k| k.store_class() == class)
            && !bound
        {
            return Err(StartError::Unbound {
                class: name,
                kind: k.name.clone(),
            });
        }
    }
    let mut names = (None, None);
    // What each store declares (durable, temp), for the kinds it holds.
    let mut declared: [Option<Declared>; 2] = [None, None];
    let durable = match &o.durable {
        Some(b) => {
            let mut s = Store::new(b, "durable");
            let d = s
                .declared()
                .await
                .map_err(|_| StartError::Store { class: "durable" })?;
            s.declare(&d);
            let ok = match d.durability {
                Durability::DURABILITY_STRICT => true,
                Durability::DURABILITY_LOSSY => b.lossy_allowed(),
                Durability::DURABILITY_UNSPECIFIED => false,
            };
            if !ok {
                return Err(StartError::Durability {
                    store: d.store,
                    declared: if d.durability == Durability::DURABILITY_LOSSY {
                        "lossy"
                    } else {
                        "none"
                    },
                });
            }
            names.0 = Some(d.store.clone());
            declared[0] = Some(d);
            Some(s)
        }
        None => None,
    };
    let temp = match &o.temp {
        Some(b) => {
            let mut s = Store::new(b, "temp");
            let d = s
                .declared()
                .await
                .map_err(|_| StartError::Store { class: "temp" })?;
            s.declare(&d);
            names.1 = Some(d.store.clone());
            declared[1] = Some(d);
            Some(s)
        }
        None => None,
    };
    // A counter kind needs a store that serves counters, each as one conditional write: the block never counts with a read and a
    // compare-and-set (records 0028 and 0041).
    for (i, class, name) in [
        (0, Class::CLASS_DURABLE, "durable"),
        (1, Class::CLASS_TEMP, "temp"),
    ] {
        if let Some(k) = registry
            .kinds()
            .iter()
            .find(|k| k.class == Class::CLASS_COUNTER && k.store_class() == class)
        {
            let d = declared[i].as_ref();
            if !d.is_some_and(|d| d.counter) {
                return Err(StartError::Counter {
                    class: name,
                    kind: k.name.clone(),
                    store: d.map(|d| d.store.clone()).unwrap_or_default(),
                });
            }
        }
    }
    // A write of a watchable kind is logged, and its watch tails the change log: a store that keeps no log would refuse the first such
    // write, so the block refuses the start instead, as the registry of a Go host refuses a binding that requires `tail_log`.
    for (i, class, name) in [
        (0, Class::CLASS_DURABLE, "durable"),
        (1, Class::CLASS_TEMP, "temp"),
    ] {
        let kinds: Vec<String> = registry
            .kinds()
            .iter()
            .filter(|k| k.watchable && k.store_class() == class)
            .map(|k| k.name.clone())
            .collect();
        let d = declared[i].as_ref();
        if !kinds.is_empty() && !d.is_some_and(|d| d.tail_log) {
            return Err(StartError::TailLog {
                class: name,
                kinds,
                store: d.map(|d| d.store.clone()).unwrap_or_default(),
            });
        }
    }
    // Every config kind is loaded now: the block never serves a config kind without its document.
    let config = match &o.config {
        Some(b)
            if registry
                .kinds()
                .iter()
                .any(|k| k.class == Class::CLASS_CONFIG) =>
        {
            Some(Arc::new(
                Box::pin(Config::start(
                    &o.scope,
                    &registry,
                    b,
                    o.config_set.clone(),
                    o.events.clone(),
                ))
                .await
                .map_err(StartError::Config)?,
            ))
        }
        _ => None,
    };
    let block = StateBlock {
        scope: o.scope,
        registry,
        rules: o.rules,
        identify: o.identify,
        values: o.values,
        events: o.events,
        durable,
        temp,
        config,
        secrets: o.secrets.as_ref().map(Secrets::new),
        clock: o.clock,
        watches: Slots::default(),
        bookmark_every: o.bookmark_every,
    };
    block
        .emit(Event::Started {
            scope: block.scope.clone(),
            declarations: o.declarations.iter().map(|d| d.name.clone()).collect(),
            durable: names.0,
            temp: names.1,
        })
        .await;
    if let Some(c) = &block.config {
        block
            .emit(Event::Loaded {
                documents: c.summary(),
            })
            .await;
    }
    Ok(block)
}

/// A refusal in the making: the Connect code, the reason and the path of the field at fault (never its value), and what the call
/// got as far as naming.
#[derive(Debug)]
struct Refuse {
    code: ErrorCode,
    reason: String,
    path: String,
    kind: Option<String>,
    verb: Option<Verb>,
    /// The operation of a batch a transaction refusal is about.
    op: Option<usize>,
}

fn refuse(code: ErrorCode, reason: &str, path: impl Into<String>) -> Refuse {
    Refuse {
        code,
        reason: reason.to_owned(),
        path: path.into(),
        kind: None,
        verb: None,
        op: None,
    }
}

fn engine_down() -> Refuse {
    refuse(ErrorCode::Unavailable, "engine", "")
}

impl From<StoreError> for Refuse {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::SequenceExpired => refuse(
                ErrorCode::FailedPrecondition,
                "resume_point_expired",
                "resume_point",
            ),
            StoreError::Aborted(_) | StoreError::Unavailable => engine_down(),
        }
    }
}

impl From<Refusal> for Refuse {
    fn from(h: Refusal) -> Self {
        Refuse {
            code: h.code,
            reason: h.reason,
            path: h.path,
            kind: None,
            verb: None,
            op: None,
        }
    }
}

type Res<T> = Result<T, Refuse>;

/// The address of a call, checked.
struct Target<'r> {
    kind: &'r Kind,
    /// The wire tenant: empty for none.
    tenant: String,
    id: String,
}

fn verb_of(v: WireVerb) -> Option<Verb> {
    match v {
        WireVerb::CREATE => Some(Verb::Create),
        WireVerb::UPDATE => Some(Verb::Update),
        WireVerb::DELETE => Some(Verb::Delete),
        WireVerb::APPLY => Some(Verb::Apply),
        WireVerb::VERB_UNSPECIFIED => None,
    }
}

pub(crate) fn to_timestamp(t: SystemTime) -> Timestamp {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    Timestamp {
        seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        nanos: i32::try_from(d.subsec_nanos()).unwrap_or(0),
        ..Timestamp::default()
    }
}

pub(crate) fn from_timestamp(t: &Timestamp) -> Option<SystemTime> {
    let secs = u64::try_from(t.seconds).ok()?;
    let nanos = u32::try_from(t.nanos).ok().filter(|n| *n < 1_000_000_000)?;
    UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
}

/// The TTL of an operation: the request's, else the kind's default; within the kind's maximum. None for a kind with no TTL. Err for a
/// TTL the kind does not allow.
fn ttl_of(kind: &Kind, given: Option<Duration>) -> Result<Option<Duration>, ()> {
    let max = if kind.ttl_max.is_zero() {
        kind.ttl_default
    } else {
        kind.ttl_max
    };
    // A counter kind with a TTL lives in the temp store, and takes a lifetime as a temp kind does (record 0041).
    let temp = kind.store_class() == Class::CLASS_TEMP;
    if max.is_zero() {
        return if given.is_some() || temp {
            Err(())
        } else {
            Ok(None)
        };
    }
    match given.unwrap_or(kind.ttl_default) {
        d if d.is_zero() && given.is_none() && !temp => Ok(None),
        d if d.is_zero() || d > max => Err(()),
        d => Ok(Some(d)),
    }
}

/// A driver item as the block returns it.
pub(crate) fn wire_item(address: Address, item: &DriverItem) -> Item {
    Item {
        address: address.into(),
        version: item.version,
        value: item.value.clone(),
        expires_at: item.expires_at.as_option().cloned().into(),
        indexes: item
            .indexes
            .iter()
            .map(|e| IndexEntry {
                name: e.name.clone(),
                value: e.value.clone(),
                ..IndexEntry::default()
            })
            .collect(),
        counter: item.counter,
        ..Item::default()
    }
}

/// The 16 bytes that bind a page token to its query and its caller: a SHA-384 of each part, length-prefixed, so two queries cannot
/// collide by moving a byte across a boundary.
fn query_binding(caller: &str, r: &ListRequest) -> [u8; 16] {
    let mut ctx = digest::Context::new(&digest::SHA384);
    for part in [
        caller.as_bytes(),
        r.kind.as_bytes(),
        r.tenant.as_bytes(),
        r.index.as_bytes(),
        &r.index_value,
    ] {
        ctx.update(&(part.len() as u64).to_be_bytes());
        ctx.update(part);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&ctx.finish().as_ref()[..16]);
    out
}

/// Whether `value` has the version and the size of a seal envelope. The purpose code is the seal block's host's, and a host that holds
/// a kind to one purpose checks it in its values hook. The block never opens the envelope.
fn envelope_ok(value: &[u8]) -> bool {
    value.len() >= ENVELOPE_MIN && value[0] == ENVELOPE_VERSION
}

impl StateBlock {
    /// The handler of the block: serve it on a socket ([`atoom_socket::serve`]) or call it in process ([`atoom_socket::in_process`]).
    #[must_use]
    pub fn router(self) -> Router {
        Arc::new(self).register(Router::new())
    }

    /// The registry in force.
    #[must_use]
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The handle that reloads the config (record 0032): None when the registry declares no config kind.
    #[must_use]
    pub fn config(&self) -> Option<Reloader> {
        self.config.as_ref().map(|c| Reloader(Arc::clone(c)))
    }

    /// The config snapshot in force; `start` refuses a config kind without its binding and documents.
    fn snapshot(&self) -> Res<Arc<Snap>> {
        self.config
            .as_ref()
            .map(|c| c.snapshot())
            .ok_or_else(engine_down)
    }

    async fn emit(&self, event: Event) {
        if let Some(e) = &self.events {
            e.emit(event).await;
        }
    }

    fn now(&self) -> SystemTime {
        (self.clock)()
    }

    /// The store of a storage class: the durable or the temp binding ([`Kind::store_class`] names a kind's).
    fn store(&self, class: Class) -> Res<&Store> {
        match class {
            Class::CLASS_DURABLE => self.durable.as_ref(),
            Class::CLASS_TEMP => self.temp.as_ref(),
            _ => None,
        }
        // `start` refuses a durable or temp kind without its binding.
        .ok_or_else(engine_down)
    }

    // ---- the checks that come before data ----

    /// The kind of a segment, and the tenant against the kind's scope.
    fn kind_and_tenant(&self, field: &str, segment: &str, tenant: &str) -> Res<&Kind> {
        let bad_kind = || {
            refuse(
                ErrorCode::InvalidArgument,
                "address",
                format!("{field}.kind"),
            )
        };
        if !valid_part(segment) {
            return Err(bad_kind());
        }
        let kind = self.registry.by_segment(segment).ok_or_else(bad_kind)?;
        let named = tenant != "-" && valid_part(tenant);
        let fits = match kind.scope {
            Scope::SCOPE_TENANT => named,
            // An either kind is written in a tenant or with none (record 0030): an empty tenant is the scope's `-` slot.
            Scope::SCOPE_EITHER => tenant.is_empty() || named,
            _ => tenant.is_empty(),
        };
        if !fits {
            let mut r = refuse(
                ErrorCode::InvalidArgument,
                "address",
                format!("{field}.tenant"),
            );
            r.kind = Some(kind.name.clone());
            return Err(r);
        }
        Ok(kind)
    }

    fn target(&self, field: &str, a: &Address) -> Res<Target<'_>> {
        let kind = self.kind_and_tenant(field, &a.kind, &a.tenant)?;
        let at = |path: String| {
            let mut r = refuse(ErrorCode::InvalidArgument, "address", path);
            r.kind = Some(kind.name.clone());
            r
        };
        if let Some(i) = address::invalid_id_part(&a.id) {
            return Err(at(format!("{field}.id[{i}]")));
        }
        if !address::within_limit(&self.scope, &a.tenant, &kind.segment, &a.id) {
            return Err(at(field.to_owned()));
        }
        Ok(Target {
            kind,
            tenant: a.tenant.clone(),
            id: a.id.clone(),
        })
    }

    /// The host's rules on one call or operation: what they allow, the call as asked or the caller's own ids only (record 0031).
    async fn authorise(&self, call: Call<'_>) -> Res<Allow> {
        self.rules.check(call).await.map_err(|h| {
            let mut r = Refuse::from(h);
            r.kind = call.kind.map(|k| k.name.clone());
            r.verb = Some(call.verb);
            r
        })
    }

    /// The item as a reader sees it, or None when it is not there: past the store's expiry, or, for a lease kind, past the lease's end
    /// (record 0042).
    fn seen<'a>(&self, kind: &Kind, item: &'a DriverItem) -> Option<Cow<'a, DriverItem>> {
        lease::seen(kind.is_lease(), item, self.now())
    }

    /// The address of a key the driver returned: it must be this scope's, under `prefix`.
    fn address_of(&self, key: &[u8], prefix: &[u8]) -> Res<Address> {
        if !key.starts_with(prefix) {
            return Err(engine_down());
        }
        watch::address_of(&self.scope, key).ok_or_else(engine_down)
    }

    /// The prefix of ids a listing or a watch is narrowed to: the caller's own, `<caller>/`, for a self-scoped kind and for a call the
    /// rules allowed to the caller's own ids only (record 0031). Empty otherwise.
    fn own_ids(kind: &Kind, caller: &str, allow: Allow) -> String {
        if kind.self_scoped || allow == Allow::OwnIds {
            format!("{caller}/")
        } else {
            String::new()
        }
    }

    /// Whether `id` is the caller's own: its first part is the caller's name.
    fn is_own(id: &str, caller: &str) -> bool {
        id.strip_prefix(caller).is_some_and(|r| r.starts_with('/'))
    }

    /// A call the rules allowed to the caller's own ids only names an id that is not one: `permission_denied`/`rule` at the id.
    fn own_id_check(allow: Allow, id: &str, caller: &str, path: String) -> Res<()> {
        if allow == Allow::OwnIds && !Self::is_own(id, caller) {
            return Err(refuse(ErrorCode::PermissionDenied, "rule", path));
        }
        Ok(())
    }

    // ---- Get ----

    async fn get_inner(&self, caller: &str, req: GetRequest) -> Res<GetResponse> {
        let addr = req.address.as_option().cloned().unwrap_or_default();
        let t = self.target("address", &addr)?;
        let allow = self
            .authorise(Call {
                caller,
                verb: Verb::Get,
                kind: Some(t.kind),
                tenant: &t.tenant,
                id: Some(&t.id),
                authorization: &[],
            })
            .await?;
        let blame = |mut r: Refuse| {
            r.kind = Some(t.kind.name.clone());
            r.verb = Some(Verb::Get);
            r
        };
        Self::own_id_check(allow, &t.id, caller, "address.id".to_owned()).map_err(blame)?;
        let item = match t.kind.class {
            Class::CLASS_DURABLE | Class::CLASS_TEMP | Class::CLASS_COUNTER => {
                let key = address::key(&self.scope, &t.tenant, &t.kind.segment, &t.id);
                let linearizable = req.consistency.as_known() != Some(Consistency::FOLLOWER);
                let found = self
                    .store(t.kind.store_class())
                    .map_err(blame)?
                    .get(key, linearizable)
                    .await
                    .map_err(|_| blame(engine_down()))?;
                match found.as_ref().and_then(|i| self.seen(t.kind, i)) {
                    Some(i) => i.into_owned(),
                    None => return Err(blame(refuse(ErrorCode::NotFound, "absent", "address"))),
                }
            }
            Class::CLASS_CONFIG => {
                let snap = self.snapshot().map_err(blame)?;
                let doc = snap
                    .docs
                    .get(&t.kind.segment)
                    .ok_or_else(|| blame(engine_down()))?;
                let served = doc
                    .items
                    .get(&t.id)
                    .ok_or_else(|| blame(refuse(ErrorCode::NotFound, "absent", "address")))?;
                DriverItem {
                    version: doc.seq,
                    value: served.bytes.clone(),
                    ..DriverItem::default()
                }
            }
            _ => {
                // A secret, by the name derived from its kind and id (record 0032).
                let name = secret_name(&t.kind.segment, &t.id).ok_or_else(|| {
                    blame(refuse(ErrorCode::InvalidArgument, "address", "address.id"))
                })?;
                let secrets = self.secrets.as_ref().ok_or_else(|| blame(engine_down()))?;
                let value = match secrets.read(&name).await {
                    Ok(v) => v,
                    Err(SecretError::Absent) => {
                        return Err(blame(refuse(ErrorCode::NotFound, "absent", "address")));
                    }
                    Err(SecretError::Down) => return Err(blame(engine_down())),
                };
                DriverItem {
                    version: SECRET_VERSION,
                    value: value.as_ref().clone(),
                    ..DriverItem::default()
                }
            }
        };
        if req.if_none_match != 0 && item.version == req.if_none_match {
            return Ok(GetResponse {
                unchanged: true,
                ..GetResponse::default()
            });
        }
        Ok(GetResponse {
            item: wire_item(addr, &item).into(),
            ..GetResponse::default()
        })
    }

    // ---- Write ----

    async fn write_inner(&self, caller: &str, req: WriteRequest) -> Res<WriteResponse> {
        let ops = &req.operations;
        if ops.is_empty() || ops.len() > BATCH_MAX {
            return Err(refuse(ErrorCode::InvalidArgument, "batch", "operations"));
        }

        // 1. The address and the verb of every operation, and the host's rules on each, before anything else.
        let mut planned = Vec::with_capacity(ops.len());
        let mut keys = HashSet::new();
        for (i, op) in ops.iter().enumerate() {
            let field = format!("operations[{i}].address");
            let addr = op.address.as_option().cloned().unwrap_or_default();
            let t = self.target(&field, &addr)?;
            let blame = |mut r: Refuse, verb: Option<Verb>| {
                r.kind = Some(t.kind.name.clone());
                r.verb = verb;
                r
            };
            let Some(verb) = op.verb.as_known().and_then(verb_of) else {
                return Err(blame(
                    refuse(
                        ErrorCode::InvalidArgument,
                        "batch",
                        format!("operations[{i}].verb"),
                    ),
                    None,
                ));
            };
            if !matches!(t.kind.class, Class::CLASS_DURABLE | Class::CLASS_TEMP) {
                // Config and secret kinds are read only.
                if t.kind.class != Class::CLASS_COUNTER {
                    return Err(blame(
                        refuse(ErrorCode::PermissionDenied, "rule", ""),
                        Some(verb),
                    ));
                }
                // A counter changes through Count only; a write removes it, and puts nothing (record 0041).
                if verb != Verb::Delete {
                    return Err(blame(
                        refuse(
                            ErrorCode::PermissionDenied,
                            "rule",
                            format!("operations[{i}].verb"),
                        ),
                        Some(verb),
                    ));
                }
            }
            let allow = self
                .authorise(Call {
                    caller,
                    verb,
                    kind: Some(t.kind),
                    tenant: &t.tenant,
                    id: Some(&t.id),
                    authorization: &req.authorization,
                })
                .await?;
            Self::own_id_check(allow, &t.id, caller, format!("{field}.id"))
                .map_err(|r| blame(r, Some(verb)))?;
            let key = address::key(&self.scope, &t.tenant, &t.kind.segment, &t.id);
            if !keys.insert(key.clone()) {
                return Err(blame(
                    refuse(ErrorCode::InvalidArgument, "batch", field),
                    Some(verb),
                ));
            }
            planned.push((i, op, t, verb, key, addr));
        }
        // One store takes the whole batch: all or none holds inside one store only.
        let class = planned[0].2.kind.store_class();
        if let Some((i, _, t, verb, _, _)) =
            planned.iter().find(|p| p.2.kind.store_class() != class)
        {
            let mut r = refuse(
                ErrorCode::InvalidArgument,
                "batch",
                format!("operations[{i}].address"),
            );
            r.kind = Some(t.kind.name.clone());
            r.verb = Some(*verb);
            return Err(r);
        }

        // 2. The shape of each write, and the store's transaction. A lease kind (record 0042) reads its address first: a create over a
        // lease that has ended is a write at the version the item still has, and a delete ends the lease and keeps the item. A condition
        // that the block took from that read and that fails means another writer got in between, and the step is made again.
        let mut attempt = 0;
        let (done, put_ops) = loop {
            let now = self.now();
            let mut conditions = Vec::new();
            let mut condition_ops = Vec::new(); // the operation each condition belongs to
            let mut from_read = HashSet::new(); // the operations whose condition the block took from its read of a lease
            let (mut puts, mut deletes) = (Vec::new(), Vec::new());
            let mut put_ops = Vec::new(); // (key, address, expiry shown to the writer, whether a lease)
            for (i, op, t, verb, key, addr) in &planned {
                let blame = |mut r: Refuse| {
                    r.kind = Some(t.kind.name.clone());
                    r.verb = Some(*verb);
                    r
                };
                let version_gone = || {
                    blame(refuse(
                        ErrorCode::Aborted,
                        "version",
                        format!("operations[{i}].if_version"),
                    ))
                };
                let lease = if t.kind.is_lease()
                    && matches!(verb, Verb::Create | Verb::Update | Verb::Delete)
                {
                    let found = self
                        .store(class)?
                        .get(key.clone(), true)
                        .await
                        .map_err(|_| blame(engine_down()))?;
                    Some(lease::state(found.as_ref(), now))
                } else {
                    None
                };
                let expect = match (verb, lease) {
                    (Verb::Create, Some(lease::State::Live(_))) => {
                        return Err(blame(refuse(
                            ErrorCode::AlreadyExists,
                            "taken",
                            format!("operations[{i}].address"),
                        )));
                    }
                    (Verb::Create, Some(lease::State::Ended(v))) => {
                        from_read.insert(*i);
                        Some(Expect::Version(v))
                    }
                    (Verb::Create, Some(lease::State::Free)) => {
                        from_read.insert(*i);
                        Some(Expect::Absent(true))
                    }
                    (Verb::Create, None) => Some(Expect::Absent(true)),
                    (Verb::Update, _) if op.if_version == 0 => return Err(version_gone()),
                    (Verb::Update, Some(lease::State::Free | lease::State::Ended(_))) => {
                        return Err(version_gone());
                    }
                    (Verb::Update, _) => Some(Expect::Version(op.if_version)),
                    (Verb::Delete, Some(lease::State::Live(v))) => {
                        if op.if_version == 0 {
                            from_read.insert(*i);
                        } else if op.if_version != v {
                            return Err(version_gone());
                        }
                        Some(Expect::Version(v))
                    }
                    // A lease that has ended or is not there: a delete of it removes nothing, and at a version it is not at it is
                    // refused, as the store port does for an item that is gone.
                    (Verb::Delete, Some(_)) if op.if_version != 0 => return Err(version_gone()),
                    (Verb::Delete, Some(_)) => continue,
                    (Verb::Delete, None) if op.if_version != 0 => {
                        Some(Expect::Version(op.if_version))
                    }
                    _ => None,
                };
                if let Some(expect) = expect {
                    conditions.push(Condition {
                        key: key.clone(),
                        expect: Some(expect),
                        ..Condition::default()
                    });
                    condition_ops.push(*i);
                }
                if *verb == Verb::Delete {
                    if lease.is_some() {
                        // The lease ends now and the item stays for `lease_hold`: the version only grows (record 0042).
                        let keep = now
                            .checked_add(t.kind.lease_hold)
                            .ok_or_else(|| blame(engine_down()))?;
                        puts.push(Put {
                            key: key.clone(),
                            value: lease::frame(now, &[]),
                            expires_at: Some(to_timestamp(keep)).into(),
                            log: t.kind.watchable,
                            ..Put::default()
                        });
                    } else {
                        deletes.push(Delete {
                            key: key.clone(),
                            log: t.kind.watchable,
                            ..Delete::default()
                        });
                    }
                    continue;
                }

                // The TTL: the block computes the expiry itself.
                let bad_ttl = || {
                    blame(refuse(
                        ErrorCode::InvalidArgument,
                        "ttl",
                        format!("operations[{i}].ttl"),
                    ))
                };
                let given = op
                    .ttl
                    .as_option()
                    .map(|d| duration_of(d).ok_or_else(bad_ttl))
                    .transpose()?;
                let ttl = ttl_of(t.kind, given).map_err(|()| bad_ttl())?;
                let expires = ttl.and_then(|d| now.checked_add(d));

                let mut indexes = Vec::with_capacity(op.indexes.len());
                for (j, ix) in op.indexes.iter().enumerate() {
                    if !t.kind.indexes.contains(&ix.name) {
                        return Err(blame(refuse(
                            ErrorCode::InvalidArgument,
                            "index",
                            format!("operations[{i}].indexes[{j}]"),
                        )));
                    }
                    indexes.push(StoreIndexEntry {
                        name: ix.name.clone(),
                        value: ix.value.clone(),
                        ..StoreIndexEntry::default()
                    });
                }

                let schema = || {
                    blame(refuse(
                        ErrorCode::InvalidArgument,
                        "schema",
                        format!("operations[{i}].value"),
                    ))
                };
                // A sealed kind carries a seal envelope, which the block never opens.
                if t.kind.treatment == Treatment::TREATMENT_SEALED && !envelope_ok(&op.value) {
                    return Err(schema());
                }
                if let Some(v) = &self.values
                    && !v.check(t.kind, &t.tenant, &t.id, &op.value)
                {
                    return Err(schema());
                }

                // A lease item keeps the lease's end in its value, and the store's expiry is `lease_hold` later (record 0042).
                let (value, keep) = if t.kind.is_lease() {
                    let ends = expires.ok_or_else(bad_ttl)?;
                    let keep = ends.checked_add(t.kind.lease_hold).ok_or_else(bad_ttl)?;
                    (lease::frame(ends, &op.value), Some(keep))
                } else {
                    (op.value.clone(), expires)
                };
                puts.push(Put {
                    key: key.clone(),
                    value,
                    expires_at: keep.map(to_timestamp).into(),
                    indexes,
                    log: t.kind.watchable,
                    ..Put::default()
                });
                put_ops.push((key.clone(), addr.clone(), expires, t.kind.is_lease()));
            }

            let tx = TransactRequest {
                conditions,
                puts,
                deletes,
                ..TransactRequest::default()
            };
            // Every operation was the delete of a lease that is not there: nothing to write.
            if tx.conditions.is_empty() && tx.puts.is_empty() && tx.deletes.is_empty() {
                return Ok(WriteResponse::default());
            }
            let verbs: Vec<Verb> = planned.iter().map(|p| p.3).collect();
            match self.transact(class, tx, &condition_ops, &verbs).await {
                Ok(done) => break (done, put_ops),
                Err(r)
                    if attempt < LEASE_ATTEMPTS && r.op.is_some_and(|o| from_read.contains(&o)) =>
                {
                    attempt += 1;
                }
                Err(mut r) => {
                    if let Some(p) = planned.iter().find(|p| Some(p.0) == r.op) {
                        r.kind = Some(p.2.kind.name.clone());
                        r.verb = Some(p.3);
                    }
                    return Err(r);
                }
            }
        };

        let mut items = Vec::with_capacity(put_ops.len());
        for (key, address, expires, lease) in put_ops {
            let written = done
                .items
                .iter()
                .find(|i| i.key == key)
                .ok_or_else(engine_down)?;
            let mut item = if lease {
                wire_item(address, &lease::shown(written))
            } else {
                wire_item(address, written)
            };
            if item.expires_at.as_option().is_none() {
                item.expires_at = expires.map(to_timestamp).into();
            }
            items.push(item);
        }
        Ok(WriteResponse {
            items,
            ..WriteResponse::default()
        })
    }

    /// Runs the transaction. A failed condition is `already_exists`/`taken` for a create and `aborted`/`version` for the rest.
    ///
    /// There is no retry over an expired item here. The store port settles it in the driver: an item past its expiry does not exist for a
    /// condition, so a `CREATE` over one holds and a version is not given back, and an `UPDATE` at its old version is `aborted`. A lease
    /// kind is judged by its own end before the store is asked (record 0042).
    async fn transact(
        &self,
        class: Class,
        tx: TransactRequest,
        condition_ops: &[usize],
        verbs: &[Verb],
    ) -> Res<TransactResponse> {
        let conditions = tx.conditions.len();
        match self.store(class)?.transact(tx).await {
            Ok(r) => Ok(r),
            Err(StoreError::Unavailable | StoreError::SequenceExpired) => Err(engine_down()),
            Err(StoreError::Aborted(idx)) => {
                // Without the index, the first condition is the best answer the driver left.
                let c = idx.unwrap_or(0).min(conditions.saturating_sub(1));
                let op = condition_ops.get(c).copied().unwrap_or(0);
                let mut r = if verbs.get(op).copied() == Some(Verb::Create) {
                    refuse(
                        ErrorCode::AlreadyExists,
                        "taken",
                        format!("operations[{op}].address"),
                    )
                } else {
                    refuse(
                        ErrorCode::Aborted,
                        "version",
                        format!("operations[{op}].if_version"),
                    )
                };
                r.op = Some(op);
                Err(r)
            }
        }
    }

    // ---- List ----

    /// An opaque page token, bound to the query and the caller, with an expiry.
    fn seal_token(&self, binding: [u8; 16], inner: &[u8]) -> String {
        let expires = self
            .now()
            .checked_add(PAGE_TOKEN_TTL)
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        let mut raw = vec![PAGE_TOKEN_VERSION];
        raw.extend_from_slice(&expires.to_be_bytes());
        raw.extend_from_slice(&binding);
        raw.extend_from_slice(inner);
        URL_SAFE_NO_PAD.encode(raw)
    }

    fn open_token(&self, binding: [u8; 16], token: &str) -> Res<Vec<u8>> {
        let bad = || refuse(ErrorCode::InvalidArgument, "schema", "page_token");
        if token.is_empty() {
            return Ok(Vec::new());
        }
        let raw = URL_SAFE_NO_PAD.decode(token).map_err(|_| bad())?;
        if raw.len() < 25 || raw[0] != PAGE_TOKEN_VERSION {
            return Err(bad());
        }
        let expires = u64::from_be_bytes(raw[1..9].try_into().map_err(|_| bad())?);
        let now = self
            .now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if expires <= now || raw[9..25] != binding {
            return Err(bad());
        }
        Ok(raw[25..].to_vec())
    }

    async fn list_inner(&self, caller: &str, req: ListRequest) -> Res<ListResponse> {
        let kind = self.kind_and_tenant("kind", &req.kind, &req.tenant)?;
        let blame = |mut r: Refuse| {
            r.kind = Some(kind.name.clone());
            r.verb = Some(Verb::List);
            r
        };
        // A secret source cannot be enumerated: a fact of the kind, judged before the rules.
        if kind.class == Class::CLASS_SECRET {
            return Err(blame(refuse(ErrorCode::InvalidArgument, "address", "kind")));
        }
        let allow = self
            .authorise(Call {
                caller,
                verb: Verb::List,
                kind: Some(kind),
                tenant: &req.tenant,
                id: None,
                authorization: &[],
            })
            .await?;
        if req.page_size < 0 {
            return Err(blame(refuse(
                ErrorCode::InvalidArgument,
                "schema",
                "page_size",
            )));
        }
        // A List left unset keeps the read it always had (the leader's, unconfirmed); only LINEARIZABLE asks for more, and a value
        // this build does not know is refused, not read as the weak one.
        let linearizable = match req.consistency.as_known() {
            Some(Consistency::LINEARIZABLE) => true,
            Some(_) => false,
            None => {
                return Err(blame(refuse(
                    ErrorCode::InvalidArgument,
                    "schema",
                    "consistency",
                )));
            }
        };
        let page_size = if req.page_size == 0 {
            PAGE_DEFAULT
        } else {
            req.page_size.min(PAGE_MAX)
        };
        if !req.index.is_empty() && !kind.indexes.contains(&req.index) {
            return Err(blame(refuse(ErrorCode::InvalidArgument, "index", "index")));
        }
        // A self-scoped kind, and a listing the rules allowed to the caller's own ids only, list those ids only.
        let id_prefix = Self::own_ids(kind, caller, allow);
        if !id_prefix.is_empty() && !req.index.is_empty() {
            // An index cannot be narrowed to a prefix of ids.
            return Err(blame(refuse(ErrorCode::PermissionDenied, "rule", "index")));
        }
        let binding = query_binding(caller, &req);
        let inner = self.open_token(binding, &req.page_token).map_err(blame)?;

        match kind.class {
            Class::CLASS_DURABLE | Class::CLASS_TEMP | Class::CLASS_COUNTER => {
                let prefix = address::prefix(&self.scope, &req.tenant, &kind.segment, &id_prefix);
                // The first page's position is the one of the listing: it travels in the token, so that every page names the same
                // resume point and a watch from it misses nothing the listing shows. The position is the pair of the epoch of the log
                // and the sequence, read together.
                let (position, driver_token) = if inner.is_empty() {
                    (None, Vec::new())
                } else {
                    let bad = || blame(refuse(ErrorCode::InvalidArgument, "schema", "page_token"));
                    let (p, rest) = inner.split_at_checked(16).ok_or_else(bad)?;
                    let (epoch, head) = p.split_at(8);
                    let epoch = u64::from_be_bytes(epoch.try_into().map_err(|_| bad())?);
                    let head = u64::from_be_bytes(head.try_into().map_err(|_| bad())?);
                    (Some((epoch, head)), rest.to_vec())
                };
                let q = QueryRequest {
                    prefix: prefix.clone(),
                    index: req.index.clone(),
                    index_value: req.index_value.clone(),
                    page_size,
                    page_token: driver_token,
                    linearizable,
                    ..QueryRequest::default()
                };
                let resp = self
                    .store(kind.store_class())
                    .map_err(blame)?
                    .query(q)
                    .await
                    .map_err(|e| blame(e.into()))?;
                let mut items = Vec::with_capacity(resp.items.len());
                for it in &resp.items {
                    let a = self.address_of(&it.key, &prefix).map_err(blame)?;
                    // A short page is not the last: a lease that has ended is skipped, and the token goes on.
                    if let Some(it) = self.seen(kind, it) {
                        items.push(wire_item(a, &it));
                    }
                }
                // A kind that is not watchable has no change log, and so no resume point and no epoch.
                let (head, epoch) = if kind.watchable {
                    let (epoch, head) = position.unwrap_or((resp.log_epoch, resp.log_head));
                    // A log with no epoch is a driver out of its contract: a position without one could be mistaken for the same
                    // number in another log, so the block names none and fails closed.
                    if epoch == 0 {
                        return Err(blame(engine_down()));
                    }
                    (head, epoch)
                } else {
                    (0, 0)
                };
                let next = if resp.next_page_token.is_empty() {
                    String::new()
                } else {
                    let mut inner = epoch.to_be_bytes().to_vec();
                    inner.extend_from_slice(&head.to_be_bytes());
                    inner.extend_from_slice(&resp.next_page_token);
                    self.seal_token(binding, &inner)
                };
                Ok(ListResponse {
                    items,
                    next_page_token: next,
                    resume_point: head,
                    log_epoch: epoch,
                    ..ListResponse::default()
                })
            }
            _ => {
                // A config kind: one document's items, by id, with the page token bound to its seq (record 0032).
                let snap = self.snapshot().map_err(blame)?;
                let doc = snap
                    .docs
                    .get(&kind.segment)
                    .ok_or_else(|| blame(engine_down()))?;
                let bad = || blame(refuse(ErrorCode::InvalidArgument, "schema", "page_token"));
                let after = if inner.is_empty() {
                    None
                } else {
                    let (seq, last) = inner.split_at_checked(8).ok_or_else(bad)?;
                    let seq = u64::from_be_bytes(seq.try_into().map_err(|_| bad())?);
                    if seq != doc.seq {
                        // Another document is in force: the caller lists again.
                        return Err(bad());
                    }
                    Some(String::from_utf8(last.to_vec()).map_err(|_| bad())?)
                };
                let page = usize::try_from(page_size).unwrap_or(usize::MAX);
                let mut rest = doc
                    .items
                    .iter()
                    .filter(|(id, _)| after.as_ref().is_none_or(|a| id.as_str() > a.as_str()))
                    .filter(|(id, _)| id.starts_with(&id_prefix));
                let items: Vec<Item> = rest
                    .by_ref()
                    .take(page)
                    .map(|(id, served)| Item {
                        address: Address {
                            kind: kind.segment.clone(),
                            id: id.clone(),
                            ..Address::default()
                        }
                        .into(),
                        version: doc.seq,
                        value: served.bytes.clone(),
                        ..Item::default()
                    })
                    .collect();
                let next = match (rest.next(), items.last()) {
                    (Some(_), Some(last)) => {
                        let mut inner = doc.seq.to_be_bytes().to_vec();
                        let id = last.address.as_option().map_or("", |a| a.id.as_str());
                        inner.extend_from_slice(id.as_bytes());
                        self.seal_token(binding, &inner)
                    }
                    _ => String::new(),
                };
                Ok(ListResponse {
                    items,
                    next_page_token: next,
                    ..ListResponse::default()
                })
            }
        }
    }

    // ---- Watch ----

    /// Opens a watch: the checks of a read, then the stream (`watch.rs`).
    async fn watch_open(
        &self,
        caller: &str,
        req: WatchRequest,
    ) -> Res<ServiceStream<WatchResponse>> {
        let kind = self.kind_and_tenant("kind", &req.kind, &req.tenant)?;
        let blame = |mut r: Refuse| {
            r.kind = Some(kind.name.clone());
            r.verb = Some(Verb::Watch);
            r
        };
        // A write logs only for a watchable kind, so any other kind of a store has no log to follow: a stream over it would say it
        // is caught up at once and then deliver nothing, whatever a rule allows. Like the address, this is a fact of the kind and is
        // judged before the rules.
        // A secret kind is never watchable (the registry says so), and a config kind is watched when it declares it.
        if !kind.watchable {
            return Err(blame(refuse(ErrorCode::InvalidArgument, "address", "kind")));
        }
        let allow = self
            .authorise(Call {
                caller,
                verb: Verb::Watch,
                kind: Some(kind),
                tenant: &req.tenant,
                id: None,
                authorization: &[],
            })
            .await?;
        // A self-scoped kind, and a watch the rules allowed to the caller's own ids only, watch those ids only, as a listing does.
        let id_prefix = Self::own_ids(kind, caller, allow);
        if kind.class == Class::CLASS_CONFIG {
            let config = self.config.as_ref().ok_or_else(|| blame(engine_down()))?;
            let slot = self
                .watches
                .take(caller)
                .ok_or_else(|| blame(refuse(ErrorCode::ResourceExhausted, "watch_limit", "")))?;
            return Ok(config_watch(
                config.subscribe(),
                kind.segment.clone(),
                id_prefix,
                slot,
            ));
        }
        let slot = self
            .watches
            .take(caller)
            .ok_or_else(|| blame(refuse(ErrorCode::ResourceExhausted, "watch_limit", "")))?;
        let store = self.store(kind.store_class()).map_err(blame)?.clone();
        let prefix = address::prefix(&self.scope, &req.tenant, &kind.segment, &id_prefix);
        // The head of the log and its epoch, read linearizably when the stream opens: a weaker read can lag a write that was
        // acknowledged before the call, and the stream says "caught up" up to this head (`watch.rs`), so a head that lagged would let
        // it say so early. A store that cannot read at that level refuses (`unavailable`) and never answers a weaker one.
        let (head, epoch) = watch::read_head(&store, &prefix)
            .await
            .map_err(|e| blame(e.into()))?;
        // A log with no epoch is a driver out of its contract (see the listing): fail closed.
        if epoch == 0 {
            return Err(blame(engine_down()));
        }
        // From 0 is from now: the stream starts at the head. Otherwise the point is the pair the watcher saved. One with no epoch was
        // made up or saved before epochs existed; one with another epoch belongs to another log (a restore or a reset made the log
        // again, and its sequence numbers begin again); one past the head was never reached by this log. None of them names a position
        // in this log, so all are refused as a point the log does not hold, and the watcher lists again. The driver compares the epoch
        // with its own and says the same.
        let start = if req.resume_point == 0 {
            head
        } else if req.log_epoch != epoch || req.resume_point > head {
            return Err(blame(StoreError::SequenceExpired.into()));
        } else {
            req.resume_point
        };
        // A resume point the log does not hold is refused: at once when the driver says it on the call, and otherwise as the first
        // thing the driver's stream says, which ends this stream with the refusal (heard like any other).
        let rows = store
            .tail_log(start, epoch)
            .await
            .map_err(|e| blame(e.into()))?;
        let w = LogWatch::new(
            store,
            self.scope.clone(),
            prefix,
            Arc::clone(&self.clock),
            self.bookmark_every,
            rows,
            start,
            head,
            epoch,
            // A watch from 0 was given no point, so there is nothing it could say it had delivered up to.
            req.resume_point != 0,
            slot,
        )
        .lease(kind.is_lease());
        let events = self.events.clone();
        let caller = caller.to_owned();
        let kind_name = kind.name.clone();
        Ok(Box::pin(futures::stream::unfold(Some(w), move |state| {
            let events = events.clone();
            let caller = caller.clone();
            let kind_name = kind_name.clone();
            async move {
                let mut w = state?;
                match w.next().await {
                    Ok(m) => Some((Ok(m), Some(w))),
                    Err(end) => {
                        // A stream that ends in an error is a refusal like any other: heard, once.
                        let mut r = match end {
                            watch::Ended::Expired => StoreError::SequenceExpired.into(),
                            watch::Ended::Engine => engine_down(),
                        };
                        r.kind = Some(kind_name);
                        r.verb = Some(Verb::Watch);
                        Some((Err(fail_with(events.as_deref(), &caller, r).await), None))
                    }
                }
            }
        })))
    }

    // ---- Count ----

    /// Adds to the counter of an item of a counter kind (record 0041): the address, the rules hook with the request's authorization,
    /// the shape, then one `Add` of the store that holds the kind. A sum past the ceiling is `resource_exhausted`/`ceiling`, and the
    /// refusal carries no value of the counter.
    async fn count_inner(&self, caller: &str, req: CountRequest) -> Res<CountResponse> {
        let addr = req.address.as_option().cloned().unwrap_or_default();
        let t = self.target("address", &addr)?;
        let blame = |mut r: Refuse| {
            r.kind = Some(t.kind.name.clone());
            r.verb = Some(Verb::Count);
            r
        };
        // Like a watch of a kind that is not watchable, a fact of the kind, judged before the rules.
        if t.kind.class != Class::CLASS_COUNTER {
            return Err(blame(refuse(
                ErrorCode::InvalidArgument,
                "address",
                "address.kind",
            )));
        }
        let allow = self
            .authorise(Call {
                caller,
                verb: Verb::Count,
                kind: Some(t.kind),
                tenant: &t.tenant,
                id: Some(&t.id),
                authorization: &req.authorization,
            })
            .await?;
        Self::own_id_check(allow, &t.id, caller, "address.id".to_owned()).map_err(blame)?;
        if req.delta < 1 {
            return Err(blame(refuse(
                ErrorCode::InvalidArgument,
                "counter",
                "delta",
            )));
        }
        if req.ceiling < 0 {
            return Err(blame(refuse(
                ErrorCode::InvalidArgument,
                "counter",
                "ceiling",
            )));
        }
        // The idempotency key (record 0044) is the store's; the block only holds it to the shape the store port gives it.
        if !valid_idempotency_key(&req.idempotency_key) {
            return Err(blame(refuse(
                ErrorCode::InvalidArgument,
                "idempotency_key",
                "idempotency_key",
            )));
        }
        let bad_ttl = || blame(refuse(ErrorCode::InvalidArgument, "ttl", "ttl"));
        let given = req
            .ttl
            .as_option()
            .map(|d| duration_of(d).ok_or_else(bad_ttl))
            .transpose()?;
        let ttl = ttl_of(t.kind, given).map_err(|()| bad_ttl())?;
        let expires = ttl.and_then(|d| self.now().checked_add(d));
        let store = self.store(t.kind.store_class()).map_err(blame)?;
        let added = store
            .add(AddRequest {
                key: address::key(&self.scope, &t.tenant, &t.kind.segment, &t.id),
                delta: req.delta,
                ceiling: req.ceiling,
                expires_at: expires.map(to_timestamp).into(),
                idempotency_key: req.idempotency_key.clone(),
                ..AddRequest::default()
            })
            .await
            .map_err(|e| {
                blame(match e {
                    AddError::Ceiling => refuse(ErrorCode::ResourceExhausted, "ceiling", "ceiling"),
                    // `start` refuses a store that says it serves no counter; one that says it does and then answers so is refused
                    // here, never counted with a read and a compare-and-set.
                    AddError::Unimplemented => refuse(ErrorCode::Unimplemented, "counter", ""),
                    // A store that does not declare the key never sees one: the call is refused, not counted without the key's protection.
                    AddError::KeyUnsupported => refuse(
                        ErrorCode::Unimplemented,
                        "idempotency_key",
                        "idempotency_key",
                    ),
                    AddError::Unavailable => engine_down(),
                })
            })?;
        Ok(CountResponse {
            counter: added.counter,
            version: added.version,
            replayed: added.replayed,
            ..CountResponse::default()
        })
    }

    // ---- GetSignedConfig ----

    async fn signed_config_inner(
        &self,
        caller: &str,
        req: GetSignedConfigRequest,
    ) -> Res<GetSignedConfigResponse> {
        let kind = self.kind_and_tenant("kind", &req.kind, "")?;
        let blame = |mut r: Refuse| {
            r.kind = Some(kind.name.clone());
            r.verb = Some(Verb::Get);
            r
        };
        if kind.class != Class::CLASS_CONFIG {
            return Err(blame(refuse(ErrorCode::InvalidArgument, "address", "kind")));
        }
        let allow = self
            .authorise(Call {
                caller,
                verb: Verb::Get,
                kind: Some(kind),
                tenant: "",
                id: None,
                authorization: &[],
            })
            .await?;
        // One document holds every owner's items: a caller allowed its own ids only, and any caller of a self-scoped kind, is refused
        // the whole document (records 0031 and 0032).
        if allow == Allow::OwnIds || kind.self_scoped {
            return Err(blame(refuse(ErrorCode::PermissionDenied, "rule", "kind")));
        }
        let snap = self.snapshot().map_err(blame)?;
        let doc = snap
            .docs
            .get(&kind.segment)
            .ok_or_else(|| blame(engine_down()))?;
        // A document trusted by its source (record 0051) has no signature to give back.
        if doc.plain {
            return Err(blame(refuse(
                ErrorCode::FailedPrecondition,
                "unsigned",
                "kind",
            )));
        }
        Ok(GetSignedConfigResponse {
            document: doc.signed.clone(),
            ..GetSignedConfigResponse::default()
        })
    }

    // ---- Describe ----

    async fn describe_inner(&self, caller: &str) -> Res<DescribeResponse> {
        // `Describe` names no id: an allow to the caller's own ids only means nothing here.
        self.authorise(Call {
            caller,
            verb: Verb::Describe,
            kind: None,
            tenant: "",
            id: None,
            authorization: &[],
        })
        .await?;
        Ok(self.registry.describe())
    }

    // ---- answering ----

    /// Turns a refusal into the Connect error with its `Refusal` detail, and tells the events hook: every refusal is an event, whatever
    /// its code.
    async fn fail(&self, caller: &str, r: Refuse) -> ConnectError {
        fail_with(self.events.as_deref(), caller, r).await
    }

    /// The caller, as the host names it from the call's context. A call the host names no caller for is refused (and reported).
    async fn caller(&self, ctx: &RequestContext) -> Result<String, ConnectError> {
        match (self.identify)(ctx) {
            Some(c) => Ok(c),
            None => Err(self
                .fail("unknown", refuse(ErrorCode::PermissionDenied, "rule", ""))
                .await),
        }
    }

    async fn answer<T>(&self, caller: &str, r: Res<T>) -> ServiceResult<T>
    where
        T: buffa::Message + Send + 'static,
    {
        match r {
            Ok(v) => Response::ok(v),
            Err(e) => Err(self.fail(caller, e).await),
        }
    }
}

/// The changes of a config kind (record 0032): every item in force as a `PUT` when the stream opens, then, for each snapshot swapped in,
/// a `PUT` for each item added or changed and a `DELETE` for each removed, each with `resume_point` 0. Only ids under `prefix` are sent.
fn config_watch(
    mut rx: tokio::sync::watch::Receiver<Arc<Snap>>,
    segment: String,
    prefix: String,
    slot: watch::Slot,
) -> ServiceStream<WatchResponse> {
    struct State {
        rx: tokio::sync::watch::Receiver<Arc<Snap>>,
        segment: String,
        prefix: String,
        held: Arc<Snap>,
        pending: VecDeque<WatchResponse>,
        /// Given back when the stream is dropped.
        _slot: watch::Slot,
    }
    fn change(t: ChangeType, segment: &str, id: &str, seq: u64, value: &[u8]) -> WatchResponse {
        WatchResponse {
            r#type: t.into(),
            item: Item {
                address: Address {
                    kind: segment.to_owned(),
                    id: id.to_owned(),
                    ..Address::default()
                }
                .into(),
                version: seq,
                value: value.to_vec(),
                ..Item::default()
            }
            .into(),
            ..WatchResponse::default()
        }
    }
    let first = rx.borrow_and_update().clone();
    let pending = first
        .docs
        .get(&segment)
        .map(|d| {
            d.items
                .iter()
                .filter(|(id, _)| id.starts_with(&prefix))
                .map(|(id, s)| change(ChangeType::CHANGE_TYPE_PUT, &segment, id, d.seq, &s.bytes))
                .collect()
        })
        .unwrap_or_default();
    let state = State {
        rx,
        segment,
        prefix,
        held: first,
        pending,
        _slot: slot,
    };
    Box::pin(futures::stream::unfold(state, |mut st| async move {
        loop {
            if let Some(m) = st.pending.pop_front() {
                return Some((Ok(m), st));
            }
            // The block is gone: the stream ends.
            st.rx.changed().await.ok()?;
            let new = st.rx.borrow_and_update().clone();
            if let (Some(old), Some(now)) =
                (st.held.docs.get(&st.segment), new.docs.get(&st.segment))
            {
                for (id, s) in now
                    .items
                    .iter()
                    .filter(|(id, _)| id.starts_with(&st.prefix))
                {
                    if old.items.get(id).is_none_or(|o| !o.same(s)) {
                        st.pending.push_back(change(
                            ChangeType::CHANGE_TYPE_PUT,
                            &st.segment,
                            id,
                            now.seq,
                            &s.bytes,
                        ));
                    }
                }
                for id in old.items.keys().filter(|id| id.starts_with(&st.prefix)) {
                    if !now.items.contains_key(id) {
                        st.pending.push_back(change(
                            ChangeType::CHANGE_TYPE_DELETE,
                            &st.segment,
                            id,
                            old.seq,
                            &[],
                        ));
                    }
                }
            }
            st.held = new;
        }
    }))
}

/// Turns a refusal into the Connect error with its `Refusal` detail, and tells the events hook: every refusal is an event, whatever its
/// code. A watch stream that ends calls it after its call has returned.
async fn fail_with(events: Option<&dyn Events>, caller: &str, r: Refuse) -> ConnectError {
    if let Some(e) = events {
        e.emit(Event::Refused {
            caller: caller.to_owned(),
            verb: r.verb,
            kind: r.kind.clone(),
            code: r.code,
            reason: r.reason.clone(),
        })
        .await;
    }
    atoom_common::refusal::new(r.code, &r.reason, &r.path)
}

#[allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; the concrete type is fine
impl StateService for StateBlock {
    async fn get(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetRequest>,
    ) -> ServiceResult<GetResponse> {
        let who = self.caller(&ctx).await?;
        let r = self.get_inner(&who, request.to_owned_message()).await;
        self.answer(&who, r).await
    }

    async fn list(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListRequest>,
    ) -> ServiceResult<ListResponse> {
        let who = self.caller(&ctx).await?;
        let r = self.list_inner(&who, request.to_owned_message()).await;
        self.answer(&who, r).await
    }

    async fn write(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, WriteRequest>,
    ) -> ServiceResult<WriteResponse> {
        let who = self.caller(&ctx).await?;
        let r = self.write_inner(&who, request.to_owned_message()).await;
        self.answer(&who, r).await
    }

    async fn watch(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, WatchRequest>,
    ) -> ServiceResult<ServiceStream<WatchResponse>> {
        let who = self.caller(&ctx).await?;
        match self.watch_open(&who, request.to_owned_message()).await {
            Ok(stream) => Response::stream_ok(stream),
            Err(e) => Err(self.fail(&who, e).await),
        }
    }

    async fn get_signed_config(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetSignedConfigRequest>,
    ) -> ServiceResult<GetSignedConfigResponse> {
        let who = self.caller(&ctx).await?;
        let r = self
            .signed_config_inner(&who, request.to_owned_message())
            .await;
        self.answer(&who, r).await
    }

    async fn describe(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, DescribeRequest>,
    ) -> ServiceResult<DescribeResponse> {
        let who = self.caller(&ctx).await?;
        let r = self.describe_inner(&who).await;
        self.answer(&who, r).await
    }

    async fn count(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CountRequest>,
    ) -> ServiceResult<CountResponse> {
        let who = self.caller(&ctx).await?;
        let r = self.count_inner(&who, request.to_owned_message()).await;
        self.answer(&who, r).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atoom::state::v1alpha1::{KindDeclaration, PayloadForm};

    fn kind(class: Class, default: u64, max: u64) -> Kind {
        let d = |s: u64| buffa_types::google::protobuf::Duration {
            seconds: i64::try_from(s).unwrap_or(0),
            ..Default::default()
        };
        let mut k = KindDeclaration {
            name: "Thing".into(),
            segment: "thing".into(),
            class: class.into(),
            scope: Scope::SCOPE_SCOPE.into(),
            treatment: Treatment::TREATMENT_PLAIN.into(),
            payload: PayloadForm::PAYLOAD_FORM_UNSPECIFIED.into(),
            ..KindDeclaration::default()
        };
        if default > 0 {
            k.ttl_default = d(default).into();
        }
        if max > 0 {
            k.ttl_max = d(max).into();
        }
        let r = Registry::merge(&[Declaration {
            name: "t".into(),
            kinds: vec![k],
            ..Declaration::default()
        }])
        .expect("merge");
        r.kinds()[0].clone()
    }

    const S: fn(u64) -> Duration = Duration::from_secs;

    // The rules of sluis store@'s `ttl_of`, which the block keeps.
    #[test]
    fn the_ttl_of_a_write() {
        let durable = kind(Class::CLASS_DURABLE, 0, 0);
        assert_eq!(ttl_of(&durable, None), Ok(None));
        assert_eq!(ttl_of(&durable, Some(S(5))), Err(()));
        let durable_ttl = kind(Class::CLASS_DURABLE, 0, 60);
        assert_eq!(ttl_of(&durable_ttl, None), Ok(None));
        assert_eq!(ttl_of(&durable_ttl, Some(S(60))), Ok(Some(S(60))));
        assert_eq!(ttl_of(&durable_ttl, Some(S(61))), Err(()));
        let temp = kind(Class::CLASS_TEMP, 30, 600);
        assert_eq!(ttl_of(&temp, None), Ok(Some(S(30))));
        assert_eq!(ttl_of(&temp, Some(S(600))), Ok(Some(S(600))));
        assert_eq!(ttl_of(&temp, Some(S(601))), Err(()));
        assert_eq!(ttl_of(&temp, Some(Duration::ZERO)), Err(()));
        let temp_max_only = kind(Class::CLASS_TEMP, 0, 600);
        assert_eq!(ttl_of(&temp_max_only, None), Err(()));
        assert_eq!(ttl_of(&temp_max_only, Some(S(10))), Ok(Some(S(10))));
        let temp_default_only = kind(Class::CLASS_TEMP, 30, 0);
        assert_eq!(ttl_of(&temp_default_only, Some(S(30))), Ok(Some(S(30))));
        assert_eq!(ttl_of(&temp_default_only, Some(S(31))), Err(()));
    }

    // A counter kind takes a lifetime by its TTL (record 0041): with one, as a temp kind; with none, never.
    #[test]
    fn the_ttl_of_a_count() {
        let durable = kind(Class::CLASS_COUNTER, 0, 0);
        assert_eq!(ttl_of(&durable, None), Ok(None));
        assert_eq!(ttl_of(&durable, Some(S(5))), Err(()));
        let temp = kind(Class::CLASS_COUNTER, 60, 3600);
        assert_eq!(ttl_of(&temp, None), Ok(Some(S(60))));
        assert_eq!(ttl_of(&temp, Some(S(3600))), Ok(Some(S(3600))));
        assert_eq!(ttl_of(&temp, Some(S(3601))), Err(()));
        assert_eq!(ttl_of(&temp, Some(Duration::ZERO)), Err(()));
        let max_only = kind(Class::CLASS_COUNTER, 0, 3600);
        assert_eq!(ttl_of(&max_only, None), Err(()));
        assert_eq!(ttl_of(&max_only, Some(S(10))), Ok(Some(S(10))));
    }

    #[test]
    fn the_envelope_header_and_size() {
        let mut e = vec![0u8; 34];
        e[0] = 1;
        e[1] = 7;
        assert!(envelope_ok(&e));
        assert!(!envelope_ok(&e[..33]));
        e[0] = 2;
        assert!(!envelope_ok(&e));
        assert!(!envelope_ok(&[]));
    }

    #[test]
    fn a_timestamp_round_trips() {
        let t = UNIX_EPOCH + Duration::new(1_700_000_000, 123);
        assert_eq!(from_timestamp(&to_timestamp(t)), Some(t));
        assert_eq!(
            from_timestamp(&Timestamp {
                seconds: -1,
                ..Timestamp::default()
            }),
            None
        );
    }
}
