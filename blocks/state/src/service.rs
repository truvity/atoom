//! `atoom.state.v1alpha1.StateService`: the generic checks and the host's rules on every call, then the store. Moved from sluis store@
//! (`service.rs`): what was sluis's (the rule matrix, the grant, the kinds' own exceptions, the audit facts) is the host's hooks here.
//! The caller is the one the host names from the transport; no request field says who it is, and a request names no scope.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atoom_store::atoom::common::v1alpha1::IndexEntry as StoreIndexEntry;
use atoom_store::atoom::store::v1alpha1::__buffa::oneof::condition::Expect;
use atoom_store::atoom::store::v1alpha1::{
    Condition, Delete, DriverItem, Durability, Put, TransactRequest, TransactResponse,
};
use buffa_types::google::protobuf::Timestamp;
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream,
};

use crate::address::{self, valid_part};
use crate::atoom::common::v1alpha1::IndexEntry;
use crate::atoom::state::v1alpha1::{
    Address, Class, Consistency, Declaration, DescribeRequest, DescribeResponse, GetRequest,
    GetResponse, GetSignedConfigRequest, GetSignedConfigResponse, Item, ListRequest, ListResponse,
    Scope, StateService, StateServiceExt, Treatment, Verb as WireVerb, WatchRequest, WatchResponse,
    WriteRequest, WriteResponse,
};
use crate::hooks::{Call, ConfigSet, Event, Events, Identify, Refusal, Rules, Values, Verb};
use crate::registry::{DeclarationError, Kind, Registry, duration_of};
use crate::store::{Binding, Store, StoreError};

/// A write batch holds at most this many operations.
pub const BATCH_MAX: usize = 64;

/// The version byte of a seal envelope, and its shortest length: version (1), purpose code (1), generation (4), nonce (12), tag (16)
/// (blocks/seal, docs/seal-block.md "The envelope").
const ENVELOPE_VERSION: u8 = 0x01;
const ENVELOPE_MIN: usize = 34;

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
    clock: Clock,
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
            clock: Arc::new(SystemTime::now),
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

    /// The host's check of durable and temp values.
    #[must_use]
    pub fn values(mut self, values: impl Values) -> Self {
        self.values = Some(Arc::new(values));
        self
    }

    /// The host's check of a whole config snapshot. Kept for the config slice of the block, which asks it before a snapshot swaps.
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
}

/// Why the block did not start.
#[derive(Debug)]
pub enum StartError {
    /// The scope is not a part of an address.
    Scope,
    /// A declaration, or the merge of the declarations, is refused.
    Declaration(DeclarationError),
    /// A declared durable or temp kind has no binding for its class.
    Unbound {
        /// The class: `durable` or `temp`.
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
    /// A store driver did not answer at the start.
    Store {
        /// The class of its binding.
        class: &'static str,
    },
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
            StartError::Store { class } => {
                write!(f, "the store of the {class} class did not answer")
            }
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
    #[allow(dead_code)] // the config slice asks it before a snapshot swaps
    config_set: Option<Arc<dyn ConfigSet>>,
    events: Option<Arc<dyn Events>>,
    durable: Option<Store>,
    temp: Option<Store>,
    clock: Clock,
}

/// Checks the options, asks each store driver what it declares, and tells the events hook that the block started.
///
/// # Errors
///
/// A [`StartError`]: a scope that is not a part, a declaration that is refused, a durable or temp kind with no binding, a durable
/// binding that is not `strict`, or a driver that does not answer.
pub async fn start(o: Options) -> Result<StateBlock, StartError> {
    if !valid_part(&o.scope) {
        return Err(StartError::Scope);
    }
    let registry = Registry::merge(&o.declarations).map_err(StartError::Declaration)?;
    for (class, name, bound) in [
        (Class::CLASS_DURABLE, "durable", o.durable.is_some()),
        (Class::CLASS_TEMP, "temp", o.temp.is_some()),
    ] {
        if let Some(k) = registry.kinds().iter().find(|k| k.class == class)
            && !bound
        {
            return Err(StartError::Unbound {
                class: name,
                kind: k.name.clone(),
            });
        }
    }
    let mut names = (None, None);
    let durable = match &o.durable {
        Some(b) => {
            let s = Store::new(b, "durable");
            let d = s
                .declared()
                .await
                .map_err(|_| StartError::Store { class: "durable" })?;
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
            names.0 = Some(d.store);
            Some(s)
        }
        None => None,
    };
    let temp = match &o.temp {
        Some(b) => {
            let s = Store::new(b, "temp");
            let d = s
                .declared()
                .await
                .map_err(|_| StartError::Store { class: "temp" })?;
            names.1 = Some(d.store);
            Some(s)
        }
        None => None,
    };
    let block = StateBlock {
        scope: o.scope,
        registry,
        rules: o.rules,
        identify: o.identify,
        values: o.values,
        config_set: o.config_set,
        events: o.events,
        durable,
        temp,
        clock: o.clock,
    };
    block
        .emit(Event::Started {
            scope: block.scope.clone(),
            declarations: o.declarations.iter().map(|d| d.name.clone()).collect(),
            durable: names.0,
            temp: names.1,
        })
        .await;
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
    /// The method exists and the feature is not served yet: the wire error carries no reason.
    unserved: bool,
}

fn refuse(code: ErrorCode, reason: &str, path: impl Into<String>) -> Refuse {
    Refuse {
        code,
        reason: reason.to_owned(),
        path: path.into(),
        kind: None,
        verb: None,
        op: None,
        unserved: false,
    }
}

fn engine_down() -> Refuse {
    refuse(ErrorCode::Unavailable, "engine", "")
}

fn unserved() -> Refuse {
    let mut r = refuse(ErrorCode::Unimplemented, "unimplemented", "");
    r.unserved = true;
    r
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
            unserved: false,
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
    let temp = kind.class == Class::CLASS_TEMP;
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

    async fn emit(&self, event: Event) {
        if let Some(e) = &self.events {
            e.emit(event).await;
        }
    }

    fn now(&self) -> SystemTime {
        (self.clock)()
    }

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
        let fits = match kind.scope {
            Scope::SCOPE_TENANT => tenant != "-" && valid_part(tenant),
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

    /// The host's rules on one call or operation.
    async fn authorise(&self, call: Call<'_>) -> Res<()> {
        self.rules.check(call).await.map_err(|h| {
            let mut r = Refuse::from(h);
            r.kind = call.kind.map(|k| k.name.clone());
            r.verb = Some(call.verb);
            r
        })
    }

    fn expired(&self, item: &DriverItem) -> bool {
        item.expires_at
            .as_option()
            .and_then(from_timestamp)
            .is_some_and(|e| e <= self.now())
    }

    /// A driver item as the block returns it.
    fn wire_item(address: Address, item: &DriverItem) -> Item {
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
            ..Item::default()
        }
    }

    // ---- Get ----

    async fn get_inner(&self, caller: &str, req: GetRequest) -> Res<GetResponse> {
        let addr = req.address.as_option().cloned().unwrap_or_default();
        let t = self.target("address", &addr)?;
        self.authorise(Call {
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
        let item = match t.kind.class {
            Class::CLASS_DURABLE | Class::CLASS_TEMP => {
                let key = address::key(&self.scope, &t.tenant, &t.kind.segment, &t.id);
                let linearizable = req.consistency.as_known() != Some(Consistency::FOLLOWER);
                let found = self
                    .store(t.kind.class)
                    .map_err(blame)?
                    .get(key, linearizable)
                    .await
                    .map_err(|_| blame(engine_down()))?;
                match found {
                    Some(i) if !self.expired(&i) => i,
                    _ => return Err(blame(refuse(ErrorCode::NotFound, "absent", "address"))),
                }
            }
            // The config and secret classes are served from the source port: a later slice of the block.
            _ => return Err(blame(unserved())),
        };
        if req.if_none_match != 0 && item.version == req.if_none_match {
            return Ok(GetResponse {
                unchanged: true,
                ..GetResponse::default()
            });
        }
        Ok(GetResponse {
            item: Self::wire_item(addr, &item).into(),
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
                return Err(blame(
                    refuse(ErrorCode::PermissionDenied, "rule", ""),
                    Some(verb),
                ));
            }
            self.authorise(Call {
                caller,
                verb,
                kind: Some(t.kind),
                tenant: &t.tenant,
                id: Some(&t.id),
                authorization: &req.authorization,
            })
            .await?;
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
        let class = planned[0].2.kind.class;
        if let Some((i, _, t, verb, _, _)) = planned.iter().find(|p| p.2.kind.class != class) {
            let mut r = refuse(
                ErrorCode::InvalidArgument,
                "batch",
                format!("operations[{i}].address"),
            );
            r.kind = Some(t.kind.name.clone());
            r.verb = Some(*verb);
            return Err(r);
        }

        // 2. The shape of each write, and the store's transaction.
        let now = self.now();
        let mut conditions = Vec::new();
        let mut condition_ops = Vec::new(); // the operation each condition belongs to
        let (mut puts, mut deletes) = (Vec::new(), Vec::new());
        let mut put_ops = Vec::new(); // (key, address, expiry shown to the writer)
        for (i, op, t, verb, key, addr) in &planned {
            let blame = |mut r: Refuse| {
                r.kind = Some(t.kind.name.clone());
                r.verb = Some(*verb);
                r
            };
            let expect = match verb {
                Verb::Create => Some(Expect::Absent(true)),
                Verb::Update if op.if_version == 0 => {
                    return Err(blame(refuse(
                        ErrorCode::Aborted,
                        "version",
                        format!("operations[{i}].if_version"),
                    )));
                }
                Verb::Update => Some(Expect::Version(op.if_version)),
                Verb::Delete if op.if_version != 0 => Some(Expect::Version(op.if_version)),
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
                deletes.push(Delete {
                    key: key.clone(),
                    log: t.kind.watchable,
                    ..Delete::default()
                });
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

            puts.push(Put {
                key: key.clone(),
                value: op.value.clone(),
                expires_at: expires.map(to_timestamp).into(),
                indexes,
                log: t.kind.watchable,
                ..Put::default()
            });
            put_ops.push((key.clone(), addr.clone(), expires));
        }

        let tx = TransactRequest {
            conditions,
            puts,
            deletes,
            ..TransactRequest::default()
        };
        let verbs: Vec<Verb> = planned.iter().map(|p| p.3).collect();
        let done = self
            .transact(class, tx, &condition_ops, &verbs)
            .await
            .map_err(|mut r| {
                if let Some(p) = planned.iter().find(|p| Some(p.0) == r.op) {
                    r.kind = Some(p.2.kind.name.clone());
                    r.verb = Some(p.3);
                }
                r
            })?;

        let mut items = Vec::with_capacity(put_ops.len());
        for (key, address, expires) in put_ops {
            let written = done
                .items
                .iter()
                .find(|i| i.key == key)
                .ok_or_else(engine_down)?;
            let mut item = Self::wire_item(address, written);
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
    /// There is no retry over an expired item. The store port settles it in the driver: an item past its expiry does not exist for a
    /// condition, so a `CREATE` over one holds and starts again at version 1, and an `UPDATE` at its old version is `aborted`.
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
            Err(StoreError::Unavailable) => Err(engine_down()),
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

    // ---- Describe ----

    async fn describe_inner(&self, caller: &str) -> Res<DescribeResponse> {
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
        self.emit(Event::Refused {
            caller: caller.to_owned(),
            verb: r.verb,
            kind: r.kind.clone(),
            code: r.code,
            reason: r.reason.clone(),
        })
        .await;
        if r.unserved {
            // The method exists and the feature does not yet: no reason fits.
            return ConnectError::new(ErrorCode::Unimplemented, "not served yet");
        }
        atoom_common::refusal::new(r.code, &r.reason, &r.path)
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
        _request: ServiceRequest<'_, ListRequest>,
    ) -> ServiceResult<ListResponse> {
        let who = self.caller(&ctx).await?;
        let mut r = unserved();
        r.verb = Some(Verb::List);
        Err(self.fail(&who, r).await)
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
        _request: ServiceRequest<'_, WatchRequest>,
    ) -> ServiceResult<ServiceStream<WatchResponse>> {
        let who = self.caller(&ctx).await?;
        let mut r = unserved();
        r.verb = Some(Verb::Watch);
        Err(self.fail(&who, r).await)
    }

    async fn get_signed_config(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, GetSignedConfigRequest>,
    ) -> ServiceResult<GetSignedConfigResponse> {
        let who = self.caller(&ctx).await?;
        let mut r = unserved();
        r.verb = Some(Verb::Get);
        Err(self.fail(&who, r).await)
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
