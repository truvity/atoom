//! The cases of the kit. Each names the store@ test of sluis it was taken from where there is one.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context, bail, ensure};
use atoom_socket::{Client, Transport};
use atoom_store::atoom::store::v1alpha1::{ItemGetRequest, ItemServiceClient};
use buffa_types::google::protobuf::Duration as PbDuration;
use connectrpc::error::ErrorCode;
use connectrpc::{ConnectError, RequestContext};
use futures::future::BoxFuture;

use super::config_secrets::{self, KitConfig, KitConfigSet};
use super::{Case, run_case};
use crate::atoom::common::v1alpha1::IndexEntry;
use crate::atoom::state::v1alpha1::{
    Address, Class, Declaration, DescribeRequest, GetRequest, KindDeclaration, Operation,
    PayloadForm, Scope, StateServiceClient, Treatment, Verb as WireVerb, WriteRequest,
    WriteResponse,
};
use crate::client::{self, State, WriteOpts};
use crate::hooks::{Allow, Call, Event, Events, Refusal, Rules, Values, Verb};
use crate::registry::Kind;
use crate::{Binding, Options, Reloader, StartError, start};

/// The header that names the caller of a call to the kit's host: the kit's own transport rule, since a call in process has no peer.
const CALLER: &str = "x-state-kit-caller";
/// The caller that the kit's rules allow everything but `Describe`.
pub(super) const WRITER: &str = "writer";
/// The caller that the kit's rules allow `Get` and `Describe` only.
pub(super) const READER: &str = "reader";
/// The caller that the kit's rules allow to read: `Get`, `List` and `Watch`.
pub(super) const WATCHER: &str = "watcher";
/// Two callers that the kit's rules allow every verb on the self-scoped kind (`claim`) only, each under its own ids.
pub(super) const ALICE: &str = "alice";
pub(super) const BOB: &str = "bob";
/// The caller that the kit's rules allow every verb but `Describe` on the kind `note`, and `Get`, `List` and `Watch` of the config
/// kind `plan`, narrowed to its own ids by the allow itself (record 0031), though neither kind is self-scoped.
pub(super) const TUNER: &str = "tuner";
/// The value that the kit's values hook refuses.
const REFUSED_VALUE: &[u8] = b"refused-by-the-values-hook";
/// The TTLs of the kit's temp kind.
const TICKET_DEFAULT: Duration = Duration::from_secs(60);
const TICKET_MAX: Duration = Duration::from_secs(600);
/// The TTLs of the kit's watchable temp kinds (`signal`, `claim`).
const SIGNAL_DEFAULT: Duration = Duration::from_secs(600);
const SIGNAL_MAX: Duration = Duration::from_secs(3600);
/// The TTLs of the kit's lease kind (`lease`, record 0042), and how long the block keeps a lease's highest version after it ends.
pub(super) const LEASE_DEFAULT: Duration = Duration::from_secs(30);
pub(super) const LEASE_MAX: Duration = Duration::from_secs(300);
pub(super) const LEASE_HOLD: Duration = Duration::from_secs(3600);
/// The TTLs of the kit's counter kind with a lifetime (`hits`).
pub(super) const HITS_DEFAULT: Duration = Duration::from_secs(60);
pub(super) const HITS_MAX: Duration = Duration::from_secs(600);

fn pb(d: Duration) -> PbDuration {
    PbDuration {
        seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        ..PbDuration::default()
    }
}

fn kind_decl(name: &str, segment: &str, class: Class, scope: Scope) -> KindDeclaration {
    KindDeclaration {
        name: name.into(),
        segment: segment.into(),
        class: class.into(),
        scope: scope.into(),
        treatment: Treatment::TREATMENT_PLAIN.into(),
        ..KindDeclaration::default()
    }
}

/// The descriptor set of the kit's typed config kind (`blocks/state/testdata/kit`, built by `just state-kit-descriptors`).
pub(super) const KIT_DESCRIPTORS: &[u8] = include_bytes!("../../testdata/kit/kit.binpb");

/// The kit's declaration of test kinds, as the key kit declares its own purposes: a durable kind of a tenant with an index (`note`,
/// watchable), a durable kind of the scope (`setting`), a sealed durable kind (`vault`), a temp kind (`ticket`), a watchable config kind
/// with no message (`plan`), a config kind typed by the message `atoom.statekit.v1.Rate` (`rate`, record 0032), an opaque config kind
/// (`notice`), a secret kind (`token`), a watchable temp kind of the scope (`signal`), a self-scoped one (`claim`) and a watchable
/// durable kind of either scope (`wrap`, record 0030), written in a tenant or with none; and two counter kinds (record 0041): `hits`, of
/// a tenant, with a TTL, so kept in the temp store, and `total`, of the scope, with none, so kept in the durable store; and a lease kind
/// (record 0042), `lease`, a watchable temp kind of the scope with a `lease_hold`.
#[must_use]
pub fn declaration() -> Declaration {
    let mut note = kind_decl("Note", "note", Class::CLASS_DURABLE, Scope::SCOPE_TENANT);
    note.indexes = vec!["by-owner".into()];
    note.watchable = true;
    let setting = kind_decl(
        "Setting",
        "setting",
        Class::CLASS_DURABLE,
        Scope::SCOPE_SCOPE,
    );
    let mut vault = kind_decl("Vault", "vault", Class::CLASS_DURABLE, Scope::SCOPE_TENANT);
    vault.treatment = Treatment::TREATMENT_SEALED.into();
    let mut ticket = kind_decl("Ticket", "ticket", Class::CLASS_TEMP, Scope::SCOPE_TENANT);
    ticket.ttl_default = pb(TICKET_DEFAULT).into();
    ticket.ttl_max = pb(TICKET_MAX).into();
    let mut plan = kind_decl("Plan", "plan", Class::CLASS_CONFIG, Scope::SCOPE_SCOPE);
    plan.payload = PayloadForm::PAYLOAD_FORM_ITEMS.into();
    plan.watchable = true;
    let mut rate = kind_decl("Rate", "rate", Class::CLASS_CONFIG, Scope::SCOPE_SCOPE);
    rate.payload = PayloadForm::PAYLOAD_FORM_ITEMS.into();
    rate.message = "atoom.statekit.v1.Rate".into();
    rate.message_descriptors = KIT_DESCRIPTORS.to_vec();
    let mut notice = kind_decl("Notice", "notice", Class::CLASS_CONFIG, Scope::SCOPE_SCOPE);
    notice.payload = PayloadForm::PAYLOAD_FORM_OPAQUE.into();
    let token = kind_decl("Token", "token", Class::CLASS_SECRET, Scope::SCOPE_SCOPE);
    let mut signal = kind_decl("Signal", "signal", Class::CLASS_TEMP, Scope::SCOPE_SCOPE);
    signal.ttl_default = pb(SIGNAL_DEFAULT).into();
    signal.ttl_max = pb(SIGNAL_MAX).into();
    signal.watchable = true;
    let mut claim = signal.clone();
    claim.name = "Claim".into();
    claim.segment = "claim".into();
    claim.self_scoped = true;
    claim.indexes = vec!["by-holder".into()];
    let mut wrap = kind_decl("Wrap", "wrap", Class::CLASS_DURABLE, Scope::SCOPE_EITHER);
    wrap.watchable = true;
    let mut hits = kind_decl("Hits", "hits", Class::CLASS_COUNTER, Scope::SCOPE_TENANT);
    hits.ttl_default = pb(HITS_DEFAULT).into();
    hits.ttl_max = pb(HITS_MAX).into();
    let total = kind_decl("Total", "total", Class::CLASS_COUNTER, Scope::SCOPE_SCOPE);
    let mut lease = kind_decl("Lease", "lease", Class::CLASS_TEMP, Scope::SCOPE_SCOPE);
    lease.ttl_default = pb(LEASE_DEFAULT).into();
    lease.ttl_max = pb(LEASE_MAX).into();
    lease.lease_hold = pb(LEASE_HOLD).into();
    lease.watchable = true;
    Declaration {
        name: "state-kit".into(),
        kinds: vec![
            note, setting, vault, ticket, plan, rate, notice, token, signal, claim, wrap, hits,
            total, lease,
        ],
        ..Declaration::default()
    }
}

/// The kit's rules: deny by default. The writer may do everything to every kind but `Describe`; the reader may `Get` and `Describe`; the
/// watcher may `Get`, `List` and `Watch`; alice and bob may do everything to the self-scoped kind, and read and write only ids under
/// their own name (the rules hook checks whose, as record 0028 says, and the block checks it again); the tuner may do everything to the
/// kind `note`, and the rules allow it its own ids only (record 0031). A write to an address of a tenant needs the authorization
/// `tenant:<tenant>`, which the block hands over unread.
pub(crate) struct KitRules;

impl Rules for KitRules {
    fn check<'a>(&'a self, call: Call<'a>) -> BoxFuture<'a, Result<Allow, Refusal>> {
        Box::pin(async move {
            let claim = call.kind.is_some_and(|k| k.segment == "claim");
            let note = call.kind.is_some_and(|k| k.segment == "note");
            let plan = call.kind.is_some_and(|k| k.segment == "plan");
            let allowed = match call.caller {
                WRITER => call.verb != Verb::Describe,
                READER => matches!(call.verb, Verb::Get | Verb::Describe),
                WATCHER => matches!(call.verb, Verb::Get | Verb::List | Verb::Watch),
                ALICE | BOB => claim && call.verb != Verb::Describe,
                TUNER => {
                    (note && call.verb != Verb::Describe)
                        || (plan && matches!(call.verb, Verb::Get | Verb::List | Verb::Watch))
                }
                _ => false,
            };
            if !allowed {
                return Err(Refusal::denied("kit-rule"));
            }
            if claim
                && (call.verb.writes() || call.verb == Verb::Get)
                && !call.id.is_some_and(|id| {
                    id.strip_prefix(call.caller)
                        .is_some_and(|r| r.starts_with('/'))
                })
            {
                return Err(Refusal::denied("kit-own"));
            }
            if call.verb.writes()
                && !call.tenant.is_empty()
                && call.authorization != format!("tenant:{}", call.tenant).as_bytes()
            {
                return Err(Refusal::denied("kit-authorization"));
            }
            Ok(if call.caller == TUNER {
                Allow::OwnIds
            } else {
                Allow::Any
            })
        })
    }
}

/// The kit's values hook: refuses one value, accepts the rest.
struct KitValues;

impl Values for KitValues {
    fn check(&self, _kind: &Kind, _tenant: &str, _id: &str, value: &[u8]) -> bool {
        value != REFUSED_VALUE
    }
}

/// The kit's events hook: keeps every event.
#[derive(Clone, Default)]
pub(super) struct Heard(Arc<Mutex<Vec<Event>>>);

impl Events for Heard {
    fn emit(&self, event: Event) -> BoxFuture<'_, ()> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
        Box::pin(async {})
    }
}

impl Heard {
    pub(super) fn take(&self) -> Vec<Event> {
        std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

pub(super) fn identify(ctx: &RequestContext) -> Option<String> {
    ctx.headers()
        .get(CALLER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// A unique scope for each host of a run, so that a run against a store that served another one finds nothing of it.
pub(super) fn new_scope() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let t = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("kit-{t}-{}", N.fetch_add(1, Ordering::Relaxed))
}

/// The block hosted in this process over the kit's store, with a clock the kit moves.
pub(super) struct Host {
    pub(super) scope: String,
    block: Client,
    pub(super) store: Client,
    pub(super) heard: Heard,
    /// The host's config source.
    pub(super) config: KitConfig,
    reloader: Option<Reloader>,
    /// Seconds added to the real clock.
    later: Arc<AtomicU64>,
}

/// How a host differs from the default: the watch interval, and the store it is bound to (the kit's own, or a rig in front of it).
pub(super) struct Setup {
    pub(super) bookmark_every: Duration,
    pub(super) binding: Option<Client>,
    /// The config source and its documents; None for the kit's default documents.
    pub(super) config: Option<KitConfig>,
    /// The host's rules hook answers [`Allow::Any`] to every call ([`AllowAll`]) instead of the kit's rules: the block's own checks
    /// are all that stands.
    pub(super) allow_all: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            bookmark_every: crate::BOOKMARK_EVERY,
            binding: None,
            config: None,
            allow_all: false,
        }
    }
}

/// A rules hook that allows every call as asked: a host whose rules do not look at ids.
pub(super) struct AllowAll;

impl Rules for AllowAll {
    fn check<'a>(&'a self, _call: Call<'a>) -> BoxFuture<'a, Result<Allow, Refusal>> {
        Box::pin(async { Ok(Allow::Any) })
    }
}

impl Host {
    pub(super) async fn start(store: &Client) -> anyhow::Result<Self> {
        Self::start_with(store, Setup::default()).await
    }

    /// A host with a watch interval of `every`.
    pub(super) async fn every(store: &Client, every: Duration) -> anyhow::Result<Self> {
        Self::start_with(
            store,
            Setup {
                bookmark_every: every,
                ..Setup::default()
            },
        )
        .await
    }

    pub(super) async fn start_with(store: &Client, setup: Setup) -> anyhow::Result<Self> {
        let bound = setup.binding.unwrap_or_else(|| store.clone());
        let scope = new_scope();
        let heard = Heard::default();
        let later = Arc::new(AtomicU64::new(0));
        let l = later.clone();
        let config = match setup.config {
            Some(c) => c,
            None => KitConfig::new()?,
        };
        let opts = if setup.allow_all {
            Options::new(scope.clone(), AllowAll, identify)
        } else {
            Options::new(scope.clone(), KitRules, identify)
        };
        let opts = opts
            .declare(declaration())
            // The kit binds store/memory, which is lossy, to the durable class on purpose (record 0017).
            .durable(Binding::new(bound.clone()).allow_lossy_for_durable())
            .temp(Binding::new(bound))
            .values(KitValues)
            .config(config.binding())
            .secrets(config.source.client())
            .config_set(KitConfigSet)
            .events(heard.clone())
            .bookmark_every(setup.bookmark_every)
            .clock(move || SystemTime::now() + Duration::from_secs(l.load(Ordering::Relaxed)));
        // On the heap: the start reads every config document, and a case that starts a host would carry all of it on its stack.
        let block = Box::pin(start(opts))
            .await
            .map_err(|e| anyhow::anyhow!("the block did not start: {e}"))?;
        let reloader = block.config();
        Ok(Self {
            scope,
            config,
            reloader,
            // A watch outlives the default deadline of an in-process call (30 seconds): the kit gives its calls ten minutes.
            block: atoom_socket::in_process_with(
                block.router(),
                atoom_socket::InProcessConfig::new()
                    .with_default_deadline(Duration::from_secs(600)),
            ),
            store: store.clone(),
            heard,
            later,
        })
    }

    /// A client of the block that calls as `caller` (none: a call the host names no caller for).
    pub(super) fn rpc(&self, caller: Option<&str>) -> StateServiceClient<Transport> {
        let mut cfg = self.block.config();
        if let Some(c) = caller {
            cfg = cfg.with_default_header(CALLER, c);
        }
        StateServiceClient::new(self.block.transport(), cfg)
    }

    pub(super) fn writer(&self) -> StateServiceClient<Transport> {
        self.rpc(Some(WRITER))
    }

    /// The handle that reloads the host's config.
    pub(super) fn reloader(&self) -> anyhow::Result<Reloader> {
        self.reloader.clone().context("the block has no config")
    }

    pub(super) fn advance(&self, by: Duration) {
        self.later.fetch_add(by.as_secs(), Ordering::Relaxed);
    }
}

pub(super) fn addr(tenant: &str, kind: &str, id: &str) -> Address {
    Address {
        tenant: tenant.into(),
        kind: kind.into(),
        id: id.into(),
        ..Address::default()
    }
}

pub(super) fn op(verb: WireVerb, a: Address, value: &[u8], if_version: u64) -> Operation {
    Operation {
        verb: verb.into(),
        address: a.into(),
        value: value.to_vec(),
        if_version,
        ..Operation::default()
    }
}

fn batch(ops: Vec<Operation>, authorization: &str) -> WriteRequest {
    WriteRequest {
        operations: ops,
        authorization: authorization.as_bytes().to_vec(),
        ..WriteRequest::default()
    }
}

pub(super) async fn write(
    c: &StateServiceClient<Transport>,
    ops: Vec<Operation>,
    authorization: &str,
) -> Result<WriteResponse, ConnectError> {
    c.write(batch(ops, authorization))
        .await
        .map(connectrpc::client::UnaryResponse::into_owned)
}

pub(super) async fn get(
    c: &StateServiceClient<Transport>,
    a: Address,
) -> Result<crate::atoom::state::v1alpha1::GetResponse, ConnectError> {
    c.get(GetRequest {
        address: a.into(),
        ..GetRequest::default()
    })
    .await
    .map(connectrpc::client::UnaryResponse::into_owned)
}

/// The refusal must have this code, reason and field path.
pub(super) fn refused<T>(
    r: Result<T, ConnectError>,
    code: ErrorCode,
    reason: &str,
    path: &str,
) -> anyhow::Result<()> {
    let Err(e) = r else {
        bail!("accepted; want {}/{reason} at {path:?}", code.as_str());
    };
    let detail = atoom_common::refusal::detail(&e);
    let (got_reason, got_path) = detail.map(|d| (d.reason, d.field_path)).unwrap_or_default();
    ensure!(
        e.code == code && got_reason == reason && got_path == path,
        "refused {}/{got_reason} at {got_path:?}; want {}/{reason} at {path:?}",
        e.code.as_str(),
        code.as_str()
    );
    Ok(())
}

/// Runs every case against a store driver reached through `store`, which is bound to both the durable and the temp class.
pub async fn suite(store: Client) -> Vec<Case> {
    let mut cases = vec![
        run_case("two_declarations_collide", collide(&store)).await,
        run_case("lossy_store_refused_for_durable", lossy_refused(&store)).await,
        run_case("unbound_class_refused", unbound(&store)).await,
        run_case("watchable_kind_needs_a_log", Box::pin(needs_a_log(&store))).await,
        run_case("start_is_heard", started(&store)).await,
        run_case("deny_by_default", deny_by_default(&store)).await,
        run_case("refusal_names_its_rule", names_its_rule(&store)).await,
        run_case("authorization_reaches_the_rules", authorization(&store)).await,
        run_case("verbs_and_versions", verbs_and_versions(&store)).await,
        run_case("if_none_match", if_none_match(&store)).await,
        run_case("ttl_bounds", ttl_bounds(&store)).await,
        run_case("expired_item_is_absent", expiry(&store)).await,
        run_case("scope_and_tenant", scope_and_tenant(&store)).await,
        run_case("either_scope", either_scope(&store)).await,
        run_case("driver_key", driver_key(&store)).await,
        run_case("scopes_are_apart", scopes_apart(&store)).await,
        run_case("batch_all_or_none", batch_all_or_none(&store)).await,
        run_case("batch_shape", batch_shape(&store)).await,
        run_case("declared_indexes", indexes(&store)).await,
        run_case("sealed_envelope", sealed(&store)).await,
        run_case("values_hook", values(&store)).await,
        run_case("read_only_classes", read_only(&store)).await,
        run_case("describe", describe(&store)).await,
        run_case("typed_client", typed(&store)).await,
    ];
    cases.extend(Box::pin(super::list_watch::suite(&store)).await);
    cases.extend(Box::pin(config_secrets::suite(&store)).await);
    cases.extend(Box::pin(super::counters::suite(&store)).await);
    cases.extend(Box::pin(super::lease::suite(&store)).await);
    cases
}

// ---- the start ----

/// Two declarations that declare one segment refuse the start, and the refusal names both.
async fn collide(store: &Client) -> anyhow::Result<()> {
    let mut other = declaration();
    other.name = "other".into();
    other.kinds.truncate(1);
    other.kinds[0].name = "Memo".into();
    let r = start(
        Options::new(new_scope(), KitRules, identify)
            .declare(declaration())
            .declare(other)
            .durable(Binding::new(store.clone()).allow_lossy_for_durable())
            .temp(Binding::new(store.clone())),
    )
    .await;
    match r {
        Err(StartError::Declaration(e)) => {
            let text = e.to_string();
            ensure!(
                text.contains("\"state-kit\"") && text.contains("\"other\""),
                "the refusal does not name both declarations: {text}"
            );
            Ok(())
        }
        Err(e) => bail!("refused for another reason: {e}"),
        Ok(_) => bail!("started with a segment declared twice"),
    }
}

/// The durable class refuses a lossy store unless the binding says so on purpose (records 0012, 0017). The kit's store must be lossy
/// for this case: the kit is run over store/memory.
async fn lossy_refused(store: &Client) -> anyhow::Result<()> {
    let config = KitConfig::new()?;
    let r = start(
        Options::new(new_scope(), KitRules, identify)
            .declare(declaration())
            .durable(Binding::new(store.clone()))
            .temp(Binding::new(store.clone()))
            .config(config.binding())
            .secrets(config.source.client()),
    )
    .await;
    match r {
        Err(StartError::Durability { declared, .. }) => {
            ensure!(
                declared == "lossy",
                "the store declares {declared}, the kit runs over a lossy store"
            );
            Ok(())
        }
        Err(e) => bail!("refused for another reason: {e}"),
        Ok(_) => bail!("a lossy store was bound to the durable class"),
    }
}

/// A declared temp kind with no temp binding refuses the start.
async fn unbound(store: &Client) -> anyhow::Result<()> {
    let r = start(
        Options::new(new_scope(), KitRules, identify)
            .declare(declaration())
            .durable(Binding::new(store.clone()).allow_lossy_for_durable()),
    )
    .await;
    match r {
        Err(StartError::Unbound { class, kind }) => {
            ensure!(
                class == "temp" && kind == "Ticket",
                "unbound {class} {kind}"
            );
            Ok(())
        }
        Err(e) => bail!("refused for another reason: {e}"),
        Ok(_) => bail!("started with a temp kind and no temp binding"),
    }
}

/// The start of the block over `durable` and `temp` with `declaration` and the kit's config.
async fn start_over(
    declaration: Declaration,
    durable: &Client,
    temp: &Client,
) -> anyhow::Result<Result<(), StartError>> {
    let config = KitConfig::new()?;
    let opts = Options::new(new_scope(), KitRules, identify)
        .declare(declaration)
        .durable(Binding::new(durable.clone()).allow_lossy_for_durable())
        .temp(Binding::new(temp.clone()))
        .config(config.binding())
        .secrets(config.source.client());
    Ok(Box::pin(start(opts)).await.map(|_| ()))
}

/// A watchable kind needs a store that keeps the change log: over a store that declares none (`Capabilities.tail_log` false) the start
/// is refused, naming the binding, every watchable kind it holds and the store; with no watchable kind the same store starts, and so does
/// a store that keeps the log with every kind.
async fn needs_a_log(store: &Client) -> anyhow::Result<()> {
    let (no_log, rig) = super::list_watch::rig(store);
    rig.set_no_tail_log();
    for (durable, temp, class, kinds) in [
        (&no_log, store, "durable", vec!["Note", "Wrap"]),
        (store, &no_log, "temp", vec!["Signal", "Claim", "Lease"]),
    ] {
        match start_over(declaration(), durable, temp).await? {
            Err(StartError::TailLog {
                class: c,
                kinds: k,
                store: s,
            }) => ensure!(
                c == class && k == kinds && !s.is_empty(),
                "refused for the {c} binding, kinds {k:?}, store {s:?}; want the {class} binding, kinds {kinds:?}"
            ),
            Err(e) => bail!("refused for another reason: {e}"),
            Ok(()) => bail!("started with watchable {class} kinds over a store that keeps no log"),
        }
    }
    let mut quiet = declaration();
    quiet.kinds.retain(|k| !k.watchable);
    start_over(quiet, &no_log, &no_log)
        .await?
        .map_err(|e| anyhow::anyhow!("no watchable kind, over a store that keeps no log: {e}"))?;
    start_over(declaration(), store, store)
        .await?
        .map_err(|e| anyhow::anyhow!("watchable kinds, over a store that keeps the log: {e}"))?;
    Ok(())
}

/// The events hook hears the start, with the scope and the declarations, then the config loaded, with each document's kind and seq.
async fn started(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let events = h.heard.take();
    match events.as_slice() {
        [
            Event::Started {
                scope,
                declarations,
                durable,
                temp,
            },
            Event::Loaded { documents },
        ] => {
            let loaded: Vec<_> = documents
                .iter()
                .map(|d| (d.kind.as_str(), d.seq, d.sha384.len()))
                .collect();
            ensure!(
                loaded == [("Plan", 1, 96), ("Rate", 1, 96), ("Notice", 1, 96)],
                "loaded {loaded:?}"
            );
            ensure!(scope == &h.scope, "the scope is {scope}");
            ensure!(
                declarations == &["state-kit".to_owned()],
                "{declarations:?}"
            );
            ensure!(
                durable.is_some() && temp.is_some(),
                "a binding is not named"
            );
            Ok(())
        }
        other => bail!("heard {other:?}"),
    }
}

// ---- rules ----

/// Deny by default (store@ `tests/store.rs`, the rule check): a caller the rules do not name, and a call the host names no caller for,
/// are refused before data is touched.
async fn deny_by_default(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let a = addr("", "setting", "x");
    refused(
        write(
            &h.rpc(Some("stranger")),
            vec![op(WireVerb::APPLY, a.clone(), b"v", 0)],
            "",
        )
        .await,
        ErrorCode::PermissionDenied,
        "kit-rule",
        "",
    )
    .context("a stranger's write")?;
    refused(
        get(&h.rpc(None), a.clone()).await,
        ErrorCode::PermissionDenied,
        "rule",
        "",
    )
    .context("a call with no caller")?;
    // The reader may get but not write.
    refused(
        write(
            &h.rpc(Some(READER)),
            vec![op(WireVerb::APPLY, a.clone(), b"v", 0)],
            "",
        )
        .await,
        ErrorCode::PermissionDenied,
        "kit-rule",
        "",
    )
    .context("the reader's write")?;
    // Nothing was written.
    refused(
        get(&h.writer(), a).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
}

/// A refusal names its rule, and the events hook hears every refusal.
async fn names_its_rule(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    h.heard.take();
    let _ = write(
        &h.rpc(Some("stranger")),
        vec![op(WireVerb::APPLY, addr("", "setting", "x"), b"v", 0)],
        "",
    )
    .await;
    let _ = get(&h.writer(), addr("", "setting", "absent")).await;
    let events = h.heard.take();
    ensure!(events.len() == 2, "heard {events:?}");
    match &events[0] {
        Event::Refused {
            caller,
            verb,
            kind,
            code,
            reason,
        } => ensure!(
            caller == "stranger"
                && *verb == Some(Verb::Apply)
                && kind.as_deref() == Some("Setting")
                && *code == ErrorCode::PermissionDenied
                && reason == "kit-rule",
            "heard {:?}",
            events[0]
        ),
        e => bail!("heard {e:?}"),
    }
    match &events[1] {
        Event::Refused { reason, verb, .. } => {
            ensure!(
                reason == "absent" && *verb == Some(Verb::Get),
                "heard {:?}",
                events[1]
            );
        }
        e => bail!("heard {e:?}"),
    }
    Ok(())
}

/// The authorization of a write reaches the rules hook as the caller sent it.
async fn authorization(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let a = addr("acme", "note", "n1");
    refused(
        write(&w, vec![op(WireVerb::CREATE, a.clone(), b"v", 0)], "").await,
        ErrorCode::PermissionDenied,
        "kit-authorization",
        "",
    )?;
    refused(
        write(
            &w,
            vec![op(WireVerb::CREATE, a.clone(), b"v", 0)],
            "tenant:other",
        )
        .await,
        ErrorCode::PermissionDenied,
        "kit-authorization",
        "",
    )?;
    write(&w, vec![op(WireVerb::CREATE, a, b"v", 0)], "tenant:acme")
        .await
        .context("the write with its authorization")?;
    Ok(())
}

// ---- items ----

/// The verbs and versions (store@ `tests/store.rs`): create at 1, a second create is taken, update at the version read, a stale or
/// missing version is aborted, apply ignores the version, delete at a stale version is aborted, a delete removes.
async fn verbs_and_versions(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let a = addr("", "setting", "s/one");
    let r = write(&w, vec![op(WireVerb::CREATE, a.clone(), b"one", 0)], "").await?;
    ensure!(
        r.items.len() == 1 && r.items[0].version == 1,
        "create: {:?}",
        r.items
    );
    ensure!(
        r.items[0].address.as_option() == Some(&a),
        "the address written back"
    );
    refused(
        write(&w, vec![op(WireVerb::CREATE, a.clone(), b"again", 0)], "").await,
        ErrorCode::AlreadyExists,
        "taken",
        "operations[0].address",
    )
    .context("a second create")?;
    let g = get(&w, a.clone()).await?;
    let item = g.item.as_option().context("no item")?;
    ensure!(item.version == 1 && item.value == b"one", "get: {item:?}");
    let r = write(&w, vec![op(WireVerb::UPDATE, a.clone(), b"two", 1)], "").await?;
    ensure!(r.items[0].version == 2, "update: {:?}", r.items);
    refused(
        write(&w, vec![op(WireVerb::UPDATE, a.clone(), b"stale", 1)], "").await,
        ErrorCode::Aborted,
        "version",
        "operations[0].if_version",
    )
    .context("an update at a stale version")?;
    refused(
        write(&w, vec![op(WireVerb::UPDATE, a.clone(), b"none", 0)], "").await,
        ErrorCode::Aborted,
        "version",
        "operations[0].if_version",
    )
    .context("an update with no version")?;
    let r = write(&w, vec![op(WireVerb::APPLY, a.clone(), b"three", 0)], "").await?;
    ensure!(r.items[0].version == 3, "apply: {:?}", r.items);
    refused(
        write(&w, vec![op(WireVerb::DELETE, a.clone(), b"", 2)], "").await,
        ErrorCode::Aborted,
        "version",
        "operations[0].if_version",
    )
    .context("a delete at a stale version")?;
    let r = write(&w, vec![op(WireVerb::DELETE, a.clone(), b"", 3)], "").await?;
    ensure!(r.items.is_empty(), "a delete answers no item");
    refused(
        get(&w, a.clone()).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )?;
    // An apply over nothing creates; a delete with no version removes.
    write(&w, vec![op(WireVerb::APPLY, a.clone(), b"four", 0)], "").await?;
    write(&w, vec![op(WireVerb::DELETE, a.clone(), b"", 0)], "").await?;
    refused(get(&w, a).await, ErrorCode::NotFound, "absent", "address")
}

/// A get at the version the caller holds answers "unchanged" with no item.
async fn if_none_match(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let a = addr("", "setting", "inm");
    write(&w, vec![op(WireVerb::CREATE, a.clone(), b"v", 0)], "").await?;
    let req = |v: u64| GetRequest {
        address: a.clone().into(),
        if_none_match: v,
        ..GetRequest::default()
    };
    let r = w.get(req(1)).await?.into_owned();
    ensure!(
        r.unchanged && r.item.as_option().is_none(),
        "at the version: {r:?}"
    );
    let r = w.get(req(7)).await?.into_owned();
    ensure!(
        !r.unchanged && r.item.as_option().is_some(),
        "at another version: {r:?}"
    );
    Ok(())
}

/// The TTL of a write (store@ `ttl_of`): a temp kind takes its default, a TTL above the maximum or of zero is refused, and a durable kind
/// with no TTL refuses one.
async fn ttl_bounds(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let auth = "tenant:acme";
    let t = addr("acme", "ticket", "t1");
    let before = SystemTime::now();
    let r = write(&w, vec![op(WireVerb::CREATE, t.clone(), b"v", 0)], auth).await?;
    let exp = r.items[0]
        .expires_at
        .as_option()
        .and_then(crate::service::from_timestamp)
        .context("a temp item with no expiry")?;
    // A driver may keep the expiry to the millisecond (store/memory does), so the window has a second of slack below.
    ensure!(
        exp + Duration::from_secs(1) >= before + TICKET_DEFAULT
            && exp <= SystemTime::now() + TICKET_DEFAULT,
        "the expiry is not the default TTL from now"
    );
    let with_ttl = |a: Address, secs: i64| {
        let mut o = op(WireVerb::APPLY, a, b"v", 0);
        o.ttl = PbDuration {
            seconds: secs,
            ..PbDuration::default()
        }
        .into();
        o
    };
    write(&w, vec![with_ttl(t.clone(), 600)], auth)
        .await
        .context("the maximum TTL")?;
    refused(
        write(&w, vec![with_ttl(t.clone(), 601)], auth).await,
        ErrorCode::InvalidArgument,
        "ttl",
        "operations[0].ttl",
    )
    .context("above the maximum")?;
    refused(
        write(&w, vec![with_ttl(t.clone(), 0)], auth).await,
        ErrorCode::InvalidArgument,
        "ttl",
        "operations[0].ttl",
    )
    .context("zero")?;
    refused(
        write(&w, vec![with_ttl(t, -1)], auth).await,
        ErrorCode::InvalidArgument,
        "ttl",
        "operations[0].ttl",
    )
    .context("negative")?;
    refused(
        write(&w, vec![with_ttl(addr("", "setting", "s"), 5)], "").await,
        ErrorCode::InvalidArgument,
        "ttl",
        "operations[0].ttl",
    )
    .context("a TTL on a kind with none")?;
    let r = write(
        &w,
        vec![op(WireVerb::CREATE, addr("", "setting", "s"), b"v", 0)],
        "",
    )
    .await?;
    ensure!(
        r.items[0].expires_at.as_option().is_none(),
        "a durable item with an expiry"
    );
    Ok(())
}

/// An item past its expiry is absent to a read, though the store has not swept it yet.
async fn expiry(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let t = addr("acme", "ticket", "soon");
    write(
        &w,
        vec![op(WireVerb::CREATE, t.clone(), b"v", 0)],
        "tenant:acme",
    )
    .await?;
    get(&w, t.clone()).await.context("before the expiry")?;
    h.advance(TICKET_DEFAULT + Duration::from_secs(1));
    refused(get(&w, t).await, ErrorCode::NotFound, "absent", "address")
}

/// The scope and the tenant of an address (store@ `tests/store.rs`, the address checks): a kind of a tenant needs one, a kind of the
/// scope takes none, `-` is never a tenant, an unknown kind and a bad id are refused with the path of the part.
async fn scope_and_tenant(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let cases = [
        (addr("", "note", "x"), "address.tenant"),
        (addr("-", "note", "x"), "address.tenant"),
        (addr("Acme", "note", "x"), "address.tenant"),
        (addr("acme", "setting", "x"), "address.tenant"),
        (addr("", "nothing", "x"), "address.kind"),
        (addr("", "Setting", "x"), "address.kind"),
        (addr("", "setting", "a/../b"), "address.id[1]"),
        (addr("", "setting", "a//b"), "address.id[1]"),
        (addr("", "setting", ""), "address.id[0]"),
        // `:` is for a part of an id, between two other characters, one at a time (record 0060).
        (addr("", "setting", "a/b::c"), "address.id[1]"),
        (addr("", "setting", ":a"), "address.id[0]"),
        (addr("a:b", "note", "x"), "address.tenant"),
    ];
    for (a, path) in cases {
        refused(
            get(&w, a.clone()).await,
            ErrorCode::InvalidArgument,
            "address",
            path,
        )
        .with_context(|| format!("{a:?}"))?;
    }
    // A whole address above 300 bytes, each part valid.
    let id = format!("{}/{}/{}", "a".repeat(128), "b".repeat(128), "c".repeat(40));
    refused(
        get(&w, addr("", "setting", &id)).await,
        ErrorCode::InvalidArgument,
        "address",
        "address",
    )
    .context("a long address")?;
    refused(
        write(
            &w,
            vec![op(WireVerb::CREATE, addr("", "note", "x"), b"v", 0)],
            "",
        )
        .await,
        ErrorCode::InvalidArgument,
        "address",
        "operations[0].address.tenant",
    )
    .context("a write's address")
}

/// A kind of either scope (record 0030, the owner's Q40 1A): an address of it names a tenant or none. With none the item is the
/// scope's, under the key `<scope>/-/<kind>/<id>` that a kind of the scope has; with one it is the tenant's, and the two are apart. `-`
/// and a tenant that is not a part are still refused, a kind of a tenant still refuses none, and a kind of the scope still refuses one.
async fn either_scope(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    write(
        &w,
        vec![op(WireVerb::CREATE, addr("", "wrap", "k"), b"none", 0)],
        "",
    )
    .await
    .context("a write with no tenant")?;
    write(
        &w,
        vec![op(WireVerb::CREATE, addr("acme", "wrap", "k"), b"acme", 0)],
        "tenant:acme",
    )
    .await
    .context("a write with a tenant")?;
    for (tenant, value) in [("", &b"none"[..]), ("acme", &b"acme"[..])] {
        let g = get(&w, addr(tenant, "wrap", "k"))
            .await
            .with_context(|| format!("the get in {tenant:?}"))?;
        let item = g.item.as_option().context("no item")?;
        let got = item.address.as_option().map(|a| a.tenant.as_str());
        ensure!(
            item.value == value && item.version == 1 && got == Some(tenant),
            "the item in {tenant:?}: {item:?}"
        );
    }
    let items = ItemServiceClient::new(h.store.transport(), h.store.config());
    for (key, value) in [
        (format!("{}/-/wrap/k", h.scope), &b"none"[..]),
        (format!("{}/acme/wrap/k", h.scope), &b"acme"[..]),
    ] {
        let r = items
            .get(ItemGetRequest {
                key: key.clone().into_bytes(),
                linearizable: true,
                ..ItemGetRequest::default()
            })
            .await
            .with_context(|| format!("the driver has no {key}"))?
            .into_owned();
        let item = r.item.as_option().context("no item")?;
        ensure!(item.value == value, "the value at {key}");
    }
    // A delete with no tenant leaves the tenant's item.
    write(
        &w,
        vec![op(WireVerb::DELETE, addr("", "wrap", "k"), b"", 0)],
        "",
    )
    .await
    .context("a delete with no tenant")?;
    refused(
        get(&w, addr("", "wrap", "k")).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
    .context("the item with no tenant after its delete")?;
    get(&w, addr("acme", "wrap", "k"))
        .await
        .context("the tenant's item after the delete of the other")?;
    for (a, path) in [
        (addr("-", "wrap", "x"), "address.tenant"),
        (addr("Acme", "wrap", "x"), "address.tenant"),
        (addr("a/b", "wrap", "x"), "address.tenant"),
        (addr("", "note", "x"), "address.tenant"),
        (addr("acme", "setting", "x"), "address.tenant"),
    ] {
        refused(
            get(&w, a.clone()).await,
            ErrorCode::InvalidArgument,
            "address",
            path,
        )
        .with_context(|| format!("{a:?}"))?;
    }
    for (a, auth) in [
        (addr("", "note", "x"), ""),
        (addr("acme", "setting", "x"), "tenant:acme"),
        (addr("-", "wrap", "x"), ""),
    ] {
        refused(
            write(&w, vec![op(WireVerb::CREATE, a.clone(), b"v", 0)], auth).await,
            ErrorCode::InvalidArgument,
            "address",
            "operations[0].address.tenant",
        )
        .with_context(|| format!("a write to {a:?}"))?;
    }
    // The typed client: the same kind with no tenant (whose item `k` is deleted above) and with a tenant of its own, each listed apart.
    let s: State<Wrap> = State::from_client(h.writer());
    let v = IndexEntry {
        name: "n".into(),
        value: b"typed".to_vec(),
        ..IndexEntry::default()
    };
    for tenant in ["", "globex"] {
        let opts = WriteOpts {
            authorization: if tenant.is_empty() {
                Vec::new()
            } else {
                format!("tenant:{tenant}").into_bytes()
            },
            ..WriteOpts::default()
        };
        let made = s
            .create(tenant, "t", &v, &opts)
            .await
            .with_context(|| format!("a typed create in {tenant:?}"))?;
        ensure!(
            made.tenant == tenant && made.version == 1,
            "created {made:?}"
        );
        let got = s.get(tenant, "t").await?;
        ensure!(got.tenant == tenant && got.value == v, "got {got:?}");
        let (items, _) = s.list(tenant, None).await?;
        let ids: Vec<_> = items.iter().map(|i| i.id.as_str()).collect();
        ensure!(ids == ["t"], "typed listing in {tenant:?}: {ids:?}");
    }
    Ok(())
}

/// The kit's kind of either scope, typed.
struct Wrap;

impl client::Kind for Wrap {
    type Value = IndexEntry;
    const SEGMENT: &'static str = "wrap";
}

/// The key at the driver is `<scope>/<tenant | ->/<kind>/<id>`, byte for byte what sluis's store@ wrote.
async fn driver_key(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    write(
        &w,
        vec![op(WireVerb::CREATE, addr("", "setting", "a/b"), b"one", 0)],
        "",
    )
    .await?;
    write(
        &w,
        vec![op(WireVerb::CREATE, addr("acme", "note", "n"), b"two", 0)],
        "tenant:acme",
    )
    .await?;
    let colon = addr("", "setting", "aws:reports:admin/1");
    write(
        &w,
        vec![op(WireVerb::CREATE, colon.clone(), b"three", 0)],
        "",
    )
    .await?;
    let r = get(&w, colon).await?;
    ensure!(
        r.item.as_option().is_some_and(|i| i.value == b"three"),
        "an id with a colon is not read back"
    );
    let items = ItemServiceClient::new(h.store.transport(), h.store.config());
    for (key, value) in [
        (format!("{}/-/setting/a/b", h.scope), &b"one"[..]),
        (format!("{}/acme/note/n", h.scope), &b"two"[..]),
        (
            format!("{}/-/setting/aws:reports:admin/1", h.scope),
            &b"three"[..],
        ),
    ] {
        let r = items
            .get(ItemGetRequest {
                key: key.clone().into_bytes(),
                linearizable: true,
                ..ItemGetRequest::default()
            })
            .await
            .with_context(|| format!("the driver has no {key}"))?
            .into_owned();
        let item = r.item.as_option().context("no item")?;
        ensure!(item.value == value, "the value at {key}");
    }
    Ok(())
}

/// Two instances of different scopes over one store do not see each other's items.
async fn scopes_apart(store: &Client) -> anyhow::Result<()> {
    let one = Host::start(store).await?;
    let two = Host::start(store).await?;
    let a = addr("", "setting", "shared-id");
    write(
        &one.writer(),
        vec![op(WireVerb::CREATE, a.clone(), b"one", 0)],
        "",
    )
    .await?;
    refused(
        get(&two.writer(), a.clone()).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )?;
    write(&two.writer(), vec![op(WireVerb::CREATE, a, b"two", 0)], "")
        .await
        .context("the same address in the other scope")?;
    Ok(())
}

/// A batch is all or none (store@ `tests/store.rs`): one taken address leaves every other operation unwritten, and the refusal names
/// the operation.
async fn batch_all_or_none(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let taken = addr("", "setting", "taken");
    write(&w, vec![op(WireVerb::CREATE, taken.clone(), b"v", 0)], "").await?;
    let fresh = addr("", "setting", "fresh");
    refused(
        write(
            &w,
            vec![
                op(WireVerb::CREATE, fresh.clone(), b"v", 0),
                op(WireVerb::UPDATE, addr("", "setting", "other"), b"v", 0),
            ],
            "",
        )
        .await,
        ErrorCode::Aborted,
        "version",
        "operations[1].if_version",
    )
    .context("an update with no version in a batch")?;
    refused(
        write(
            &w,
            vec![
                op(WireVerb::CREATE, fresh.clone(), b"v", 0),
                op(WireVerb::CREATE, taken, b"v", 0),
            ],
            "",
        )
        .await,
        ErrorCode::AlreadyExists,
        "taken",
        "operations[1].address",
    )
    .context("a batch with a taken address")?;
    refused(
        get(&w, fresh.clone()).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
    .context("the other operation was written")?;
    let r = write(
        &w,
        vec![
            op(WireVerb::CREATE, fresh, b"v", 0),
            op(WireVerb::CREATE, addr("", "setting", "fresh-2"), b"v", 0),
        ],
        "",
    )
    .await?;
    ensure!(
        r.items.len() == 2,
        "a batch of two answered {} items",
        r.items.len()
    );
    Ok(())
}

/// The shape of a batch: at least one and at most 64 operations, a known verb, an address once, and one storage class.
async fn batch_shape(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    refused(
        write(&w, vec![], "").await,
        ErrorCode::InvalidArgument,
        "batch",
        "operations",
    )
    .context("an empty batch")?;
    let many: Vec<_> = (0..65)
        .map(|i| {
            op(
                WireVerb::CREATE,
                addr("", "setting", &format!("m{i}")),
                b"v",
                0,
            )
        })
        .collect();
    refused(
        write(&w, many, "").await,
        ErrorCode::InvalidArgument,
        "batch",
        "operations",
    )
    .context("65 operations")?;
    let full: Vec<_> = (0..64)
        .map(|i| {
            op(
                WireVerb::CREATE,
                addr("", "setting", &format!("m{i}")),
                b"v",
                0,
            )
        })
        .collect();
    write(&w, full, "").await.context("64 operations")?;
    refused(
        write(
            &w,
            vec![op(
                WireVerb::VERB_UNSPECIFIED,
                addr("", "setting", "v"),
                b"v",
                0,
            )],
            "",
        )
        .await,
        ErrorCode::InvalidArgument,
        "batch",
        "operations[0].verb",
    )
    .context("no verb")?;
    let a = addr("", "setting", "twice");
    refused(
        write(
            &w,
            vec![
                op(WireVerb::APPLY, a.clone(), b"v", 0),
                op(WireVerb::APPLY, a, b"v", 0),
            ],
            "",
        )
        .await,
        ErrorCode::InvalidArgument,
        "batch",
        "operations[1].address",
    )
    .context("one address twice")?;
    refused(
        write(
            &w,
            vec![
                op(WireVerb::APPLY, addr("acme", "note", "n"), b"v", 0),
                op(WireVerb::APPLY, addr("acme", "ticket", "t"), b"v", 0),
            ],
            "tenant:acme",
        )
        .await,
        ErrorCode::InvalidArgument,
        "batch",
        "operations[1].address",
    )
    .context("two classes")
}

/// Only a declared index is written, and an item carries its entries.
async fn indexes(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let mut o = op(WireVerb::CREATE, addr("acme", "note", "i"), b"v", 0);
    o.indexes = vec![IndexEntry {
        name: "by-colour".into(),
        value: b"red".to_vec(),
        ..IndexEntry::default()
    }];
    refused(
        write(&w, vec![o.clone()], "tenant:acme").await,
        ErrorCode::InvalidArgument,
        "index",
        "operations[0].indexes[0]",
    )?;
    o.indexes[0].name = "by-owner".into();
    let r = write(&w, vec![o], "tenant:acme").await?;
    ensure!(
        r.items[0].indexes.len() == 1 && r.items[0].indexes[0].name == "by-owner",
        "the item as written: {:?}",
        r.items[0]
    );
    let g = get(&w, addr("acme", "note", "i")).await?;
    let item = g.item.as_option().context("no item")?;
    ensure!(
        item.indexes.len() == 1 && item.indexes[0].value == b"red",
        "the item read: {item:?}"
    );
    Ok(())
}

/// A sealed kind carries the form of a seal envelope; the block never opens it.
async fn sealed(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let a = addr("acme", "vault", "v");
    refused(
        write(
            &w,
            vec![op(WireVerb::CREATE, a.clone(), b"plain text", 0)],
            "tenant:acme",
        )
        .await,
        ErrorCode::InvalidArgument,
        "schema",
        "operations[0].value",
    )
    .context("a value that is no envelope")?;
    let mut envelope = vec![0u8; 34];
    envelope[0] = 2;
    refused(
        write(
            &w,
            vec![op(WireVerb::CREATE, a.clone(), &envelope, 0)],
            "tenant:acme",
        )
        .await,
        ErrorCode::InvalidArgument,
        "schema",
        "operations[0].value",
    )
    .context("an envelope of another version")?;
    envelope[0] = 1;
    envelope[1] = 1;
    write(
        &w,
        vec![op(WireVerb::CREATE, a, &envelope, 0)],
        "tenant:acme",
    )
    .await
    .context("an envelope")?;
    Ok(())
}

/// The host's values hook refuses a value with `schema`.
async fn values(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    refused(
        write(
            &w,
            vec![op(
                WireVerb::CREATE,
                addr("", "setting", "v"),
                REFUSED_VALUE,
                0,
            )],
            "",
        )
        .await,
        ErrorCode::InvalidArgument,
        "schema",
        "operations[0].value",
    )
}

/// Config and secret kinds are read only.
async fn read_only(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    for kind in ["plan", "token"] {
        refused(
            write(
                &w,
                vec![op(WireVerb::APPLY, addr("", kind, "x"), b"v", 0)],
                "",
            )
            .await,
            ErrorCode::PermissionDenied,
            "rule",
            "",
        )
        .with_context(|| format!("a write of {kind}"))?;
    }
    Ok(())
}

/// Describe gives the registry in force and who declared each kind, to a caller the rules allow.
async fn describe(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    refused(
        h.writer().describe(DescribeRequest::default()).await,
        ErrorCode::PermissionDenied,
        "kit-rule",
        "",
    )
    .context("a caller the rules do not allow")?;
    let r = h
        .rpc(Some(READER))
        .describe(DescribeRequest::default())
        .await?
        .into_owned();
    let got: Vec<(String, String)> = r
        .kinds
        .iter()
        .map(|k| {
            (
                k.kind
                    .as_option()
                    .map(|k| k.segment.clone())
                    .unwrap_or_default(),
                k.declared_by.clone(),
            )
        })
        .collect();
    let want: Vec<(String, String)> = declaration()
        .kinds
        .iter()
        .map(|k| (k.segment.clone(), "state-kit".to_owned()))
        .collect();
    ensure!(got == want, "described {got:?}");
    Ok(())
}

/// A Protobuf message for the typed client: the kit's values are `IndexEntry` messages, which every crate has.
struct Typed;

impl client::Kind for Typed {
    type Value = IndexEntry;
    const SEGMENT: &'static str = "setting";
}

/// The typed client: create, get, update, a stale update, delete.
async fn typed(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let s: State<Typed> = State::from_client(h.writer());
    let opts = WriteOpts::default();
    let v = IndexEntry {
        name: "n".into(),
        value: b"one".to_vec(),
        ..IndexEntry::default()
    };
    let made = s.create("", "typed", &v, &opts).await?;
    ensure!(made.version == 1 && made.value == v, "created {made:?}");
    ensure!(
        matches!(
            s.create("", "typed", &v, &opts).await,
            Err(client::Error::Exists)
        ),
        "a second create"
    );
    let got = s.get("", "typed").await?;
    ensure!(got.value == v && got.id == "typed", "got {got:?}");
    let mut v2 = v.clone();
    v2.value = b"two".to_vec();
    let up = s.update("", "typed", &v2, 1, &opts).await?;
    ensure!(up.version == 2, "updated {up:?}");
    ensure!(
        matches!(
            s.update("", "typed", &v2, 1, &opts).await,
            Err(client::Error::Version)
        ),
        "a stale update"
    );
    ensure!(
        matches!(
            s.get_with(
                "",
                "typed",
                crate::atoom::state::v1alpha1::Consistency::LINEARIZABLE,
                2
            )
            .await,
            Err(client::Error::Unchanged)
        ),
        "unchanged"
    );
    ensure!(
        matches!(s.get("", "Bad").await, Err(client::Error::Address(_))),
        "a bad id is refused before the call"
    );
    s.delete("", "typed", 2, &opts).await?;
    ensure!(
        matches!(s.get("", "typed").await, Err(client::Error::NotFound)),
        "deleted"
    );
    Ok(())
}
