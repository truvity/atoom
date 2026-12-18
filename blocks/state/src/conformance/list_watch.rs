//! The cases of the kit for `List` and `Watch` (record 0028, "The kit": list then watch with no gap, the epoch refusal, the catching-up
//! claim), taken from sluis store@'s tests of its listing (`tests/store.rs`) and of its watch (`tests/watch.rs`, `tests/watch_client.rs`)
//! and made generic. Each case names the test it was taken from.
//!
//! A case that needs the store to misbehave (to be down, to lag, to hold its tail back, to show another log) binds the block to a
//! [`Rig`]: an item service of the kit, in this process, in front of the kit's store, which forwards every call and can be told to
//! misbehave. Nothing of the store driver itself is changed: what the rig does is what a driver may do within its contract.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use atoom_socket::{Client, Transport};
use atoom_store::atoom::store::v1alpha1::{
    AddRequest, AddResponse, CapabilitiesRequest, CapabilitiesResponse, ItemGetRequest,
    ItemGetResponse, ItemService, ItemServiceClient, ItemServiceExt, QueryRequest, QueryResponse,
    TailLogRequest, TailLogResponse, TransactRequest, TransactResponse,
};
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream,
};

use super::cases::{
    ALICE, BOB, Host, READER, Setup, TUNER, WATCHER, addr, get, op, refused, write,
};
use super::{Case, run_case};
use crate::atoom::common::v1alpha1::IndexEntry;
use crate::atoom::state::v1alpha1::{
    ChangeType, Consistency, ListRequest, ListResponse, Operation, StateServiceClient,
    Verb as WireVerb, WatchRequest, WatchResponse,
};
use crate::client::{self, Backoff, Event, ResumePoint, ResyncCause, State, WatchOpts, WriteOpts};
use crate::hooks;

/// A short silence: what a test waits to say that nothing more came.
const SHORT: Duration = Duration::from_millis(400);

/// The watchable temp kind of the scope that most cases write and watch.
const SIGNAL: &str = "signal";

/// Runs the cases of `List` and `Watch` against a store driver reached through `store`. Each case is boxed: the futures of the cases
/// together are larger than the stack of a test's thread.
pub(super) async fn suite(store: &Client) -> Vec<Case> {
    vec![
        // List
        run_case("list_pages_are_bound", Box::pin(list_pages(store))).await,
        run_case("list_by_declared_index", Box::pin(list_by_index(store))).await,
        run_case("self_scoped_listing", Box::pin(self_scoped(store))).await,
        run_case(
            "self_scoped_ids_checked_by_the_block",
            Box::pin(self_scoped_ids(store)),
        )
        .await,
        run_case(
            "own_ids_by_the_rules",
            Box::pin(own_ids_by_the_rules(store)),
        )
        .await,
        run_case(
            "either_scope_listed_and_watched",
            Box::pin(either_scope(store)),
        )
        .await,
        run_case(
            "list_consistency_reaches_the_store",
            Box::pin(consistency(store)),
        )
        .await,
        run_case("list_names_the_position", Box::pin(list_position(store))).await,
        run_case(
            "list_and_watch_name_the_epoch",
            Box::pin(epoch_named(store)),
        )
        .await,
        // Watch
        run_case(
            "watch_state_at_delivery",
            Box::pin(state_at_delivery(store)),
        )
        .await,
        run_case(
            "watch_state_at_delivery_one_row_per_run",
            Box::pin(state_at_delivery_one_row_per_run(store)),
        )
        .await,
        run_case(
            "watch_expiry_is_a_delete",
            Box::pin(expiry_is_a_delete(store)),
        )
        .await,
        run_case("watch_idle_bookmark", Box::pin(idle_bookmark(store))).await,
        run_case(
            "watch_caught_up_at_the_head",
            Box::pin(caught_up_at_once(store)),
        )
        .await,
        run_case("watch_from_now_never_claims", Box::pin(from_now(store))).await,
        run_case(
            "watch_claim_renewed_when_idle",
            Box::pin(renewed_idle(store)),
        )
        .await,
        run_case(
            "watch_claim_renewed_when_busy",
            Box::pin(renewed_busy(store)),
        )
        .await,
        run_case("watch_behind_the_head", Box::pin(behind_the_head(store))).await,
        run_case(
            "watch_writes_during_catch_up",
            Box::pin(during_catch_up(store)),
        )
        .await,
        run_case(
            "watch_head_read_linearizably",
            Box::pin(head_linearizable(store)),
        )
        .await,
        run_case("watch_lagging_log", Box::pin(lagging_log(store))).await,
        run_case("watch_limit_per_caller", Box::pin(watch_limit(store))).await,
        run_case("watch_point_not_held", Box::pin(point_not_held(store))).await,
        run_case("watch_point_of_another_log", Box::pin(another_log(store))).await,
        run_case("watch_log_with_no_epoch", Box::pin(no_epoch(store))).await,
        run_case("watch_kind_with_no_log", Box::pin(no_log(store))).await,
        run_case(
            "watch_refused_like_a_read",
            Box::pin(refused_like_a_read(store)),
        )
        .await,
        run_case(
            "watch_delete_and_re_creation",
            Box::pin(delete_and_re_create(store)),
        )
        .await,
        // The typed client
        run_case("typed_list", Box::pin(typed_list(store))).await,
        run_case(
            "typed_watch_follows_and_resumes",
            Box::pin(typed_follow(store)),
        )
        .await,
        run_case("typed_watch_expired_point", Box::pin(typed_expired(store))).await,
        run_case(
            "typed_watch_delete_and_idle_point",
            Box::pin(typed_delete(store)),
        )
        .await,
        run_case(
            "typed_watch_pages_are_one_resync",
            Box::pin(typed_pages(store)),
        )
        .await,
        run_case(
            "typed_watch_confirmed_at_once",
            Box::pin(typed_confirmed(store)),
        )
        .await,
        run_case(
            "typed_watch_confirmed_after_rows",
            Box::pin(typed_behind(store)),
        )
        .await,
        run_case(
            "typed_watch_stops_trusting_a_tail",
            Box::pin(typed_distrust(store)),
        )
        .await,
    ]
}

// ---- helpers ----

fn with_ttl(mut o: Operation, secs: i64) -> Operation {
    o.ttl = buffa_types::google::protobuf::Duration {
        seconds: secs,
        ..Default::default()
    }
    .into();
    o
}

fn with_index(mut o: Operation, name: &str, value: &[u8]) -> Operation {
    o.indexes.push(IndexEntry {
        name: name.into(),
        value: value.to_vec(),
        ..IndexEntry::default()
    });
    o
}

/// An operation on the signal kind.
fn signal(verb: WireVerb, id: &str, value: &[u8], if_version: u64) -> Operation {
    op(verb, addr("", SIGNAL, id), value, if_version)
}

/// Writes one signal.
async fn put(h: &Host, id: &str, value: &[u8]) -> anyhow::Result<()> {
    write(&h.writer(), vec![signal(WireVerb::APPLY, id, value, 0)], "")
        .await
        .with_context(|| format!("the write of {id}"))?;
    Ok(())
}

/// Removes one signal.
async fn remove(h: &Host, id: &str) -> anyhow::Result<()> {
    write(&h.writer(), vec![signal(WireVerb::DELETE, id, b"", 0)], "")
        .await
        .with_context(|| format!("the delete of {id}"))?;
    Ok(())
}

/// Writes `n` signals `<prefix><i>`, 50 to a request, each a value the typed client decodes.
async fn write_many(h: &Host, prefix: &str, n: usize) -> anyhow::Result<()> {
    for chunk in (0..n).collect::<Vec<_>>().chunks(50) {
        let ops = chunk
            .iter()
            .map(|i| {
                signal(
                    WireVerb::CREATE,
                    &format!("{prefix}{i:04}"),
                    &buffa::Message::encode_to_vec(&value("v")),
                    0,
                )
            })
            .collect();
        write(&h.writer(), ops, "").await?;
    }
    Ok(())
}

pub(super) async fn list(
    c: &StateServiceClient<Transport>,
    r: ListRequest,
) -> Result<ListResponse, ConnectError> {
    c.list(r)
        .await
        .map(connectrpc::client::UnaryResponse::into_owned)
}

pub(super) fn listing(kind: &str, tenant: &str) -> ListRequest {
    ListRequest {
        kind: kind.into(),
        tenant: tenant.into(),
        ..ListRequest::default()
    }
}

/// The position and the epoch a listing of a kind names now: the head of the log.
async fn position(h: &Host, kind: &str) -> anyhow::Result<(u64, u64)> {
    let r = list(&h.writer(), listing(kind, ""))
        .await
        .context("the listing that names the position")?;
    Ok((r.resume_point, r.log_epoch))
}

pub(super) fn kind_of(m: &WatchResponse) -> ChangeType {
    m.r#type
        .as_known()
        .unwrap_or(ChangeType::CHANGE_TYPE_UNSPECIFIED)
}

/// The id of the item a change is about; empty for a bookmark.
pub(super) fn id_of(m: &WatchResponse) -> String {
    m.item
        .as_option()
        .and_then(|i| i.address.as_option())
        .map(|a| a.id.clone())
        .unwrap_or_default()
}

/// A watch that is open: what it said is read with a bound, so that a case never waits for ever.
pub(super) struct Watcher {
    rx: tokio::sync::mpsc::Receiver<Result<WatchResponse, ConnectError>>,
    task: tokio::task::JoinHandle<()>,
    /// A message that the opening read while it looked for a refusal.
    held: Option<WatchResponse>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Watcher {
    /// The next message within the bound, or None when the stream is quiet or ended. An error is a message. The caught-up bookmark is
    /// skipped: a case about the changes need not look for it, and a case about it reads `next_raw`.
    async fn next(&mut self, within: Duration) -> Option<Result<WatchResponse, ConnectError>> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.next_raw(left).await {
                Some(Ok(m)) if m.caught_up => {}
                other => return other,
            }
        }
    }

    /// The next message within the bound, every kind, the caught-up bookmark included.
    async fn next_raw(&mut self, within: Duration) -> Option<Result<WatchResponse, ConnectError>> {
        if let Some(m) = self.held.take() {
            return Some(Ok(m));
        }
        tokio::time::timeout(within, self.rx.recv())
            .await
            .ok()
            .flatten()
    }

    /// The next message, every kind, which must come within five seconds and must not be an error.
    async fn msg_raw(&mut self) -> anyhow::Result<WatchResponse> {
        match self.next_raw(Duration::from_secs(5)).await {
            Some(Ok(m)) => Ok(m),
            Some(Err(e)) => bail!("the watch ended: {}", e.code.as_str()),
            None => bail!("the watch said nothing in five seconds"),
        }
    }

    /// The next message but a caught-up bookmark, which must come within five seconds and must not be an error.
    pub(super) async fn msg(&mut self) -> anyhow::Result<WatchResponse> {
        match self.next(Duration::from_secs(5)).await {
            Some(Ok(m)) => Ok(m),
            Some(Err(e)) => bail!("the watch ended: {}", e.code.as_str()),
            None => bail!("the watch said nothing in five seconds"),
        }
    }

    /// True when the stream says nothing but a caught-up bookmark within `within`.
    async fn quiet(&mut self, within: Duration) -> bool {
        self.next(within).await.is_none()
    }

    /// Everything the watch says until it says it is caught up: the messages, then the bookmark.
    async fn until_caught_up(&mut self) -> anyhow::Result<(Vec<WatchResponse>, WatchResponse)> {
        let mut seen = Vec::new();
        loop {
            let m = self.msg_raw().await?;
            if kind_of(&m) == ChangeType::CHANGE_TYPE_BOOKMARK && m.caught_up {
                return Ok((seen, m));
            }
            seen.push(m);
        }
    }
}

/// Opens a watch, and waits a moment for a refusal that rides in the stream.
pub(super) async fn watch_in(
    c: &StateServiceClient<Transport>,
    kind: &str,
    tenant: &str,
    resume_point: u64,
    log_epoch: u64,
) -> Result<Watcher, ConnectError> {
    let mut stream = c
        .watch(WatchRequest {
            kind: kind.into(),
            tenant: tenant.into(),
            resume_point,
            log_epoch,
            ..WatchRequest::default()
        })
        .await?;
    let (tx, rx) = tokio::sync::mpsc::channel(1024);
    let task = tokio::spawn(async move {
        loop {
            let next = match stream.message().await {
                Ok(Some(m)) => Ok(m.to_owned_message()),
                Ok(None) => return,
                Err(e) => Err(e),
            };
            let failed = next.is_err();
            if tx.send(next).await.is_err() || failed {
                return;
            }
        }
    });
    let mut w = Watcher {
        rx,
        task,
        held: None,
    };
    match tokio::time::timeout(Duration::from_millis(150), w.rx.recv()).await {
        Ok(Some(Err(e))) => Err(e),
        Ok(Some(Ok(m))) => {
            w.held = Some(m);
            Ok(w)
        }
        _ => Ok(w),
    }
}

/// The reason of a refusal.
fn reason(e: &ConnectError) -> String {
    atoom_common::refusal::reason(e).unwrap_or_default()
}

fn path(e: &ConnectError) -> String {
    atoom_common::refusal::detail(e)
        .map(|d| d.field_path)
        .unwrap_or_default()
}

/// The refusal of a call that opens a watch must have this code and reason.
pub(super) fn watch_refused(
    r: Result<Watcher, ConnectError>,
    code: ErrorCode,
    why: &str,
) -> anyhow::Result<ConnectError> {
    match r {
        Ok(_) => bail!("the watch was opened; want {}/{why}", code.as_str()),
        Err(e) => {
            ensure!(
                e.code == code && reason(&e) == why,
                "refused {}/{}; want {}/{why}",
                e.code.as_str(),
                reason(&e),
                code.as_str()
            );
            Ok(e)
        }
    }
}

/// A rig in front of the kit's store, and a client of it to bind the block to.
pub(super) fn rig(store: &Client) -> (Client, Arc<Rig>) {
    let rig = Arc::new(Rig::new(store));
    let binding = atoom_socket::in_process_with(
        Arc::clone(&rig).register(Router::new()),
        atoom_socket::InProcessConfig::new().with_default_deadline(Duration::from_secs(600)),
    );
    (binding, rig)
}

/// A host whose stores are a rig in front of the kit's store, and the rig.
async fn rigged(store: &Client, every: Duration) -> anyhow::Result<(Host, Arc<Rig>)> {
    let (binding, rig) = self::rig(store);
    let h = Host::start_with(
        store,
        Setup {
            bookmark_every: every,
            binding: Some(binding),
            ..Setup::default()
        },
    )
    .await?;
    Ok((h, rig))
}

// ---- the rig ----

/// What the rig is told to do.
#[derive(Default)]
struct Knobs {
    /// Every call is `unavailable`.
    down: bool,
    /// Whether each query asked for a linearizable read, in order.
    queries: Vec<bool>,
    /// The log shows itself under another epoch: (the store's, the one shown). A tail asked under the shown one is asked under the
    /// store's: the log looks made again, with the same sequence numbers.
    epoch: Option<(u64, u64)>,
    /// A query that is not linearizable sees a head this far behind (a follower that lags).
    weak_lag: u64,
    /// The tail shows no row above this sequence until it is released (a replica that has not shown the last rows).
    hold_above: Option<u64>,
    /// The tail waits this long before it yields each row (zero: it does not): a tail that shows one row at a time, so that every run
    /// of a watch has one row, on every platform.
    trickle: Duration,
    /// `Capabilities` says the driver keeps no change log.
    no_tail_log: bool,
    /// `Capabilities` says the driver serves no counter (record 0041).
    no_counter: bool,
    /// `Add` answers `unimplemented`, whatever `Capabilities` says.
    add_unimplemented: bool,
    /// `Capabilities` says the driver does not serve the idempotency key of `Add` (record 0044).
    no_idempotency: bool,
    /// How many `Add` calls reached the driver with an idempotency key.
    keyed_adds: u32,
}

/// An item service in front of the kit's store: it forwards every call, and misbehaves as it is told to.
pub(super) struct Rig {
    inner: ItemServiceClient<Transport>,
    knobs: Arc<Mutex<Knobs>>,
}

impl Rig {
    fn new(store: &Client) -> Self {
        Self {
            inner: ItemServiceClient::new(store.transport(), store.config()),
            knobs: Arc::default(),
        }
    }

    fn knobs(&self) -> std::sync::MutexGuard<'_, Knobs> {
        self.knobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn down(&self) -> Result<(), ConnectError> {
        if self.knobs().down {
            return Err(atoom_common::refusal::new(
                ErrorCode::Unavailable,
                "engine",
                "",
            ));
        }
        Ok(())
    }

    fn set_down(&self, down: bool) {
        self.knobs().down = down;
    }

    fn queries(&self) -> Vec<bool> {
        self.knobs().queries.clone()
    }

    /// The log looks made again: another epoch, until [`Rig::restore`].
    async fn remake(&self, shown: impl Fn(u64) -> u64) -> anyhow::Result<()> {
        let real = self
            .inner
            .query(QueryRequest {
                prefix: b"-".to_vec(),
                page_size: 1,
                linearizable: true,
                ..QueryRequest::default()
            })
            .await?
            .into_owned()
            .log_epoch;
        self.knobs().epoch = Some((real, shown(real)));
        Ok(())
    }

    fn hold_tail_above(&self, sequence: u64) {
        self.knobs().hold_above = Some(sequence);
    }

    fn release_tail(&self) {
        self.knobs().hold_above = None;
    }

    /// The tail waits `every` before it yields each row, until it is set to zero.
    fn set_trickle(&self, every: Duration) {
        self.knobs().trickle = every;
    }

    fn set_weak_lag(&self, lag: u64) {
        self.knobs().weak_lag = lag;
    }

    /// `Capabilities` says the driver keeps no change log.
    pub(super) fn set_no_tail_log(&self) {
        self.knobs().no_tail_log = true;
    }

    /// `Capabilities` says the driver serves no counter.
    pub(super) fn set_no_counter(&self) {
        self.knobs().no_counter = true;
    }

    /// `Add` answers `unimplemented`.
    pub(super) fn set_add_unimplemented(&self) {
        self.knobs().add_unimplemented = true;
    }

    /// `Capabilities` says the driver serves no idempotency key.
    pub(super) fn set_no_idempotency(&self) {
        self.knobs().no_idempotency = true;
    }

    /// How many `Add` calls reached the driver with an idempotency key.
    pub(super) fn keyed_adds(&self) -> u32 {
        self.knobs().keyed_adds
    }
}

#[allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; the concrete type is fine
impl ItemService for Rig {
    async fn capabilities(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, CapabilitiesRequest>,
    ) -> ServiceResult<CapabilitiesResponse> {
        let mut c = self
            .inner
            .capabilities(request.to_owned_message())
            .await?
            .into_owned();
        if self.knobs().no_tail_log {
            c.tail_log = false;
        }
        if self.knobs().no_counter {
            c.counter = false;
        }
        if self.knobs().no_idempotency {
            c.counter_idempotent = false;
        }
        Response::ok(c)
    }

    async fn get(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ItemGetRequest>,
    ) -> ServiceResult<ItemGetResponse> {
        self.down()?;
        Response::ok(
            self.inner
                .get(request.to_owned_message())
                .await?
                .into_owned(),
        )
    }

    async fn query(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, QueryRequest>,
    ) -> ServiceResult<QueryResponse> {
        let q = request.to_owned_message();
        self.knobs().queries.push(q.linearizable);
        self.down()?;
        let linearizable = q.linearizable;
        let mut r = self.inner.query(q).await?.into_owned();
        let k = self.knobs();
        if let Some((_, shown)) = k.epoch {
            r.log_epoch = shown;
        }
        if !linearizable {
            r.log_head = r.log_head.saturating_sub(k.weak_lag);
        }
        drop(k);
        Response::ok(r)
    }

    async fn transact(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, TransactRequest>,
    ) -> ServiceResult<TransactResponse> {
        self.down()?;
        Response::ok(
            self.inner
                .transact(request.to_owned_message())
                .await?
                .into_owned(),
        )
    }

    async fn add(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, AddRequest>,
    ) -> ServiceResult<AddResponse> {
        self.down()?;
        if !request.idempotency_key.is_empty() {
            self.knobs().keyed_adds += 1;
        }
        if self.knobs().add_unimplemented {
            return Err(ConnectError::new(
                ErrorCode::Unimplemented,
                "the driver serves no counter",
            ));
        }
        Response::ok(
            self.inner
                .add(request.to_owned_message())
                .await?
                .into_owned(),
        )
    }

    async fn tail_log(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, TailLogRequest>,
    ) -> ServiceResult<ServiceStream<TailLogResponse>> {
        self.down()?;
        let mut req = request.to_owned_message();
        if let Some((real, shown)) = self.knobs().epoch
            && req.log_epoch == shown
        {
            req.log_epoch = real;
        }
        let rows = self.inner.tail_log(req).await?;
        let knobs = Arc::clone(&self.knobs);
        Response::stream_ok(Box::pin(futures::stream::unfold(
            Some(rows),
            move |state| {
                let knobs = Arc::clone(&knobs);
                async move {
                    let mut rows = state?;
                    match rows.message().await {
                        Ok(Some(m)) => {
                            let row = m.to_owned_message();
                            let trickle = knobs
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .trickle;
                            if !trickle.is_zero() {
                                tokio::time::sleep(trickle).await;
                            }
                            // A row above the hold waits for the release; the rows after it wait behind it, in order.
                            loop {
                                let held = knobs
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .hold_above
                                    .is_some_and(|h| row.sequence > h);
                                if !held {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                            Some((Ok(row), Some(rows)))
                        }
                        Ok(None) => None,
                        Err(e) => Some((Err(e), None)),
                    }
                }
            },
        )))
    }
}

// ---- List ----

/// The pages of a listing are bound to the query, the caller and the clock (store@ `tests/store.rs`,
/// `list_pages_are_bound_to_the_query_the_caller_and_the_clock`): the pages give every item once and in order, the last page has no
/// token, a token of another tenant, another caller, garbage or after five minutes is `schema`, a page size above the maximum is cut
/// and a negative one refused.
async fn list_pages(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    for i in 0..5 {
        write(
            &w,
            vec![op(
                WireVerb::CREATE,
                addr("acme", "note", &format!("p{i}")),
                b"v",
                0,
            )],
            "tenant:acme",
        )
        .await?;
    }
    write(
        &w,
        vec![op(
            WireVerb::CREATE,
            addr("globex", "note", "other"),
            b"v",
            0,
        )],
        "tenant:globex",
    )
    .await?;
    let page = |tenant: &str, token: &str| ListRequest {
        kind: "note".into(),
        tenant: tenant.into(),
        page_size: 2,
        page_token: token.into(),
        ..ListRequest::default()
    };
    let (mut ids, mut token) = (Vec::new(), String::new());
    for _ in 0..3 {
        let r = list(&w, page("acme", &token)).await?;
        ids.extend(r.items.iter().map(id_of_item));
        token = r.next_page_token;
    }
    ensure!(ids == ["p0", "p1", "p2", "p3", "p4"], "pages: {ids:?}");
    ensure!(token.is_empty(), "the last page has a token");

    let first = list(&w, page("acme", "")).await?.next_page_token;
    for (what, r) in [
        ("another tenant", list(&w, page("globex", &first)).await),
        ("garbage", list(&w, page("acme", "not-a-token")).await),
        (
            "another caller",
            list(&h.rpc(Some(WATCHER)), page("acme", &first)).await,
        ),
    ] {
        refused(r, ErrorCode::InvalidArgument, "schema", "page_token").context(what)?;
    }
    list(&w, page("acme", &first))
        .await
        .context("the token of the caller and the query")?;
    h.advance(Duration::from_secs(301));
    refused(
        list(&w, page("acme", &first)).await,
        ErrorCode::InvalidArgument,
        "schema",
        "page_token",
    )
    .context("a token after its time")?;
    let mut big = page("acme", "");
    big.page_size = 100_000;
    ensure!(
        list(&w, big).await?.items.len() == 5,
        "a page above the maximum is not cut"
    );
    let mut neg = page("acme", "");
    neg.page_size = -1;
    refused(
        list(&w, neg).await,
        ErrorCode::InvalidArgument,
        "schema",
        "page_size",
    )
}

fn id_of_item(i: &crate::atoom::state::v1alpha1::Item) -> String {
    i.address
        .as_option()
        .map(|a| a.id.clone())
        .unwrap_or_default()
}

/// Only a declared index is listed by (store@ `tests/store.rs`, `only_declared_indexes_are_taken_and_listed_by`): the listing by an
/// index gives the items that carry its entry, an index the kind does not declare is refused, and no index lists the tenant's items.
async fn list_by_index(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let n = |id: &str, owner: &[u8]| {
        with_index(
            op(WireVerb::CREATE, addr("acme", "note", id), b"v", 0),
            "by-owner",
            owner,
        )
    };
    write(&w, vec![n("c1", b"s1")], "tenant:acme").await?;
    write(&w, vec![n("c2", b"s2")], "tenant:acme").await?;
    let by = |index: &str, value: &[u8]| ListRequest {
        kind: "note".into(),
        tenant: "acme".into(),
        index: index.into(),
        index_value: value.to_vec(),
        ..ListRequest::default()
    };
    let hit = list(&w, by("by-owner", b"s2")).await?;
    ensure!(
        hit.items.len() == 1 && id_of_item(&hit.items[0]) == "c2",
        "by the index: {:?}",
        hit.items
    );
    refused(
        list(&w, by("by-colour", b"red")).await,
        ErrorCode::InvalidArgument,
        "index",
        "index",
    )?;
    ensure!(
        list(&w, by("", b"")).await?.items.len() == 2,
        "the tenant's items"
    );
    Ok(())
}

/// A kind of either scope (record 0030) is listed and watched in a tenant and with none, each apart: a listing or a watch with no
/// tenant sees the items written with none (the scope's `-` slot) and no tenant's, and one with a tenant sees that tenant's only.
async fn either_scope(store: &Client) -> anyhow::Result<()> {
    const WRAP: &str = "wrap";
    let h = Host::start(store).await?;
    let w = h.writer();
    let wrap = |tenant: &str, id: &str| op(WireVerb::CREATE, addr(tenant, WRAP, id), b"v", 0);
    let auth = |tenant: &str| {
        if tenant.is_empty() {
            String::new()
        } else {
            format!("tenant:{tenant}")
        }
    };
    let listed = |tenant: &'static str| {
        let w = w.clone();
        async move {
            let r = list(&w, listing(WRAP, tenant))
                .await
                .with_context(|| format!("the listing in {tenant:?}"))?;
            anyhow::Ok((r.items.iter().map(id_of_item).collect::<Vec<_>>(), r))
        }
    };
    for (tenant, id) in [("", "n1"), ("acme", "a1"), ("", "n2"), ("globex", "g1")] {
        write(&w, vec![wrap(tenant, id)], &auth(tenant)).await?;
    }
    let (none, at) = listed("").await?;
    ensure!(none == ["n1", "n2"], "listed with no tenant: {none:?}");
    ensure!(
        at.items
            .iter()
            .all(|i| i.address.as_option().is_some_and(|a| a.tenant.is_empty())),
        "an item listed with no tenant names one"
    );
    let (acme, at_acme) = listed("acme").await?;
    ensure!(acme == ["a1"], "listed in acme: {acme:?}");
    ensure!(
        at.resume_point >= 1 && at_acme.resume_point >= 1,
        "a listing of a watchable kind names its position"
    );

    let mut with_none = watch_in(&w, WRAP, "", at.resume_point, at.log_epoch)
        .await
        .context("a watch with no tenant")?;
    let mut in_acme = watch_in(&w, WRAP, "acme", at_acme.resume_point, at_acme.log_epoch)
        .await
        .context("a watch in acme")?;
    for (tenant, id) in [("acme", "a2"), ("", "n3"), ("globex", "g2"), ("", "n4")] {
        write(&w, vec![wrap(tenant, id)], &auth(tenant)).await?;
    }
    for (what, wt, want) in [
        ("with no tenant", &mut with_none, ["n3", "n4"].as_slice()),
        ("in acme", &mut in_acme, ["a2"].as_slice()),
    ] {
        let mut seen = Vec::new();
        for _ in want {
            let m = wt
                .msg()
                .await
                .with_context(|| format!("the watch {what}"))?;
            ensure!(
                kind_of(&m) == ChangeType::CHANGE_TYPE_PUT,
                "the watch {what}: {m:?}"
            );
            seen.push(id_of(&m));
        }
        ensure!(seen == want, "watched {what}: {seen:?}");
        ensure!(wt.quiet(SHORT).await, "the watch {what} saw another slot");
    }
    Ok(())
}

/// A self-scoped kind lists and watches the caller's own ids only (store@ `tests/store.rs`,
/// `a_self_scoped_list_shows_the_callers_own_ids_only`); its index cannot be narrowed to them and is refused.
async fn self_scoped(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    for who in [ALICE, BOB] {
        for i in 0..2 {
            write(
                &h.rpc(Some(who)),
                vec![op(
                    WireVerb::CREATE,
                    addr("", "claim", &format!("{who}/j{i}")),
                    b"h",
                    0,
                )],
                "",
            )
            .await
            .with_context(|| format!("{who} writes"))?;
        }
    }
    refused(
        write(
            &h.rpc(Some(ALICE)),
            vec![op(WireVerb::CREATE, addr("", "claim", "bob/x"), b"h", 0)],
            "",
        )
        .await,
        ErrorCode::PermissionDenied,
        "kit-own",
        "",
    )
    .context("the rules hook checks whose")?;
    refused(
        get(&h.rpc(Some(ALICE)), addr("", "claim", "bob/j0")).await,
        ErrorCode::PermissionDenied,
        "kit-own",
        "",
    )
    .context("the rules hook checks whose id a read names")?;
    let alice = h.rpc(Some(ALICE));
    let l = list(&alice, listing("claim", "")).await?;
    let ids: Vec<_> = l.items.iter().map(id_of_item).collect();
    ensure!(ids == ["alice/j0", "alice/j1"], "alice lists {ids:?}");
    let mut by = listing("claim", "");
    by.index = "by-holder".into();
    refused(
        list(&alice, by).await,
        ErrorCode::PermissionDenied,
        "rule",
        "index",
    )
    .context("an index cannot be narrowed to the caller's ids")?;
    // A watch of the kind is narrowed the same way: a change of bob's is not alice's.
    let mut w = watch_in(&alice, "claim", "", 0, 0).await?;
    write(
        &h.rpc(Some(BOB)),
        vec![op(WireVerb::CREATE, addr("", "claim", "bob/j9"), b"h", 0)],
        "",
    )
    .await?;
    write(
        &alice,
        vec![op(WireVerb::CREATE, addr("", "claim", "alice/j9"), b"h", 0)],
        "",
    )
    .await?;
    loop {
        let m = w.msg().await?;
        if kind_of(&m) == ChangeType::CHANGE_TYPE_PUT {
            ensure!(id_of(&m) == "alice/j9", "alice watched {}", id_of(&m));
            break;
        }
    }
    ensure!(w.quiet(SHORT).await, "more after alice's change");
    Ok(())
}

/// A self-scoped kind keeps every caller to its own ids even under a host whose rules hook allows every call as asked (record 0031):
/// the block itself refuses a `Get` and a write of another caller's id at the id, as it narrows a listing.
async fn self_scoped_ids(store: &Client) -> anyhow::Result<()> {
    let h = Host::start_with(
        store,
        Setup {
            allow_all: true,
            ..Setup::default()
        },
    )
    .await?;
    let (alice, bob) = (h.rpc(Some(ALICE)), h.rpc(Some(BOB)));
    write(
        &bob,
        vec![op(WireVerb::CREATE, addr("", "claim", "bob/k"), b"h", 0)],
        "",
    )
    .await
    .context("bob writes his own id")?;
    write(
        &alice,
        vec![op(WireVerb::CREATE, addr("", "claim", "alice/k"), b"h", 0)],
        "",
    )
    .await
    .context("alice writes her own id")?;
    get(&alice, addr("", "claim", "alice/k"))
        .await
        .context("alice reads her own id")?;
    refused(
        get(&alice, addr("", "claim", "bob/k")).await,
        ErrorCode::PermissionDenied,
        "rule",
        "address.id",
    )
    .context("a read of another's id")?;
    for verb in [
        WireVerb::CREATE,
        WireVerb::UPDATE,
        WireVerb::APPLY,
        WireVerb::DELETE,
    ] {
        refused(
            write(
                &alice,
                vec![op(verb, addr("", "claim", "bob/k"), b"x", 0)],
                "",
            )
            .await,
            ErrorCode::PermissionDenied,
            "rule",
            "operations[0].address.id",
        )
        .with_context(|| format!("{verb:?} of another's id"))?;
    }
    let held = get(&bob, addr("", "claim", "bob/k")).await?;
    ensure!(
        held.item.as_option().map(|i| i.value.as_slice()) == Some(b"h"),
        "bob's item changed"
    );
    Ok(())
}

/// The rules hook allows a caller its own ids only on a kind that is not self-scoped (record 0031; sluis's rule of a caller, a kind and
/// a verb bound to the caller's own ids, `store_self_scoped_for`): the block refuses a get and a write of another id at the id, lists
/// and watches the caller's own ids only, and refuses a listing by an index; another caller of the same kind sees every id.
async fn own_ids_by_the_rules(store: &Client) -> anyhow::Result<()> {
    const T: &str = "t1";
    const AUTH: &str = "tenant:t1";
    let h = Host::start(store).await?;
    let tuner = h.rpc(Some(TUNER));
    let w = h.writer();
    write(
        &tuner,
        vec![op(WireVerb::CREATE, addr(T, "note", "tuner/a"), b"v", 0)],
        AUTH,
    )
    .await
    .context("the tuner writes its own id")?;
    write(
        &w,
        vec![
            op(WireVerb::CREATE, addr(T, "note", "writer/x"), b"v", 0),
            op(WireVerb::CREATE, addr(T, "note", "tuner/b"), b"v", 0),
        ],
        AUTH,
    )
    .await
    .context("the writer writes any id")?;
    refused(
        write(
            &tuner,
            vec![
                op(WireVerb::APPLY, addr(T, "note", "tuner/c"), b"v", 0),
                op(WireVerb::APPLY, addr(T, "note", "writer/y"), b"v", 0),
            ],
            AUTH,
        )
        .await,
        ErrorCode::PermissionDenied,
        "rule",
        "operations[1].address.id",
    )
    .context("a write of another id")?;
    ensure!(
        get(&w, addr(T, "note", "tuner/c")).await.is_err(),
        "the refused batch wrote its first operation"
    );
    refused(
        write(
            &tuner,
            vec![op(WireVerb::CREATE, addr(T, "note", "tuner"), b"v", 0)],
            AUTH,
        )
        .await,
        ErrorCode::PermissionDenied,
        "rule",
        "operations[0].address.id",
    )
    .context("an id of the caller's name alone is not under it")?;
    get(&tuner, addr(T, "note", "tuner/b"))
        .await
        .context("the tuner reads its own id")?;
    refused(
        get(&tuner, addr(T, "note", "writer/x")).await,
        ErrorCode::PermissionDenied,
        "rule",
        "address.id",
    )
    .context("a get of another id")?;
    let ids: Vec<_> = list(&tuner, listing("note", T))
        .await?
        .items
        .iter()
        .map(id_of_item)
        .collect();
    ensure!(ids == ["tuner/a", "tuner/b"], "the tuner lists {ids:?}");
    let all: Vec<_> = list(&w, listing("note", T))
        .await?
        .items
        .iter()
        .map(id_of_item)
        .collect();
    ensure!(
        all == ["tuner/a", "tuner/b", "writer/x"],
        "the writer lists {all:?}"
    );
    let mut by = listing("note", T);
    by.index = "by-owner".into();
    refused(
        list(&tuner, by).await,
        ErrorCode::PermissionDenied,
        "rule",
        "index",
    )
    .context("an index cannot be narrowed to the caller's ids")?;
    let mut wt = watch_in(&tuner, "note", T, 0, 0).await?;
    write(
        &w,
        vec![
            op(WireVerb::CREATE, addr(T, "note", "writer/z"), b"v", 0),
            op(WireVerb::CREATE, addr(T, "note", "tuner/z"), b"v", 0),
        ],
        AUTH,
    )
    .await?;
    loop {
        let m = wt.msg().await?;
        if kind_of(&m) == ChangeType::CHANGE_TYPE_PUT {
            ensure!(id_of(&m) == "tuner/z", "the tuner watched {}", id_of(&m));
            break;
        }
    }
    ensure!(wt.quiet(SHORT).await, "more after the tuner's change");
    Ok(())
}

/// A listing passes the consistency it was asked for to the store (store@ `tests/store.rs`,
/// `a_listing_passes_the_consistency_it_was_asked_for_to_the_driver`): unset and FOLLOWER are the read a listing always had,
/// LINEARIZABLE is linearizable, a value this build does not know is refused and reaches no store, and a store that is down is
/// `unavailable`/`engine`, the linearizable query not retried at a weaker level.
async fn consistency(store: &Client) -> anyhow::Result<()> {
    let (h, rig) = rigged(store, crate::BOOKMARK_EVERY).await?;
    let w = h.writer();
    let ask = |c: Option<Consistency>| ListRequest {
        kind: SIGNAL.into(),
        consistency: c.map(Into::into).unwrap_or_default(),
        ..ListRequest::default()
    };
    for (c, want) in [
        (None, false),
        (Some(Consistency::FOLLOWER), false),
        (Some(Consistency::LINEARIZABLE), true),
    ] {
        let before = rig.queries().len();
        list(&w, ask(c)).await?;
        let qs = rig.queries();
        ensure!(
            qs.len() == before + 1,
            "{c:?}: {} queries",
            qs.len() - before
        );
        ensure!(qs[before] == want, "{c:?}: linearizable {}", qs[before]);
    }
    let before = rig.queries().len();
    refused(
        list(
            &w,
            ListRequest {
                kind: SIGNAL.into(),
                consistency: 99.into(),
                ..ListRequest::default()
            },
        )
        .await,
        ErrorCode::InvalidArgument,
        "schema",
        "consistency",
    )?;
    ensure!(
        rig.queries().len() == before,
        "a refused value reached the store"
    );
    rig.set_down(true);
    refused(
        list(&w, ask(Some(Consistency::LINEARIZABLE))).await,
        ErrorCode::Unavailable,
        "engine",
        "",
    )?;
    ensure!(
        rig.queries().last() == Some(&true),
        "the query that failed was not the linearizable one"
    );
    Ok(())
}

/// A listing names the position of its snapshot, the same on every page, and a watch from it gives every change after the listing
/// (store@ `tests/watch.rs`, `a_listing_names_the_position_to_watch_from`); a kind that is not watchable names none.
async fn list_position(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    put(&h, "a", b"v").await?;
    put(&h, "b", b"v").await?;
    let page = |token: &str| ListRequest {
        kind: SIGNAL.into(),
        page_size: 1,
        page_token: token.into(),
        ..ListRequest::default()
    };
    let first = list(&w, page("")).await?;
    ensure!(
        first.items.len() == 1 && !first.next_page_token.is_empty(),
        "the first page"
    );
    ensure!(
        first.resume_point >= 2 && first.log_epoch != 0,
        "the position {}/{}",
        first.log_epoch,
        first.resume_point
    );
    // A write between the pages does not move the position of the listing.
    put(&h, "c", b"v").await?;
    let second = list(&w, page(&first.next_page_token)).await?;
    ensure!(
        (second.resume_point, second.log_epoch) == (first.resume_point, first.log_epoch),
        "every page of one listing names the same position"
    );
    let mut wt = watch_in(&w, SIGNAL, "", first.resume_point, first.log_epoch).await?;
    let m = wt.msg().await?;
    ensure!(
        id_of(&m) == "c",
        "the change after the listing: {}",
        id_of(&m)
    );
    ensure!(
        wt.quiet(SHORT).await,
        "more than the change after the listing"
    );
    // A kind that is not watchable writes no log and names no position.
    write(
        &w,
        vec![op(WireVerb::CREATE, addr("", "setting", "s"), b"v", 0)],
        "",
    )
    .await?;
    let none = list(&w, listing("setting", "")).await?;
    ensure!(
        (none.resume_point, none.log_epoch) == (0, 0),
        "an unwatched kind names a position"
    );
    Ok(())
}

/// A listing names the epoch of the log with its position, the same on every page even when the log is made again between them,
/// and every message of a watch names it too (store@ `tests/watch.rs`, `a_listing_and_every_message_of_a_watch_name_the_epoch_of_the_log`).
async fn epoch_named(store: &Client) -> anyhow::Result<()> {
    let (h, rig) = rigged(store, Duration::from_millis(250)).await?;
    let w = h.writer();
    put(&h, "a", b"v").await?;
    put(&h, "b", b"v").await?;
    let page = |token: &str| ListRequest {
        kind: SIGNAL.into(),
        page_size: 1,
        page_token: token.into(),
        ..ListRequest::default()
    };
    let first = list(&w, page("")).await?;
    rig.remake(|e| e.wrapping_add(1)).await?;
    let second = list(&w, page(&first.next_page_token)).await?;
    ensure!(
        (second.resume_point, second.log_epoch) == (first.resume_point, first.log_epoch),
        "the epoch of the listing is in its token"
    );
    rig.knobs().epoch = None;
    let mut t = watch_in(&w, SIGNAL, "", 0, 0).await?;
    put(&h, "e1", b"v").await?;
    remove(&h, "e1").await?;
    // The put may be superseded by the delete row of its address in a run; whichever arrive, each names the epoch.
    loop {
        let m = t.msg_raw().await?;
        ensure!(
            m.log_epoch == first.log_epoch,
            "{:?} names epoch {}",
            kind_of(&m),
            m.log_epoch
        );
        if kind_of(&m) == ChangeType::CHANGE_TYPE_DELETE {
            break;
        }
    }
    Ok(())
}

// ---- Watch ----

/// The state at delivery (store@ `tests/watch.rs`, `a_watch_delivers_the_state_at_delivery_and_a_gone_item_as_one_delete`): an item
/// changed three times since the point is delivered at least once, and always at the version it has now, never at one it had; an item
/// made and removed is delivered as a delete with no value, never as a put; the resume points only grow, and a consumer that applies
/// each above the last one it applied ends with the state of the log; a live change follows in order. Store@'s test claimed that each
/// is delivered once. The contract never promised it (a put row is skipped only when a later row of its address is in the same run,
/// and the runs are where the driver's frames fall: delivery is at least once), and the case now checks the contract.
async fn state_at_delivery(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    at_delivery(&h).await
}

/// The same case over a tail that shows one row at a time (the rig's trickle), so that every run of the watch has one row, on every
/// platform: the state at delivery is delivered once for each row of the log, and the case holds all the same.
async fn state_at_delivery_one_row_per_run(store: &Client) -> anyhow::Result<()> {
    let (h, rig) = rigged(store, crate::BOOKMARK_EVERY).await?;
    rig.set_trickle(Duration::from_millis(20));
    at_delivery(&h).await
}

/// The body of the cases of the state at delivery.
async fn at_delivery(h: &Host) -> anyhow::Result<()> {
    let w = h.writer();
    let (from, epoch) = position(h, SIGNAL).await?;
    ensure!(
        from >= 1,
        "a listing of a watchable kind names a position, never 0"
    );
    write(&w, vec![signal(WireVerb::CREATE, "r1", b"one", 0)], "").await?;
    write(&w, vec![signal(WireVerb::UPDATE, "r1", b"two", 1)], "").await?;
    write(&w, vec![signal(WireVerb::UPDATE, "r1", b"three", 2)], "").await?;
    write(&w, vec![signal(WireVerb::CREATE, "r2", b"x", 0)], "").await?;
    write(&w, vec![signal(WireVerb::DELETE, "r2", b"", 0)], "").await?;
    let mut wt = watch_in(&w, SIGNAL, "", from, epoch).await?;
    let mut seen = Vec::new();
    while let Some(m) = wt.next(SHORT).await {
        let m = m?;
        if kind_of(&m) != ChangeType::CHANGE_TYPE_BOOKMARK {
            seen.push(m);
        }
    }
    let mut state: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut applied = from;
    let (mut r1, mut r2) = (0, 0);
    for m in &seen {
        let value = m
            .item
            .as_option()
            .map(|i| i.value.clone())
            .unwrap_or_default();
        let (kind, id) = (kind_of(m), id_of(m));
        if kind == ChangeType::CHANGE_TYPE_PUT && id == "r1" {
            let version = m.item.as_option().map_or(0, |i| i.version);
            ensure!(
                version == 3 && value == b"three",
                "r1 is delivered as it was, not as it is: {m:?}"
            );
            r1 += 1;
        } else if kind == ChangeType::CHANGE_TYPE_DELETE && id == "r2" {
            ensure!(value.is_empty(), "a delete has a value: {m:?}");
            r2 += 1;
        } else {
            bail!("a change that is not the state at delivery: {m:?}");
        }
        if m.resume_point <= applied {
            continue;
        }
        applied = m.resume_point;
        if kind_of(m) == ChangeType::CHANGE_TYPE_PUT {
            state.insert(id_of(m), value);
        } else {
            state.remove(&id_of(m));
        }
    }
    ensure!(
        seen.windows(2)
            .all(|p| p[0].resume_point < p[1].resume_point),
        "the resume points do not grow: {seen:?}"
    );
    ensure!(
        seen.iter().all(|m| m.resume_point > from),
        "a resume point is not above the point watched from: {seen:?}"
    );
    ensure!(r1 >= 1 && r2 >= 1, "r1 came {r1} times, r2 {r2}: {seen:?}");
    ensure!(
        state.get("r1").map(Vec::as_slice) == Some(&b"three"[..]) && !state.contains_key("r2"),
        "the consumer ends with {state:?}"
    );
    put(h, "r3", b"y").await?;
    remove(h, "r3").await?;
    let m = wt.msg().await?;
    ensure!(id_of(&m) == "r3", "the live change: {m:?}");
    let mut last = kind_of(&m);
    while let Some(Ok(m)) = wt.next(SHORT).await {
        ensure!(id_of(&m) == "r3", "another item: {m:?}");
        last = kind_of(&m);
    }
    ensure!(
        last == ChangeType::CHANGE_TYPE_DELETE,
        "r3 does not end as a delete"
    );
    Ok(())
}

/// Expiry is a delete (store@ `tests/watch.rs`, `expiry_is_delivered_as_a_delete`, its second half): a watcher that is told of an item
/// after its expiry gets a delete, before any sweep, because an expired item is gone. (The first half, the sweeper's delete row, is a
/// case of the store kit.)
async fn expiry_is_a_delete(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let (from, epoch) = position(&h, SIGNAL).await?;
    write(
        &w,
        vec![with_ttl(signal(WireVerb::CREATE, "e2", b"v", 0), 30)],
        "",
    )
    .await?;
    h.advance(Duration::from_secs(31));
    let mut late = watch_in(&w, SIGNAL, "", from, epoch).await?;
    let m = late.msg().await?;
    ensure!(
        kind_of(&m) == ChangeType::CHANGE_TYPE_DELETE && id_of(&m) == "e2",
        "an expired item delivered as {m:?}"
    );
    // The store's clock has not passed the expiry: its sweep would log a delete row 30 seconds from now, in the middle of a later case
    // that counts the rows of the shared log. Remove the item now instead.
    write(&w, vec![signal(WireVerb::DELETE, "e2", b"", 0)], "")
        .await
        .context("the removal of e2")?;
    Ok(())
}

/// An idle stream says its resume point (store@ `tests/watch.rs`, `an_idle_watch_says_its_resume_point`): first the point it started
/// from, then the point of the last change.
async fn idle_bookmark(store: &Client) -> anyhow::Result<()> {
    let h = Host::every(store, Duration::from_millis(250)).await?;
    let (head, _) = position(&h, SIGNAL).await?;
    let mut wt = watch_in(&h.writer(), SIGNAL, "", 0, 0).await?;
    let m = wt.msg().await?;
    ensure!(
        kind_of(&m) == ChangeType::CHANGE_TYPE_BOOKMARK
            && m.resume_point == head
            && m.item.as_option().is_none(),
        "a watch from now names the point it started from: {m:?}"
    );
    put(&h, "b1", b"v").await?;
    let mut told = 0;
    for _ in 0..40 {
        let m = wt.msg().await?;
        if kind_of(&m) == ChangeType::CHANGE_TYPE_PUT {
            told = m.resume_point;
        } else if told != 0 {
            ensure!(
                m.resume_point == told,
                "the bookmark names {}, the change was {told}",
                m.resume_point
            );
            return Ok(());
        }
    }
    bail!("no bookmark followed the change")
}

/// A watch from the head says it is caught up at once (store@ `tests/watch.rs`, `a_watch_from_the_head_says_it_is_caught_up_at_once`):
/// not after the idle interval, at the head and its epoch, first, and once.
async fn caught_up_at_once(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let (head, epoch) = position(&h, SIGNAL).await?;
    let started = std::time::Instant::now();
    let mut wt = watch_in(&h.writer(), SIGNAL, "", head, epoch).await?;
    let m = wt.msg_raw().await?;
    ensure!(
        started.elapsed() < Duration::from_secs(5),
        "the bookmark came after the idle interval"
    );
    ensure!(
        kind_of(&m) == ChangeType::CHANGE_TYPE_BOOKMARK
            && m.caught_up
            && (m.resume_point, m.log_epoch) == (head, epoch)
            && m.item.as_option().is_none(),
        "the first message: {m:?}"
    );
    ensure!(
        wt.next_raw(SHORT).await.is_none(),
        "said again with nothing new"
    );
    Ok(())
}

/// A watch from now never says it is caught up (store@ `tests/watch.rs`, `a_watch_from_now_never_says_it_is_caught_up`): not first,
/// not at the idle ticks, not after a change.
async fn from_now(store: &Client) -> anyhow::Result<()> {
    let h = Host::every(store, Duration::from_millis(250)).await?;
    let mut wt = watch_in(&h.writer(), SIGNAL, "", 0, 0).await?;
    for _ in 0..3 {
        let m = wt.msg_raw().await?;
        ensure!(
            kind_of(&m) == ChangeType::CHANGE_TYPE_BOOKMARK && !m.caught_up,
            "{m:?}"
        );
    }
    put(&h, "n1", b"v").await?;
    let mut changes = 0;
    for _ in 0..4 {
        let m = wt.msg_raw().await?;
        ensure!(!m.caught_up, "{m:?}");
        if kind_of(&m) == ChangeType::CHANGE_TYPE_PUT {
            changes += 1;
        }
    }
    ensure!(changes == 1, "{changes} changes");
    Ok(())
}

/// The claim is renewed at the idle ticks only while the head is what the stream has delivered (store@ `tests/watch.rs`,
/// `an_idle_stream_renews_the_claim_only_while_the_head_is_what_it_has_delivered`): a write is a change and then the claim at the new
/// head; a tail held back renews nothing, and the claim follows the rows when they come.
async fn renewed_idle(store: &Client) -> anyhow::Result<()> {
    let (h, rig) = rigged(store, Duration::from_millis(250)).await?;
    let (from, epoch) = position(&h, SIGNAL).await?;
    let mut wt = watch_in(&h.writer(), SIGNAL, "", from, epoch).await?;
    let first = wt.msg_raw().await?;
    ensure!(first.caught_up && first.resume_point == from, "{first:?}");
    for _ in 0..2 {
        let m = wt.msg_raw().await?;
        ensure!(
            kind_of(&m) == ChangeType::CHANGE_TYPE_BOOKMARK
                && m.caught_up
                && m.resume_point == from,
            "renewed: {m:?}"
        );
    }
    put(&h, "renew", b"v").await?;
    let (head, _) = position(&h, SIGNAL).await?;
    let m = wt.msg_raw().await?;
    ensure!(kind_of(&m) == ChangeType::CHANGE_TYPE_PUT, "{m:?}");
    let m = wt.msg_raw().await?;
    ensure!(
        m.caught_up && m.resume_point == head,
        "the claim at the new head {head}: {m:?}"
    );
    rig.hold_tail_above(head);
    put(&h, "stale", b"v").await?;
    let (ahead, _) = position(&h, SIGNAL).await?;
    ensure!(ahead > head, "the head did not move");
    for _ in 0..3 {
        let m = wt.msg_raw().await?;
        ensure!(
            kind_of(&m) == ChangeType::CHANGE_TYPE_BOOKMARK
                && !m.caught_up
                && m.resume_point == head,
            "claimed from a tail that is behind: {m:?}"
        );
    }
    rig.release_tail();
    let (rest, claim) = wt.until_caught_up().await?;
    ensure!(
        rest.iter()
            .filter(|m| kind_of(m) == ChangeType::CHANGE_TYPE_PUT)
            .count()
            == 1,
        "the held row: {rest:?}"
    );
    ensure!(
        claim.resume_point == ahead,
        "the claim at {}, the head {ahead}",
        claim.resume_point
    );
    Ok(())
}

/// A busy stream keeps getting its claim renewed (store@ `tests/watch.rs`, `a_busy_stream_keeps_getting_its_claim_renewed`): a change
/// every 100 ms for six intervals of 300 ms, and the claim comes between the changes, each at the position of the rows before it.
async fn renewed_busy(store: &Client) -> anyhow::Result<()> {
    let h = Host::every(store, Duration::from_millis(300)).await?;
    let (from, epoch) = position(&h, SIGNAL).await?;
    let mut wt = watch_in(&h.writer(), SIGNAL, "", from, epoch).await?;
    ensure!(wt.msg_raw().await?.caught_up, "the opening claim");
    let started = std::time::Instant::now();
    let (mut claims, mut changes, mut delivered) = (0, 0, from);
    let mut i = 0;
    while started.elapsed() < Duration::from_millis(1800) {
        put(&h, &format!("busy{i}"), b"v").await?;
        i += 1;
        while let Some(m) = wt.next_raw(Duration::from_millis(100)).await {
            let m = m?;
            if m.caught_up {
                claims += 1;
                ensure!(
                    m.resume_point == delivered,
                    "a claim at {}, the rows before it at {delivered}",
                    m.resume_point
                );
            } else if kind_of(&m) == ChangeType::CHANGE_TYPE_PUT {
                changes += 1;
                delivered = m.resume_point;
            }
        }
    }
    ensure!(changes >= 10, "{changes} changes");
    ensure!(
        claims >= 3,
        "the claim was renewed {claims} times in six intervals"
    );
    Ok(())
}

/// A watch behind the head delivers its changes, then the bookmark at the head (store@ `tests/watch.rs`,
/// `a_watch_behind_the_head_delivers_its_changes_then_the_bookmark_at_the_head`): 600 rows, more than a run, in the order of the log;
/// not early, not late, and nothing after it.
async fn behind_the_head(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let (from, epoch) = position(&h, SIGNAL).await?;
    write_many(&h, "r", 600).await?;
    let (head, _) = position(&h, SIGNAL).await?;
    let started = std::time::Instant::now();
    let mut wt = watch_in(&h.writer(), SIGNAL, "", from, epoch).await?;
    let (changes, bookmark) = wt.until_caught_up().await?;
    ensure!(
        changes.len() == 600,
        "{} changes before the bookmark",
        changes.len()
    );
    ensure!(
        changes
            .windows(2)
            .all(|p| p[0].resume_point < p[1].resume_point),
        "not in the order of the log"
    );
    ensure!(
        bookmark.resume_point == head,
        "the bookmark at {}, the head {head}",
        bookmark.resume_point
    );
    ensure!(
        changes.last().map(|m| m.resume_point) == Some(head),
        "the last change is not the head"
    );
    ensure!(started.elapsed() < Duration::from_secs(20), "late");
    ensure!(wt.quiet(SHORT).await, "more after the bookmark");
    Ok(())
}

/// Writes during the catch-up follow the bookmark (store@ `tests/watch.rs`, `writes_during_the_catch_up_follow_the_bookmark`): the
/// bookmark names the head read at the opening, and the writes made after it come after it, in order.
async fn during_catch_up(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let (from, epoch) = position(&h, SIGNAL).await?;
    write_many(&h, "a", 400).await?;
    let (head, _) = position(&h, SIGNAL).await?;
    let mut wt = watch_in(&h.writer(), SIGNAL, "", from, epoch).await?;
    write_many(&h, "late", 5).await?;
    let (before, bookmark) = wt.until_caught_up().await?;
    ensure!(
        bookmark.resume_point == head,
        "the bookmark at {}, the head at the opening {head}",
        bookmark.resume_point
    );
    ensure!(
        before
            .iter()
            .all(|m| m.resume_point <= head && !id_of(m).starts_with("late")),
        "a change past the head came before the bookmark"
    );
    let mut after = Vec::new();
    while after.len() < 5 {
        let m = wt.msg().await?;
        ensure!(m.resume_point > head, "{m:?}");
        after.push(id_of(&m));
    }
    let want: Vec<String> = (0..5).map(|i| format!("late{i:04}")).collect();
    ensure!(after == want, "after the bookmark: {after:?}");
    Ok(())
}

/// The head of a watch is read linearizably (store@ `tests/watch.rs`, `the_head_of_a_watch_is_read_linearizably`): with a read that is
/// not linearizable 3 behind, the bookmark names the true head; a watch from now starts from it too.
async fn head_linearizable(store: &Client) -> anyhow::Result<()> {
    let (h, rig) = rigged(store, crate::BOOKMARK_EVERY).await?;
    let (from, epoch) = position(&h, SIGNAL).await?;
    write_many(&h, "l", 10).await?;
    let (head, _) = position(&h, SIGNAL).await?;
    rig.set_weak_lag(3);
    let mut wt = watch_in(&h.writer(), SIGNAL, "", from, epoch).await?;
    let (changes, bookmark) = wt.until_caught_up().await?;
    ensure!(changes.len() == 10, "{} changes", changes.len());
    ensure!(
        bookmark.resume_point == head,
        "the bookmark at {}, the head {head}",
        bookmark.resume_point
    );
    ensure!(
        rig.queries().last() == Some(&true),
        "the head of a watch was not read linearizably: {:?}",
        rig.queries()
    );
    let mut now = watch_in(&h.writer(), SIGNAL, "", 0, 0).await?;
    put(&h, "after", b"v").await?;
    let m = now.msg_raw().await?;
    // The log's sequence is the store's, shared by every scope: a row of another scope (the store's sweep of an item another case
    // wrote with a TTL) may come between, so the point is after the head, not at head + 1. A watch that started from the lagging head
    // would deliver an older row of this scope first.
    ensure!(
        !m.caught_up
            && kind_of(&m) == ChangeType::CHANGE_TYPE_PUT
            && id_of(&m) == "after"
            && m.resume_point > head,
        "a watch from now: {m:?}"
    );
    Ok(())
}

/// A lagging log delays the bookmark and cannot make it early (store@ `tests/watch.rs`,
/// `a_lagging_log_delays_the_bookmark_and_cannot_make_it_early`): the idle bookmarks name where the stream is and claim nothing, and the
/// claim comes after the rows.
async fn lagging_log(store: &Client) -> anyhow::Result<()> {
    let (h, rig) = rigged(store, Duration::from_millis(250)).await?;
    let (from, epoch) = position(&h, SIGNAL).await?;
    write_many(&h, "g", 6).await?;
    let (head, _) = position(&h, SIGNAL).await?;
    rig.hold_tail_above(from + 3);
    let mut wt = watch_in(&h.writer(), SIGNAL, "", from, epoch).await?;
    let mut seen = 0;
    let mut idle = 0;
    while idle < 2 {
        let m = wt.msg_raw().await?;
        match kind_of(&m) {
            ChangeType::CHANGE_TYPE_PUT => seen += 1,
            ChangeType::CHANGE_TYPE_BOOKMARK => {
                ensure!(!m.caught_up, "caught up with rows still to come: {m:?}");
                ensure!(
                    m.resume_point == from + 3,
                    "the idle bookmark names {}",
                    m.resume_point
                );
                idle += 1;
            }
            t => bail!("{t:?}"),
        }
    }
    ensure!(seen == 3, "{seen} rows before the hold");
    rig.release_tail();
    let (rest, bookmark) = wt.until_caught_up().await?;
    ensure!(
        rest.len() == 3,
        "{} withheld rows before the bookmark",
        rest.len()
    );
    ensure!(
        bookmark.resume_point == head,
        "the bookmark at {}, the head {head}",
        bookmark.resume_point
    );
    Ok(())
}

/// A caller has at most 16 watches (store@ `tests/watch.rs`, `a_caller_has_at_most_sixteen_watches`): the 17th is
/// `resource_exhausted`/`watch_limit` and heard, another caller has its own, and a watch that ends gives its slot back.
async fn watch_limit(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let mut open = Vec::new();
    for _ in 0..crate::MAX_WATCHES_PER_CALLER {
        open.push(watch_in(&w, SIGNAL, "", 0, 0).await?);
    }
    h.heard.take();
    watch_refused(
        watch_in(&w, SIGNAL, "", 0, 0).await,
        ErrorCode::ResourceExhausted,
        "watch_limit",
    )?;
    ensure!(
        h.heard
            .take()
            .iter()
            .any(|e| matches!(e, hooks::Event::Refused { reason, verb: Some(hooks::Verb::Watch), .. } if reason == "watch_limit")),
        "the refusal is not heard"
    );
    watch_in(&h.rpc(Some(WATCHER)), SIGNAL, "", 0, 0)
        .await
        .context("the limit is per caller")?;
    drop(open.pop());
    for _ in 0..100 {
        if watch_in(&w, SIGNAL, "", 0, 0).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bail!("a watch that ended did not give its slot back")
}

/// A resume point the log does not hold is refused and a listing catches up (store@ `tests/watch.rs`,
/// `a_resume_point_the_log_no_longer_holds_is_refused_and_a_listing_catches_up`): a point the log has not reached is
/// `failed_precondition`/`resume_point_expired` at `resume_point`, heard; the listing shows every item and its point is held. (A point
/// below the log's floor is the store kit's case: store/memory keeps every row.)
async fn point_not_held(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    for i in 1..=3 {
        put(&h, &format!("p{i}"), b"v").await?;
    }
    let (head, epoch) = position(&h, SIGNAL).await?;
    h.heard.take();
    let e = watch_refused(
        watch_in(&w, SIGNAL, "", head + 10, epoch).await,
        ErrorCode::FailedPrecondition,
        "resume_point_expired",
    )
    .context("a point the log has not reached")?;
    ensure!(path(&e) == "resume_point", "at {:?}", path(&e));
    ensure!(
        h.heard.take().iter().any(|e| matches!(e, hooks::Event::Refused { reason, verb: Some(hooks::Verb::Watch), .. } if reason == "resume_point_expired")),
        "the refusal is not heard"
    );
    let listed = list(&w, listing(SIGNAL, "")).await?;
    ensure!(listed.items.len() == 3, "{} items", listed.items.len());
    let mut wt = watch_in(&w, SIGNAL, "", listed.resume_point, listed.log_epoch).await?;
    put(&h, "p4", b"v").await?;
    let m = wt.msg().await?;
    ensure!(id_of(&m) == "p4", "{m:?}");
    Ok(())
}

/// A position of another log is refused even when the number is in the new log (store@ `tests/watch.rs`,
/// `a_watch_from_a_position_of_another_log_is_refused_even_when_the_number_is_in_the_new_log`): a point of the old epoch or of none is
/// `resume_point_expired`; the new listing's point is held; a watch from now takes no epoch.
async fn another_log(store: &Client) -> anyhow::Result<()> {
    let (h, rig) = rigged(store, crate::BOOKMARK_EVERY).await?;
    let w = h.writer();
    for i in 1..=4 {
        put(&h, &format!("x{i}"), b"v").await?;
    }
    let (point, epoch) = position(&h, SIGNAL).await?;
    watch_in(&w, SIGNAL, "", point, epoch)
        .await
        .context("held now")?;
    rig.remake(|e| e.wrapping_add(1)).await?;
    for i in 1..=6 {
        put(&h, &format!("y{i}"), b"v").await?;
    }
    for (what, e) in [("the epoch of the old log", epoch), ("no epoch", 0)] {
        let err = watch_refused(
            watch_in(&w, SIGNAL, "", point, e).await,
            ErrorCode::FailedPrecondition,
            "resume_point_expired",
        )
        .context(what)?;
        ensure!(path(&err) == "resume_point", "{what}: at {:?}", path(&err));
    }
    let listed = list(&w, listing(SIGNAL, "")).await?;
    ensure!(listed.log_epoch != epoch, "the listing names the old epoch");
    let mut wt = watch_in(&w, SIGNAL, "", listed.resume_point, listed.log_epoch).await?;
    put(&h, "y7", b"v").await?;
    let m = wt.msg().await?;
    ensure!(id_of(&m) == "y7", "{m:?}");
    watch_in(&w, SIGNAL, "", 0, epoch)
        .await
        .context("from now with an epoch")?;
    watch_in(&w, SIGNAL, "", 0, 0)
        .await
        .context("from now with none")?;
    Ok(())
}

/// A log with no epoch is not named and fails closed (store@ `tests/watch.rs`, `a_log_with_no_epoch_is_not_named_and_fails_closed`):
/// a listing and a watch, from now or from a point, are `unavailable`/`engine`.
async fn no_epoch(store: &Client) -> anyhow::Result<()> {
    let (h, rig) = rigged(store, crate::BOOKMARK_EVERY).await?;
    let w = h.writer();
    rig.remake(|_| 0).await?;
    refused(
        list(&w, listing(SIGNAL, "")).await,
        ErrorCode::Unavailable,
        "engine",
        "",
    )
    .context("a listing")?;
    watch_refused(
        watch_in(&w, SIGNAL, "", 0, 0).await,
        ErrorCode::Unavailable,
        "engine",
    )
    .context("a watch from now")?;
    watch_refused(
        watch_in(&w, SIGNAL, "", 1, 1).await,
        ErrorCode::Unavailable,
        "engine",
    )
    .context("a watch from a point")?;
    Ok(())
}

/// A kind with no change log is not watched (store@ `tests/watch.rs`, `a_watch_of_a_kind_with_no_change_log_is_refused`): from now and
/// from a point, `invalid_argument`/`address`, heard.
async fn no_log(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    h.heard.take();
    for point in [0, 5] {
        let e = watch_refused(
            watch_in(&h.writer(), "setting", "", point, 1).await,
            ErrorCode::InvalidArgument,
            "address",
        )
        .with_context(|| format!("from {point}"))?;
        ensure!(path(&e) == "kind", "at {:?}", path(&e));
    }
    ensure!(
        h.heard
            .take()
            .iter()
            .any(|e| matches!(e, hooks::Event::Refused { reason, .. } if reason == "address")),
        "the refusal is not heard"
    );
    Ok(())
}

/// A watch is refused like a read (store@ `tests/watch.rs`, `a_watch_is_refused_like_a_read`): an unknown kind at `kind.kind`, a caller
/// the rules do not allow, a tenant that does not fit the kind, and a store that is down; each refusal heard.
async fn refused_like_a_read(store: &Client) -> anyhow::Result<()> {
    let (h, rig) = rigged(store, crate::BOOKMARK_EVERY).await?;
    let w = h.writer();
    h.heard.take();
    let e = watch_refused(
        watch_in(&w, "no-such-kind", "", 0, 0).await,
        ErrorCode::InvalidArgument,
        "address",
    )?;
    ensure!(path(&e) == "kind.kind", "at {:?}", path(&e));
    watch_refused(
        watch_in(&h.rpc(Some(READER)), SIGNAL, "", 0, 0).await,
        ErrorCode::PermissionDenied,
        "kit-rule",
    )
    .context("a caller the rules do not allow")?;
    let e = watch_refused(
        watch_in(&w, "note", "", 0, 0).await,
        ErrorCode::InvalidArgument,
        "address",
    )
    .context("a kind of a tenant with none")?;
    ensure!(path(&e) == "kind.tenant", "at {:?}", path(&e));
    watch_in(&w, "note", "acme", 0, 0)
        .await
        .context("a kind of a tenant with one")?;
    watch_refused(
        watch_in(&w, SIGNAL, "acme", 0, 0).await,
        ErrorCode::InvalidArgument,
        "address",
    )
    .context("a kind of the scope with a tenant")?;
    rig.set_down(true);
    watch_refused(
        watch_in(&w, SIGNAL, "", 0, 0).await,
        ErrorCode::Unavailable,
        "engine",
    )
    .context("a store that is down")?;
    rig.set_down(false);
    let heard = h
        .heard
        .take()
        .iter()
        .filter(|e| matches!(e, hooks::Event::Refused { .. }))
        .count();
    ensure!(heard >= 5, "{heard} refusals heard");
    Ok(())
}

/// A delete and the re-creation that follows it are both delivered (store@ `tests/watch.rs`,
/// `a_delete_and_the_re_creation_that_follows_it_are_both_delivered`): the re-created item is at version 1, the delete comes before the
/// new put, the sequences only grow, and a consumer that dedupes by them ends with the new value.
async fn delete_and_re_create(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let (from, epoch) = position(&h, SIGNAL).await?;
    write(&w, vec![signal(WireVerb::CREATE, "n1", b"old", 0)], "").await?;
    remove(&h, "n1").await?;
    write(&w, vec![signal(WireVerb::CREATE, "n1", b"new", 0)], "").await?;
    let g = get(&w, addr("", SIGNAL, "n1")).await?;
    ensure!(
        g.item.as_option().is_some_and(|i| i.version == 1),
        "re-created at {g:?}"
    );
    let mut wt = watch_in(&w, SIGNAL, "", from, epoch).await?;
    let mut seen = Vec::new();
    while let Some(m) = wt.next(Duration::from_millis(600)).await {
        let m = m?;
        if kind_of(&m) != ChangeType::CHANGE_TYPE_BOOKMARK {
            seen.push(m);
        }
    }
    let types: Vec<_> = seen.iter().map(kind_of).collect();
    let delete = types
        .iter()
        .position(|t| *t == ChangeType::CHANGE_TYPE_DELETE);
    let last_put = types
        .iter()
        .rposition(|t| *t == ChangeType::CHANGE_TYPE_PUT);
    ensure!(
        delete.is_some() && last_put > delete,
        "the delete, then the new put: {types:?}"
    );
    let mut state: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut applied = 0;
    for m in &seen {
        if m.resume_point <= applied {
            continue;
        }
        applied = m.resume_point;
        if kind_of(m) == ChangeType::CHANGE_TYPE_PUT {
            state.insert(
                id_of(m),
                m.item
                    .as_option()
                    .map(|i| i.value.clone())
                    .unwrap_or_default(),
            );
        } else {
            state.remove(&id_of(m));
        }
    }
    ensure!(
        state.get("n1").map(Vec::as_slice) == Some(&b"new"[..]),
        "the consumer ends with {state:?}"
    );
    ensure!(
        seen.windows(2)
            .all(|p| p[0].resume_point < p[1].resume_point),
        "the sequences do not grow"
    );
    Ok(())
}

// ---- the typed client ----

/// The kit's watchable temp kind, typed: its values are `IndexEntry` messages, which every crate has.
struct Signal;

impl client::Kind for Signal {
    type Value = IndexEntry;
    const SEGMENT: &'static str = SIGNAL;
}

/// The kit's watchable kind of a tenant, typed.
struct Note;

impl client::Kind for Note {
    type Value = IndexEntry;
    const SEGMENT: &'static str = "note";
}

const FAST: Backoff = Backoff {
    initial: Duration::from_millis(30),
    max: Duration::from_millis(200),
};

fn fast(from: Option<ResumePoint>) -> WatchOpts {
    WatchOpts {
        from,
        backoff: FAST,
        ..WatchOpts::default()
    }
}

fn value(v: &str) -> IndexEntry {
    IndexEntry {
        name: v.into(),
        ..IndexEntry::default()
    }
}

/// The next event of a typed watch, but the caught-up claims: within five seconds.
async fn ev<K: client::Kind>(w: &mut client::Watch<K>) -> anyhow::Result<Event<K>> {
    loop {
        match ev_raw(w).await? {
            Event::CaughtUp { .. } => {}
            e => return Ok(e),
        }
    }
}

/// The next event of a typed watch, every kind: within five seconds.
async fn ev_raw<K: client::Kind>(w: &mut client::Watch<K>) -> anyhow::Result<Event<K>> {
    match tokio::time::timeout(Duration::from_secs(5), w.next()).await {
        Ok(Ok(e)) => Ok(e),
        Ok(Err(e)) => bail!("the watch ended: {e}"),
        Err(_) => bail!("the watch said nothing in five seconds"),
    }
}

fn what<K: client::Kind>(e: &Event<K>) -> &'static str {
    match e {
        Event::Resync { .. } => "resync",
        Event::Put { .. } => "put",
        Event::Delete { .. } => "delete",
        Event::Bookmark { .. } => "bookmark",
        Event::CaughtUp { .. } => "caught up",
        Event::Interrupted { .. } => "interrupted",
    }
}

/// The typed listing (store@'s client `tests/store.rs`, the listing): the pages, the linearizable listing and the listing by an index.
async fn typed_list(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let notes: State<Note> = State::from_client(h.writer());
    let auth = WriteOpts {
        authorization: b"tenant:acme".to_vec(),
        ..WriteOpts::default()
    };
    for i in 0..3 {
        let mut o = auth.clone();
        o.indexes = vec![("by-owner".into(), format!("o{}", i % 2).into_bytes())];
        notes
            .create("acme", &format!("n{i}"), &value("v"), &o)
            .await?;
    }
    let (items, next) = notes.list("acme", None).await?;
    ensure!(items.len() == 3 && next.is_none(), "{} items", items.len());
    ensure!(
        items.iter().all(|i| i.tenant == "acme"),
        "the tenant of an item"
    );
    let (items, _) = notes.list_linearizable("acme", None).await?;
    ensure!(items.len() == 3, "linearizable: {} items", items.len());
    let (items, _) = notes
        .list_by_index_linearizable("acme", "by-owner", b"o1", None)
        .await?;
    let ids: Vec<_> = items.iter().map(|i| i.id.as_str()).collect();
    ensure!(ids == ["n1"], "by the index: {ids:?}");
    ensure!(
        matches!(notes.list("-", None).await, Err(client::Error::Address(_))),
        "a bad tenant is refused before the call"
    );
    Ok(())
}

/// The typed watch lists, then follows, and a restart resumes (store@ `tests/watch_client.rs`,
/// `the_revocation_watch_lists_then_follows_and_a_restart_resumes`).
async fn typed_follow(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let s: State<Signal> = State::from_client(h.writer());
    let o = WriteOpts::default();
    s.create("", "first", &value("first"), &o).await?;
    let mut w = s.watch_with("", fast(None))?;
    let start = match ev(&mut w).await? {
        Event::Resync {
            cause,
            items,
            resume_point,
        } => {
            ensure!(cause == ResyncCause::Start, "{cause:?}");
            ensure!(
                items.len() == 1 && items[0].id == "first" && items[0].value.name == "first",
                "the listing"
            );
            ensure!(
                resume_point.sequence >= 1 && resume_point.epoch != 0,
                "{resume_point:?}"
            );
            resume_point
        }
        e => bail!("not a resync: {}", what(&e)),
    };
    s.create("", "second", &value("second"), &o).await?;
    let seq = match ev(&mut w).await? {
        Event::Put { item, resume_point } => {
            ensure!(item.id == "second" && item.version == 1, "{item:?}");
            ensure!(
                resume_point.sequence > start.sequence && resume_point.epoch == start.epoch,
                "{resume_point:?}"
            );
            resume_point
        }
        e => bail!("not a put: {}", what(&e)),
    };
    ensure!(w.resume_point() == seq, "the point of the watch");
    drop(w);
    s.create("", "third", &value("third"), &o).await?;
    let mut w = s.watch_with("", fast(Some(seq)))?;
    match ev(&mut w).await? {
        Event::Put { item, .. } => ensure!(item.id == "third", "{item:?}"),
        e => bail!("not the change made while away: {}", what(&e)),
    }
    Ok(())
}

/// A point the log does not hold is a resync with the whole kind (store@ `tests/watch_client.rs`,
/// `a_point_the_log_no_longer_holds_is_a_resync_with_the_whole_kind`): here a point the log has not reached, which the block refuses
/// the same way; the watch then follows from the new position.
async fn typed_expired(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let s: State<Signal> = State::from_client(h.writer());
    let o = WriteOpts::default();
    for t in ["a", "b", "c"] {
        s.create("", t, &value(t), &o).await?;
    }
    let (head, epoch) = position(&h, SIGNAL).await?;
    let mut w = s.watch_with(
        "",
        fast(Some(ResumePoint {
            epoch,
            sequence: head + 1000,
        })),
    )?;
    match ev(&mut w).await? {
        Event::Resync {
            cause,
            items,
            resume_point,
        } => {
            ensure!(cause == ResyncCause::Expired, "{cause:?}");
            let ids: Vec<_> = items.iter().map(|i| i.id.as_str()).collect();
            ensure!(ids == ["a", "b", "c"], "{ids:?}");
            ensure!(resume_point.sequence >= head, "{resume_point:?}");
        }
        e => bail!("not a resync: {}", what(&e)),
    }
    s.create("", "d", &value("d"), &o).await?;
    match ev(&mut w).await? {
        Event::Put { item, .. } => ensure!(item.id == "d", "{item:?}"),
        e => bail!("not a put: {}", what(&e)),
    }
    Ok(())
}

/// A delete reaches the watcher and an idle stream says its point (store@ `tests/watch_client.rs`,
/// `a_delete_and_an_expiry_reach_the_watcher_and_an_idle_stream_says_its_point`; the expiry by the sweeper is the store kit's).
async fn typed_delete(store: &Client) -> anyhow::Result<()> {
    let h = Host::every(store, Duration::from_millis(200)).await?;
    let s: State<Signal> = State::from_client(h.writer());
    let mut w = s.watch_with("", fast(None))?;
    ensure!(
        matches!(ev(&mut w).await?, Event::Resync { items, .. } if items.is_empty()),
        "the listing of nothing"
    );
    let o = WriteOpts::default();
    s.create("", "r1", &value("x"), &o).await?;
    match ev(&mut w).await? {
        Event::Put { item, .. } => ensure!(
            item.id == "r1" && item.version == 1 && item.value.name == "x",
            "{item:?}"
        ),
        e => bail!("{}", what(&e)),
    }
    s.delete("", "r1", 0, &o).await?;
    let gone = match ev(&mut w).await? {
        Event::Delete {
            id,
            tenant,
            resume_point,
            ..
        } => {
            ensure!(id == "r1" && tenant.is_empty(), "{id} in {tenant:?}");
            resume_point
        }
        e => bail!("not a delete: {}", what(&e)),
    };
    // The sign of life of a caught-up stream is its renewed claim, which names the point as a bookmark does.
    match ev_raw(&mut w).await? {
        Event::Bookmark { resume_point } | Event::CaughtUp { resume_point } => {
            ensure!(
                resume_point.sequence >= gone.sequence,
                "the bookmark names {resume_point:?}, the delete was {gone:?}"
            );
            Ok(())
        }
        e => bail!("{}", what(&e)),
    }
}

/// A listing of several pages is one resync (store@ `tests/watch_client.rs`, `a_listing_of_several_pages_is_one_resync`): 150 items
/// over two pages of the default size, at one position, and the watch follows from it.
async fn typed_pages(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let s: State<Signal> = State::from_client(h.writer());
    let ops = |range: std::ops::Range<usize>| -> Vec<Operation> {
        range
            .map(|i| {
                signal(
                    WireVerb::CREATE,
                    &format!("r{i:03}"),
                    &buffa::Message::encode_to_vec(&value("x")),
                    0,
                )
            })
            .collect()
    };
    for chunk in [0..50, 50..100, 100..150] {
        write(&h.writer(), ops(chunk), "").await?;
    }
    let mut w = s.watch_with("", fast(None))?;
    match ev(&mut w).await? {
        Event::Resync {
            cause,
            items,
            resume_point,
        } => {
            ensure!(cause == ResyncCause::Start, "{cause:?}");
            ensure!(items.len() == 150, "{} items", items.len());
            ensure!(resume_point.sequence >= 150, "{resume_point:?}");
        }
        e => bail!("not a resync: {}", what(&e)),
    }
    s.create("", "r150", &value("x"), &WriteOpts::default())
        .await?;
    match ev(&mut w).await? {
        Event::Put { item, .. } => ensure!(item.id == "r150", "{item:?}"),
        e => bail!("not a put: {}", what(&e)),
    }
    Ok(())
}

/// A reader is confirmed at once after the listing and after a restart (store@ `tests/watch_client.rs`,
/// `a_reader_is_confirmed_at_once_after_the_listing_and_after_a_restart`).
async fn typed_confirmed(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let s: State<Signal> = State::from_client(h.writer());
    let o = WriteOpts::default();
    for t in ["a", "b", "c"] {
        s.create("", t, &value(t), &o).await?;
    }
    let mut w = s.watch_with("", fast(None))?;
    let started = std::time::Instant::now();
    ensure!(
        matches!(ev_raw(&mut w).await?, Event::Resync { .. }),
        "not a resync"
    );
    ensure!(!w.caught_up(), "confirmed by the listing");
    let head = match ev_raw(&mut w).await? {
        Event::CaughtUp { resume_point } => resume_point,
        e => bail!("not caught up: {}", what(&e)),
    };
    ensure!(
        w.caught_up() && started.elapsed() < Duration::from_secs(5),
        "confirmed late"
    );
    ensure!(head == w.resume_point(), "the point of the claim");
    drop(w);
    s.create("", "d", &value("d"), &o).await?;
    let (now, _) = position(&h, SIGNAL).await?;
    let started = std::time::Instant::now();
    let mut w = s.watch_with("", fast(Some(head)))?;
    ensure!(
        !w.caught_up(),
        "a start from a saved point confirms something"
    );
    match ev_raw(&mut w).await? {
        Event::Put { item, .. } => ensure!(item.id == "d", "{item:?}"),
        e => bail!("not the change made while away: {}", what(&e)),
    }
    ensure!(!w.caught_up(), "confirmed before the claim");
    match ev_raw(&mut w).await? {
        Event::CaughtUp { resume_point } => ensure!(
            resume_point.sequence == now,
            "{resume_point:?}, the head {now}"
        ),
        e => bail!("not caught up: {}", what(&e)),
    }
    ensure!(
        w.caught_up() && started.elapsed() < Duration::from_secs(5),
        "confirmed late"
    );
    Ok(())
}

/// A reader behind by many rows is confirmed after all of them (store@ `tests/watch_client.rs`,
/// `a_reader_behind_by_many_rows_is_confirmed_after_all_of_them`): 300 rows behind its point, one made after it opened.
async fn typed_behind(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let s: State<Signal> = State::from_client(h.writer());
    s.create("", "first", &value("first"), &WriteOpts::default())
        .await?;
    let mut w = s.watch_with("", fast(None))?;
    let saved = match ev(&mut w).await? {
        Event::Resync { resume_point, .. } => resume_point,
        e => bail!("{}", what(&e)),
    };
    drop(w);
    write_many(&h, "m", 300).await?;
    let (head, _) = position(&h, SIGNAL).await?;
    let mut w = s.watch_with("", fast(Some(saved)))?;
    let first = ev_raw(&mut w).await?;
    s.create("", "late", &value("late"), &WriteOpts::default())
        .await?;
    let mut ids = Vec::new();
    let mut event = first;
    let confirmed = loop {
        match event {
            Event::Put { item, resume_point } => {
                ensure!(
                    !w.caught_up(),
                    "{}: confirmed before the rows are in",
                    item.id
                );
                ensure!(
                    resume_point.sequence <= head || item.id == "late",
                    "{} past the head",
                    item.id
                );
                ids.push(item.id);
            }
            Event::CaughtUp { resume_point } => break resume_point,
            e => bail!("{}", what(&e)),
        }
        event = ev_raw(&mut w).await?;
    };
    ensure!(
        confirmed.sequence == head,
        "the claim at {confirmed:?}, the head {head}"
    );
    ensure!(
        ids.len() == 300 && ids.iter().all(|i| i.starts_with('m')),
        "{} rows before the claim",
        ids.len()
    );
    ensure!(w.caught_up(), "not confirmed");
    match ev_raw(&mut w).await? {
        Event::Put { item, .. } => ensure!(item.id == "late", "{item:?}"),
        e => bail!("not the change made during the catch-up: {}", what(&e)),
    }
    Ok(())
}

/// A reader stops trusting a tail that is behind the log (store@ `tests/watch_client.rs`,
/// `a_reader_stops_trusting_a_tail_that_is_behind_the_log`): the claim is renewed while the tail is healthy, ages out while the tail
/// shows nothing of a write though the block keeps talking, and comes back with the change when the tail does.
async fn typed_distrust(store: &Client) -> anyhow::Result<()> {
    let (h, rig) = rigged(store, Duration::from_millis(200)).await?;
    let s: State<Signal> = State::from_client(h.writer());
    s.create("", "a", &value("a"), &WriteOpts::default())
        .await?;
    let mut w = s.watch_with("", fast(None))?;
    let reader = w.confirmation();
    let bound = Duration::from_millis(1500);
    ensure!(
        matches!(ev_raw(&mut w).await?, Event::Resync { .. }),
        "not a resync"
    );
    for _ in 0..3 {
        ensure!(
            matches!(ev_raw(&mut w).await?, Event::CaughtUp { .. }),
            "not a claim"
        );
        ensure!(reader.caught_up_within(bound), "not trusted");
    }
    let (head, _) = position(&h, SIGNAL).await?;
    rig.hold_tail_above(head);
    s.create("", "b", &value("b"), &WriteOpts::default())
        .await?;
    let mut talked = 0;
    let started = std::time::Instant::now();
    while reader.caught_up_within(bound) {
        match ev_raw(&mut w).await? {
            Event::Bookmark { .. } => talked += 1,
            // A claim may be in flight from before the write; none comes after the head moved on.
            Event::CaughtUp { resume_point } => {
                ensure!(
                    resume_point.sequence == head,
                    "renewed from a tail that is behind"
                );
            }
            e => bail!("{}", what(&e)),
        }
        ensure!(
            started.elapsed() < Duration::from_secs(10),
            "trusted for ever"
        );
    }
    ensure!(talked >= 1, "the block did not keep talking");
    ensure!(reader.caught_up(), "the claim is gone, not only too old");
    rig.release_tail();
    loop {
        match ev_raw(&mut w).await? {
            Event::Put { item, .. } => ensure!(item.id == "b", "{item:?}"),
            Event::CaughtUp { .. } => break,
            Event::Bookmark { .. } => {}
            e => bail!("{}", what(&e)),
        }
    }
    let started = std::time::Instant::now();
    while !reader.caught_up_within(bound) {
        ensure!(
            started.elapsed() < Duration::from_secs(10),
            "never trusted again"
        );
        ev_raw(&mut w).await?;
    }
    Ok(())
}
