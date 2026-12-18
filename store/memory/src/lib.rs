//! The memory driver of the item port: the item contract (`atoom.store.v1alpha1.ItemService`) over a map under a mutex, for tests and
//! for a consumer that needs a store without a backend. It keeps nothing across a restart, and it passes the same suite as every
//! other item driver.
//!
//! [`MemoryEngine::router`] is the ConnectRPC handler (the library); [`MemoryEngine::serve`] serves it on a socket, plain (what the
//! thin main `store-memory` runs). A consumer that guards its sockets serves the router itself.

#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::ops::Bound;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use atoom_common::refusal;
use atoom_socket::ServerConfig;
use atoom_store::atoom::common::v1alpha1::IndexEntry;
use atoom_store::atoom::store::v1alpha1::{
    AddRequest, AddResponse, CapabilitiesRequest, CapabilitiesResponse, DriverItem, Durability,
    ItemGetRequest, ItemGetResponse, ItemService, ItemServiceExt, QueryRequest, QueryResponse,
    TailLogRequest, TailLogResponse, TransactRequest, TransactResponse,
};
use atoom_store_conformance::rules::{self, Expected, now_ms};
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream,
};

/// The rows one poll of a tail takes, and how often a tail looks for new ones.
const TAIL_BATCH: usize = 500;
const TAIL_POLL: Duration = Duration::from_millis(50);

/// How often the sweeper of a served engine runs unless the engine is told otherwise ([`MemoryEngine::with_sweep_interval`]): it frees
/// the expired items and trims the change log. Thirty seconds, as the rqlite and postgres drivers sweep by default: a sweep frees an
/// expired item, and a create over it then starts again at version 1, so a sweep that comes rarely keeps that rare.
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// How long the change log keeps a row unless the engine is told otherwise ([`MemoryEngine::with_log_retention`]): an hour, as the
/// rqlite and postgres drivers keep it by default.
pub const DEFAULT_LOG_RETENTION: Duration = Duration::from_secs(3600);

/// The longest the change log keeps a row: seven days, as on the rqlite and postgres drivers.
pub const MAX_LOG_RETENTION: Duration = Duration::from_secs(7 * 24 * 3600);

/// How many of the newest idempotency keys of an item the driver keeps (record 0044): the add that records a key past it forgets the
/// oldest of the item, and no add is refused for it. The capability `counter_idempotent_keys` says it.
const IDEMPOTENT_KEYS: usize = 128;

/// The idempotency keys of an item, each with the counter and the version of the add that made it, and the order they came in.
#[derive(Default)]
struct Keys {
    answers: HashMap<String, (i64, u64)>,
    order: VecDeque<String>,
}

impl Keys {
    fn one(key: &str, counter: i64, version: u64) -> Self {
        let mut keys = Self::default();
        keys.record(key, counter, version);
        keys
    }

    fn get(&self, key: &str) -> Option<(i64, u64)> {
        self.answers.get(key).copied()
    }

    /// Records a key the item does not hold, and forgets the oldest ones beyond the newest `IDEMPOTENT_KEYS`.
    fn record(&mut self, key: &str, counter: i64, version: u64) {
        self.answers.insert(key.to_owned(), (counter, version));
        self.order.push_back(key.to_owned());
        while self.order.len() > IDEMPOTENT_KEYS {
            if let Some(oldest) = self.order.pop_front() {
                self.answers.remove(&oldest);
            }
        }
    }
}

struct Row {
    version: u64,
    value: Vec<u8>,
    expires_ms: Option<i64>,
    /// Written with a change-log row: its expiry is logged as a delete when it is swept.
    logged: bool,
    /// Sorted by name and value, without repeats.
    indexes: Vec<(String, Vec<u8>)>,
    /// The counter `Add` keeps beside the value: 0 when the item is put.
    counter: i64,
    /// The idempotency keys of the adds that made the counter, each with the counter and the version that add answered (record
    /// 0044): empty when the item is put, and for an item an add makes again.
    keys: Keys,
}

impl Row {
    fn live(&self, now: i64) -> bool {
        self.expires_ms.is_none_or(|e| e > now)
    }

    fn item(&self, key: &[u8]) -> DriverItem {
        DriverItem {
            key: key.to_vec(),
            version: self.version,
            value: self.value.clone(),
            expires_at: self.expires_ms.map(rules::ms_to_ts).into(),
            indexes: self
                .indexes
                .iter()
                .map(|(name, value)| IndexEntry {
                    name: name.clone(),
                    value: value.clone(),
                    ..IndexEntry::default()
                })
                .collect(),
            counter: self.counter,
            ..DriverItem::default()
        }
    }
}

struct LogRow {
    sequence: u64,
    key: Vec<u8>,
    version: u64,
    deleted: bool,
    /// When the row was written, by this process's clock: the trim of the log compares it with the retention.
    logged_ms: i64,
}

struct State {
    items: BTreeMap<Vec<u8>, Row>,
    log: Vec<LogRow>,
    /// The epoch of the log: minted when the log is made, so a log made again has another one.
    epoch: u64,
    /// The highest sequence the trim removed (0: none). It only grows; a tail from below it, or one that falls behind it, is
    /// `sequence_expired`, as on the rqlite and postgres drivers.
    floor: u64,
    /// No item expires before this time (None: no item has an expiry). A bound, not always the earliest expiry: a sweep before it
    /// has nothing to free and is skipped, so a tail's poll costs no walk of the items.
    next_expiry: Option<i64>,
}

impl Default for State {
    /// The log starts with a marker row, sequence 1, so that its head is never 0 (0 means "from now"), and with an epoch
    /// of its own.
    fn default() -> Self {
        Self {
            items: BTreeMap::new(),
            epoch: rules::new_log_epoch()
                .unwrap_or_else(|e| panic!("no random epoch for the log: {e}")),
            log: vec![LogRow {
                sequence: 1,
                key: Vec::new(),
                version: 0,
                deleted: false,
                logged_ms: now_ms(),
            }],
            floor: 0,
            next_expiry: None,
        }
    }
}

impl State {
    fn live(&self, key: &[u8], now: i64) -> Option<&Row> {
        self.items.get(key).filter(|r| r.live(now))
    }

    /// The highest sequence the log has given out: its newest row, or the floor when the trim removed every row.
    fn head(&self) -> u64 {
        self.log
            .last()
            .map_or(self.floor, |r| r.sequence.max(self.floor))
    }

    /// Notes the expiry of an item put in the map, so that the sweep runs by then.
    fn expires(&mut self, expires_ms: Option<i64>) {
        if let Some(e) = expires_ms {
            self.next_expiry = Some(self.next_expiry.map_or(e, |n| n.min(e)));
        }
    }

    /// Frees the expired items, as the sweeper of a real engine does, and logs the removal of each one that
    /// was written with a log row. Expiry is a delete to a watcher. Before the earliest expiry it has nothing to do and walks nothing.
    fn sweep(&mut self, now: i64) {
        if self.next_expiry.is_none_or(|e| e > now) {
            return;
        }
        let gone: Vec<Vec<u8>> = self
            .items
            .iter()
            .filter(|(_, r)| !r.live(now))
            .map(|(k, _)| k.clone())
            .collect();
        for key in gone {
            if let Some(row) = self.items.remove(&key)
                && row.logged
            {
                self.append(&key, row.version, true);
            }
        }
        self.next_expiry = self.items.values().filter_map(|r| r.expires_ms).min();
    }

    /// Trims the change log: the floor rises to the newest sequence logged before `cutoff`, then every row up to the floor goes.
    /// Trimming up to a sequence keeps the log contiguous, as the rqlite and postgres drivers do; a row that the clock put out of order
    /// waits for a later trim.
    fn trim(&mut self, cutoff: i64) {
        if let Some(old) = self
            .log
            .iter()
            .take_while(|r| r.logged_ms < cutoff)
            .last()
            .map(|r| r.sequence)
        {
            self.floor = self.floor.max(old);
        }
        let floor = self.floor;
        let gone = self.log.partition_point(|r| r.sequence <= floor);
        self.log.drain(..gone);
    }

    fn append(&mut self, key: &[u8], version: u64, deleted: bool) {
        let sequence = self.head() + 1;
        self.log.push(LogRow {
            sequence,
            key: key.to_vec(),
            version,
            deleted,
            logged_ms: now_ms(),
        });
    }
}

/// A task that is aborted when its handle is dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The item engine that keeps everything in memory.
#[derive(Clone)]
pub struct MemoryEngine {
    state: Arc<Mutex<State>>,
    retention: Duration,
    sweep_every: Duration,
}

impl Default for MemoryEngine {
    fn default() -> Self {
        Self {
            state: Arc::default(),
            retention: DEFAULT_LOG_RETENTION,
            sweep_every: DEFAULT_SWEEP_INTERVAL,
        }
    }
}

impl MemoryEngine {
    /// An empty engine, whose change log keeps a row for [`DEFAULT_LOG_RETENTION`] and whose sweeper runs every
    /// [`DEFAULT_SWEEP_INTERVAL`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How often the sweeper runs ([`Self::run_sweeper`]); at least a millisecond.
    #[must_use]
    pub fn with_sweep_interval(mut self, every: Duration) -> Self {
        self.sweep_every = every.max(Duration::from_millis(1));
        self
    }

    /// How long the change log keeps a row, at most [`MAX_LOG_RETENTION`] (a longer one is cut to it): the sweeper trims the rows older
    /// than that and raises the floor, and a tail from below the floor is `sequence_expired`.
    #[must_use]
    pub fn with_log_retention(mut self, retention: Duration) -> Self {
        self.retention = retention.min(MAX_LOG_RETENTION);
        self
    }

    /// The ConnectRPC handler of this engine: register it on a server of the consumer's own, or serve it with [`Self::serve`].
    #[must_use]
    pub fn router(self) -> Router {
        Arc::new(self).register(Router::new())
    }

    /// Serves the item contract on `socket` until `shutdown`, with the defaults of [`ServerConfig::new`]: mode 0o600, callers of this
    /// process's uid only.
    ///
    /// # Errors
    ///
    /// When the socket cannot be made, as `atoom_socket::serve`.
    pub async fn serve(
        self,
        socket: &Path,
        shutdown: impl Future<Output = ()> + Send,
    ) -> anyhow::Result<()> {
        self.serve_with(ServerConfig::new(socket), shutdown).await
    }

    /// [`Self::serve`] with a configuration of the socket's own: its mode, its group and the callers it admits. The sweeper
    /// ([`Self::run_sweeper`]) runs while the engine serves.
    ///
    /// # Errors
    ///
    /// When the socket cannot be made, as `atoom_socket::serve`.
    pub async fn serve_with(
        self,
        cfg: ServerConfig,
        shutdown: impl Future<Output = ()> + Send,
    ) -> anyhow::Result<()> {
        // Aborted when this future ends or is dropped, so a serve that is dropped leaves no task behind.
        let _sweeper = AbortOnDrop(tokio::spawn(self.clone().run_sweeper()));
        atoom_socket::serve(cfg, self.router(), shutdown).await
    }

    /// One tick of the sweeper: frees the expired items, logs the removal of those that were logged, and trims the change log past
    /// its retention, raising its floor. [`Self::serve`] runs it on a timer ([`Self::with_sweep_interval`]); a consumer that serves
    /// [`Self::router`] itself runs [`Self::run_sweeper`]; a test may call it to make an expired item leave its delete row at a moment
    /// of its choosing.
    pub fn sweep(&self) {
        let now = now_ms();
        let retention = i64::try_from(self.retention.as_millis()).unwrap_or(i64::MAX);
        let mut st = self.lock();
        st.sweep(now);
        st.trim(now.saturating_sub(retention));
    }

    /// Runs [`Self::sweep`] at the sweep interval, for ever: spawn it beside a server of [`Self::router`], and abort it when the server
    /// stops. [`Self::serve`] does both.
    pub async fn run_sweeper(self) {
        let mut tick = tokio::time::interval(self.sweep_every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.sweep();
        }
    }

    /// Starts again with an empty engine and a new log: what a restore into a new database, or a reset of the log, does to
    /// the sequence. Sequence numbers begin at 1 again, and the log has an epoch the old one did not.
    pub fn reset(&self) {
        *self.lock() = State::default();
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic while the lock was held leaves a map that is still consistent for a test.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl ItemService for MemoryEngine {
    async fn capabilities(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, CapabilitiesRequest>,
    ) -> ServiceResult<CapabilitiesResponse> {
        Response::ok(CapabilitiesResponse {
            store: "memory".to_owned(),
            tail_log: true,
            // Lossy (record 0017): a restart loses every write, so a consumer that requires strict refuses it.
            durability: Durability::DURABILITY_LOSSY.into(),
            // Every add is one step under the one lock.
            counter: true,
            // The key is looked up and recorded in the same step.
            counter_idempotent: true,
            counter_idempotent_keys: u32::try_from(IDEMPOTENT_KEYS).unwrap_or(u32::MAX),
            ..CapabilitiesResponse::default()
        })
    }

    async fn get(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ItemGetRequest>,
    ) -> ServiceResult<ItemGetResponse> {
        let key = request.key.to_vec();
        rules::check_key(&key, "key")?;
        let st = self.lock();
        let Some(row) = st.live(&key, now_ms()) else {
            return Err(refusal::new(ErrorCode::NotFound, "absent", ""));
        };
        Response::ok(ItemGetResponse {
            item: Some(row.item(&key)).into(),
            ..ItemGetResponse::default()
        })
    }

    async fn query(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, QueryRequest>,
    ) -> ServiceResult<QueryResponse> {
        let req = request.to_owned_message();
        // `linearizable` needs no branch: this engine is one process behind one lock, so every read is linearizable.
        if !req.prefix.is_empty() {
            rules::check_key(&req.prefix, "prefix")?;
        }
        let size = rules::page_size(req.page_size)?;
        rules::check_token(&req.page_token, &req.prefix)?;
        if req.index.is_empty() && !req.index_value.is_empty() {
            return Err(refusal::new(ErrorCode::InvalidArgument, "index", "index"));
        }
        let now = now_ms();
        let st = self.lock();
        let log_head = st.head();
        let log_epoch = st.epoch;
        let from = if req.page_token.is_empty() {
            Bound::Included(req.prefix.clone())
        } else {
            Bound::Excluded(req.page_token.clone())
        };
        let mut found: Vec<DriverItem> = st
            .items
            .range((from, Bound::Unbounded))
            .take_while(|(k, _)| k.starts_with(&req.prefix))
            .filter(|(_, r)| r.live(now))
            .filter(|(_, r)| {
                req.index.is_empty()
                    || r.indexes
                        .iter()
                        .any(|(n, v)| *n == req.index && *v == req.index_value)
            })
            .take(size + 1)
            .map(|(k, r)| r.item(k))
            .collect();
        let next_page_token = if found.len() > size {
            found.truncate(size);
            found.last().map(|i| i.key.clone()).unwrap_or_default()
        } else {
            Vec::new()
        };
        Response::ok(QueryResponse {
            items: found,
            next_page_token,
            log_head,
            log_epoch,
            ..QueryResponse::default()
        })
    }

    async fn transact(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, TransactRequest>,
    ) -> ServiceResult<TransactResponse> {
        let req = request.to_owned_message();
        let expected = rules::check_transact(&req)?;
        let now = now_ms();
        let mut st = self.lock();
        for (i, (c, want)) in req.conditions.iter().zip(&expected).enumerate() {
            let held = match (want, st.live(&c.key, now)) {
                (Expected::Absent, row) => row.is_none(),
                (Expected::Version(v), Some(row)) => row.version == *v,
                (Expected::Version(_), None) => false,
            };
            if !held {
                return Err(refusal::new(
                    ErrorCode::Aborted,
                    "version",
                    &format!("conditions[{i}]"),
                ));
            }
        }
        // Nothing below can fail: the transaction is all or none.
        for d in &req.deletes {
            // An item that was written with a log row is logged when it is removed, expired and not swept or not.
            if let Some(row) = st.items.remove(&d.key)
                && (d.log || row.logged)
            {
                st.append(&d.key, row.version, true);
            }
        }
        let mut written = Vec::with_capacity(req.puts.len());
        for p in &req.puts {
            // Over an item past its expiry the version continues: it never goes back (ABA).
            let version = st.items.get(&p.key).map_or(1, |r| r.version + 1);
            let mut indexes: Vec<(String, Vec<u8>)> = p
                .indexes
                .iter()
                .map(|e| (e.name.clone(), e.value.clone()))
                .collect();
            indexes.sort();
            indexes.dedup();
            let row = Row {
                version,
                value: p.value.clone(),
                expires_ms: p.expires_at.as_option().map(rules::ts_to_ms),
                logged: p.log,
                indexes,
                counter: 0,
                keys: Keys::default(),
            };
            written.push(row.item(&p.key));
            st.expires(row.expires_ms);
            st.items.insert(p.key.clone(), row);
            if p.log {
                st.append(&p.key, version, false);
            }
        }
        Response::ok(TransactResponse {
            items: written,
            ..TransactResponse::default()
        })
    }

    async fn add(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, AddRequest>,
    ) -> ServiceResult<AddResponse> {
        let req = request.to_owned_message();
        let most = rules::check_add(&req)?;
        // A delta above the ceiling fits nowhere, a repeat's included: the call is judged on its own arguments before its key (0044).
        if most < 0 {
            return Err(rules::ceiling_refusal());
        }
        let expires_ms = req.expires_at.as_option().map(rules::ts_to_ms);
        let now = now_ms();
        let mut st = self.lock();
        let (counter, version) = match st.items.get_mut(&req.key) {
            // A live item keeps its value, its indexes, its expiry and whether it is logged; the counter and the version change.
            Some(row) if row.live(now) => {
                // A key this item has seen is a repeat: the first answer, and nothing added (record 0044). It is judged before the
                // ceiling, so a repeat of an add that was made is never refused for what the counter is now.
                if let Some((counter, version)) = row.keys.get(&req.idempotency_key) {
                    return Response::ok(AddResponse {
                        counter,
                        version,
                        replayed: true,
                        ..AddResponse::default()
                    });
                }
                if row.counter > most {
                    return Err(rules::ceiling_refusal());
                }
                row.counter += req.delta;
                row.version += 1;
                if !req.idempotency_key.is_empty() {
                    row.keys
                        .record(&req.idempotency_key, row.counter, row.version);
                }
                (row.counter, row.version)
            }
            // An absent or expired item: the counter starts from 0 on an empty item with the add's expiry, and over an expired
            // one the version continues, as for a put.
            held => {
                let version = held.map_or(1, |r| r.version + 1);
                st.expires(expires_ms);
                st.items.insert(
                    req.key.clone(),
                    Row {
                        version,
                        value: Vec::new(),
                        expires_ms,
                        logged: false,
                        indexes: Vec::new(),
                        counter: req.delta,
                        keys: if req.idempotency_key.is_empty() {
                            Keys::default()
                        } else {
                            Keys::one(&req.idempotency_key, req.delta, version)
                        },
                    },
                );
                (req.delta, version)
            }
        };
        Response::ok(AddResponse {
            counter,
            version,
            ..AddResponse::default()
        })
    }

    async fn tail_log(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, TailLogRequest>,
    ) -> ServiceResult<ServiceStream<TailLogResponse>> {
        let (from, epoch) = {
            let st = self.lock();
            let head = st.head();
            let from = match request.from_sequence {
                0 => head,
                // The log keeps the rows after its floor. A sequence below the floor was trimmed; one
                // the log has not reached is refused like one it dropped: a change could be missed. So
                // is one that belongs to another log: the same number names another position.
                n if n < st.floor || n > head || request.log_epoch != st.epoch => {
                    return Err(expired());
                }
                n => n,
            };
            (from, st.epoch)
        };
        let engine = self.clone();
        // The state is the last sequence delivered, the rows read and not yet delivered, and whether the stream has ended with its
        // refusal.
        Response::stream_ok(futures::stream::unfold(
            (from, VecDeque::<TailLogResponse>::new(), false),
            move |(mut last, mut queued, ended)| {
                let engine = engine.clone();
                async move {
                    if ended {
                        return None;
                    }
                    loop {
                        if let Some(row) = queued.pop_front() {
                            last = row.sequence;
                            return Some((Ok(row), (last, queued, false)));
                        }
                        {
                            let mut st = engine.lock();
                            // The log was made again while the stream was open: its rows are not the ones this
                            // stream follows, so it ends, and the watcher lists again. A floor above the last row
                            // delivered is a tail that fell behind the retention: the rows it missed are gone.
                            if st.epoch != epoch || st.floor > last {
                                return Some((Err(expired()), (last, queued, true)));
                            }
                            // Cheap before the earliest expiry: the sweeper frees the items on its timer, and this
                            // only makes an expiry reach a watcher sooner.
                            st.sweep(now_ms());
                            let start = st.log.partition_point(|r| r.sequence <= last);
                            queued.extend(st.log[start..].iter().take(TAIL_BATCH).map(|r| {
                                TailLogResponse {
                                    sequence: r.sequence,
                                    key: r.key.clone(),
                                    version: r.version,
                                    deleted: r.deleted,
                                    ..TailLogResponse::default()
                                }
                            }));
                        }
                        if queued.is_empty() {
                            tokio::time::sleep(TAIL_POLL).await;
                        }
                    }
                }
            },
        ))
    }
}

/// The refusal for a position the log does not hold: dropped, not reached, or of another log.
fn expired() -> ConnectError {
    refusal::new(
        ErrorCode::FailedPrecondition,
        "sequence_expired",
        "from_sequence",
    )
}

#[cfg(test)]
mod tests;
