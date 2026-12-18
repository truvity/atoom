//! The item contract over rqlite (`atoom.store.v1alpha1.ItemService`; store/docs/store-port.md).
//!
//! The driver sees keys, versions, bytes, expiries and index entries. It never parses a key into
//! a kind and never writes a timestamp of its own into an item: its clock only compares with
//! `expires_at` and picks candidates to sweep.

#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine

use std::time::Duration;

use anyhow::{Context, bail};
use atoom_common::refusal;
use atoom_store::atoom::common::v1alpha1::IndexEntry;
use atoom_store::atoom::store::v1alpha1::{
    AddRequest, AddResponse, CapabilitiesRequest, CapabilitiesResponse, DriverItem, Durability,
    ItemGetRequest, ItemGetResponse, ItemService, ItemServiceExt, Put, QueryRequest, QueryResponse,
    TailLogRequest, TailLogResponse, TransactRequest, TransactResponse,
};
use atoom_store_conformance::rules::{self, now_ms};
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream,
};
use serde_json::Value;

use crate::client::{Level, NOT_NULL_FAILED, Outcome, Rq, first_failure, rows, unhex};
use crate::sql::{IDEMPOTENT_KEYS, Ns, SCHEMA_VERSION};

/// How often a tail looks for new log rows (polled every 200 ms).
const TAIL_POLL: Duration = Duration::from_millis(200);

/// The driver: a client of one rqlite node and the tables of one namespace.
#[derive(Clone)]
pub struct Driver {
    rq: Rq,
    ns: Ns,
}

impl Driver {
    /// A driver over `rq` for the namespace `ns`.
    #[must_use]
    pub fn new(rq: Rq, ns: Ns) -> Self {
        Self { rq, ns }
    }

    /// The client of rqlite, for the sweeper.
    #[must_use]
    pub fn rq(&self) -> &Rq {
        &self.rq
    }

    /// The tables, for the sweeper.
    #[must_use]
    pub fn ns(&self) -> &Ns {
        &self.ns
    }

    /// Creates the schema if it is not there, and checks its version. Idempotent, so three boards
    /// may run it at once.
    ///
    /// # Errors
    ///
    /// When rqlite cannot be reached, refuses the statements, or holds another schema version.
    pub async fn ensure_schema(&self) -> anyhow::Result<()> {
        // The epoch for a log that this call creates; an existing log keeps its own (the statements are conditional).
        let epoch = rules::new_log_epoch().context("no random epoch for the log")?;
        let epoch = i64::try_from(epoch).context("epoch")?;
        let out = self.rq.request(&self.ns.ddl(epoch), true).await?;
        if let Some((i, _, message)) = first_failure(&out) {
            bail!("schema statement {i} failed: {message}");
        }
        // A table made before the counter gains its column (every row 0); one that has it refuses the statement, which is done.
        let out = self
            .rq
            .request(&[self.ns.add_counter_column()], true)
            .await?;
        if let Some((_, _, message)) = first_failure(&out)
            && !message.contains("duplicate column name")
        {
            bail!("adding the column counter failed: {message}");
        }
        self.verify_schema(Level::Linearizable).await
    }

    /// [`Self::ensure_schema`], tried again every second until it succeeds or `within` has passed: a service that starts with rqlite
    /// may begin before rqlite has elected a leader.
    ///
    /// # Errors
    ///
    /// The last error of `ensure_schema`, once `within` has passed.
    pub async fn ensure_schema_within(&self, within: Duration) -> anyhow::Result<()> {
        let started = tokio::time::Instant::now();
        loop {
            match self.ensure_schema().await {
                Ok(()) => return Ok(()),
                Err(e) if started.elapsed() < within => {
                    tracing::info!(error = %format!("{e:#}"), "rqlite is not ready; trying again");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(e) => return Err(e.context("rqlite did not become ready")),
            }
        }
    }

    /// Checks that rqlite answers a linearizable read and that the schema is the one this build
    /// speaks (the work of `check`).
    ///
    /// # Errors
    ///
    /// When rqlite cannot be reached, the schema is missing, or its version differs.
    pub async fn verify_schema(&self, level: Level) -> anyhow::Result<()> {
        // `SELECT 1` proves the read path at this level; the second statement is the schema.
        let probe = crate::client::Stmt::new("SELECT 1", vec![]);
        let out = self
            .rq
            .query(
                level,
                &[probe, self.ns.schema_version(), self.ns.counter_column()],
            )
            .await?;
        let one = rows(&out, 0)?
            .first()
            .and_then(|r| r.first())
            .and_then(Value::as_i64);
        anyhow::ensure!(one == Some(1), "SELECT 1 did not answer 1");
        let version = rows(&out, 1)?
            .first()
            .and_then(|r| r.first())
            .and_then(Value::as_i64)
            .context("the schema is not there: run serve once")?;
        anyhow::ensure!(
            version == SCHEMA_VERSION,
            "the schema is version {version}, this driver speaks {SCHEMA_VERSION}: the driver migrates no data, so \
             the host recreates the data of this store"
        );
        anyhow::ensure!(
            rows(&out, 2).is_ok(),
            "the items table has no column counter: run serve once (it adds the column)"
        );
        Ok(())
    }

    /// The epoch of the change log, read linearizably: the value that `QueryResponse.log_epoch` names.
    ///
    /// # Errors
    ///
    /// When rqlite cannot be reached, or the log has no epoch (a schema that `ensure_schema` has not made).
    pub async fn log_epoch(&self) -> anyhow::Result<u64> {
        let out = self
            .rq
            .query(Level::Linearizable, &[self.ns.log_head()])
            .await?;
        rows(&out, 0)?
            .first()
            .and_then(|r| log_position(r))
            .map(|(_, epoch)| epoch)
            .context("the log has no epoch")
    }

    /// The router of the item contract.
    #[must_use]
    pub fn router(self) -> Router {
        std::sync::Arc::new(self).register(Router::new())
    }

    async fn read(
        &self,
        level: Level,
        stmt: crate::client::Stmt,
    ) -> Result<Vec<Vec<Value>>, ConnectError> {
        let out = self.rq.query(level, &[stmt]).await.map_err(engine_down)?;
        rows(&out, 0).map(<[_]>::to_vec).map_err(engine_down)
    }
}

/// An engine failure: the consumer should fail closed on `unavailable`. The reason is logged, never sent: it
/// is rqlite's text.
fn engine_down(e: anyhow::Error) -> ConnectError {
    tracing::warn!(error = %format!("{e:#}"), "the engine failed");
    refusal::new(ErrorCode::Unavailable, "engine", "")
}

/// The key as the text SQLite orders. Keys are checked ASCII before they get here.
fn text(key: &[u8]) -> String {
    String::from_utf8_lossy(key).into_owned()
}

/// Items from rows of [`Ns::get`] and [`Ns::query`]: one row per index entry of an item, grouped by
/// key (the rows come in key order).
fn items(rows: &[Vec<Value>]) -> anyhow::Result<Vec<DriverItem>> {
    let mut out: Vec<DriverItem> = Vec::new();
    for r in rows {
        let [key, version, value, expires, counter, name, index_value] = r.as_slice() else {
            bail!("a row of {} columns, want 7", r.len());
        };
        let key = key.as_str().context("key")?.as_bytes().to_vec();
        if out.last().is_none_or(|i| i.key != key) {
            out.push(DriverItem {
                version: u64::try_from(version.as_i64().context("version")?)?,
                value: unhex(value.as_str().context("value")?).context("value is not hex")?,
                expires_at: expires.as_i64().map(rules::ms_to_ts).into(),
                counter: counter.as_i64().context("counter")?,
                key,
                ..DriverItem::default()
            });
        }
        // A row without an index entry has a NULL name (entry names are never empty).
        if let (Some(name), Some(item)) = (name.as_str(), out.last_mut()) {
            item.indexes.push(IndexEntry {
                name: name.to_owned(),
                value: unhex(index_value.as_str().context("index value")?)
                    .context("index value is not hex")?,
                ..IndexEntry::default()
            });
        }
    }
    Ok(out)
}

impl ItemService for Driver {
    async fn capabilities(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, CapabilitiesRequest>,
    ) -> ServiceResult<CapabilitiesResponse> {
        Response::ok(CapabilitiesResponse {
            store: "rqlite".to_owned(),
            tail_log: true,
            // Strict (record 0012): rqlite acknowledges a write once a quorum of the Raft cluster has it in its log on disk, so a
            // crash of a node or a change of leader keeps it.
            durability: Durability::DURABILITY_STRICT.into(),
            // An add is a guard and an upsert in one request: one transaction, one Raft entry. So is its idempotency key (record
            // 0044): the statements that look for it, record it and answer it are in the same request.
            counter: true,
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
        let (key, linearizable) = (request.key.to_vec(), request.linearizable);
        rules::check_key(&key, "key")?;
        // `weak` unless asked: a follower forwards to the leader, and only a deposed leader in
        // its first second can answer stale (rqlite read consistency, read 2026-11-04).
        let level = if linearizable {
            Level::Linearizable
        } else {
            Level::Weak
        };
        let found = self.read(level, self.ns.get(&text(&key), now_ms())).await?;
        let item = items(&found).map_err(engine_down)?.into_iter().next();
        let Some(item) = item else {
            return Err(refusal::new(ErrorCode::NotFound, "absent", ""));
        };
        Response::ok(ItemGetResponse {
            item: Some(item).into(),
            ..ItemGetResponse::default()
        })
    }

    async fn query(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, QueryRequest>,
    ) -> ServiceResult<QueryResponse> {
        let req = request.to_owned_message();
        if !req.prefix.is_empty() {
            rules::check_key(&req.prefix, "prefix")?;
        }
        let size = rules::page_size(req.page_size)?;
        rules::check_token(&req.page_token, &req.prefix)?;
        if req.index.is_empty() && !req.index_value.is_empty() {
            return Err(refusal::new(ErrorCode::InvalidArgument, "index", "index"));
        }
        let after = (!req.page_token.is_empty()).then(|| text(&req.page_token));
        let index =
            (!req.index.is_empty()).then_some((req.index.as_str(), req.index_value.as_slice()));
        // One item more than the page says whether there is a next page.
        let stmt = self.ns.query(
            &text(&req.prefix),
            after.as_deref(),
            index,
            size + 1,
            now_ms(),
        );
        // The log head first, in the same request as the page: the page shows at least everything up to it, so a watch
        // from it misses nothing (it may repeat a change the page already shows).
        // `weak` unless asked, as for a get. A linearizable listing is rqlite's `linearizable` level: the leader confirms
        // with a quorum that it still leads before it answers. rqlite either answers at that level or fails the request,
        // and a failure is `unavailable`, never an answer at a weaker level (the contract of `linearizable`).
        let level = if req.linearizable {
            Level::Linearizable
        } else {
            Level::Weak
        };
        let out = self
            .rq
            .query(level, &[self.ns.log_head(), stmt])
            .await
            .map_err(engine_down)?;
        let (log_head, log_epoch) = rows(&out, 0)
            .ok()
            .and_then(|r| r.first())
            .and_then(|r| log_position(r))
            .ok_or_else(|| engine_down(anyhow::anyhow!("the log head is not readable")))?;
        let mut found = items(rows(&out, 1).map_err(engine_down)?).map_err(engine_down)?;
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
        let ns = &self.ns;

        // Guards first, then deletes, then puts: one request, one transaction, one Raft entry.
        let mut stmts = Vec::new();
        for (c, want) in req.conditions.iter().zip(&expected) {
            stmts.push(ns.guard(&text(&c.key), *want, now));
        }
        let guards = stmts.len();
        for d in &req.deletes {
            let key = text(&d.key);
            // Always asked: an item that was written with a log row is logged when it is removed, whatever the request.
            stmts.push(ns.log_delete(&key, now, d.log));
            stmts.push(ns.delete_index(&key));
            stmts.push(ns.delete_keys(&key));
            stmts.push(ns.delete_item(&key));
        }
        // The position of each put's `RETURNING` statement.
        let mut returning = Vec::with_capacity(req.puts.len());
        for p in &req.puts {
            let key = text(&p.key);
            stmts.push(ns.delete_index(&key));
            stmts.push(ns.delete_keys(&key));
            returning.push(stmts.len());
            stmts.push(ns.upsert(&key, &p.value, expires_ms(p), p.log));
            let mut entries: Vec<_> = p.indexes.iter().map(|e| (&e.name, &e.value)).collect();
            entries.sort();
            entries.dedup();
            for (name, value) in entries {
                stmts.push(ns.insert_index(&key, name, value));
            }
            if p.log {
                stmts.push(ns.log_put(&key, now));
            }
        }
        if stmts.is_empty() {
            return Response::ok(TransactResponse::default());
        }

        let out = self.rq.request(&stmts, true).await.map_err(engine_down)?;
        if let Some((i, code, message)) = first_failure(&out) {
            // A guard fails with a NOT NULL constraint; anything else in the guard range, or past
            // it, is the engine and not a lost condition.
            if i < guards && code.is_some_and(|c| c == NOT_NULL_FAILED) {
                return Err(refusal::new(
                    ErrorCode::Aborted,
                    "version",
                    &format!("conditions[{i}]"),
                ));
            }
            return Err(engine_down(anyhow::anyhow!(
                "statement {i} failed: {message}"
            )));
        }
        let mut written = Vec::with_capacity(req.puts.len());
        for (p, at) in req.puts.iter().zip(returning) {
            let version = self.returned_version(&out, at).map_err(engine_down)?;
            written.push(written_item(p, version));
        }
        Response::ok(TransactResponse {
            items: written,
            ..TransactResponse::default()
        })
    }

    /// One request, one transaction, one Raft entry: the removal of the index entries and the idempotency keys of an expired item,
    /// the guard of the ceiling, the upsert that adds and returns the counter and the version, and the record of the add's
    /// idempotency key (record 0044) with the removal of the oldest keys of the item past the newest `IDEMPOTENT_KEYS`. Never a read
    /// and then a compare-and-set.
    async fn add(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, AddRequest>,
    ) -> ServiceResult<AddResponse> {
        let req = request.to_owned_message();
        let most = rules::check_add(&req)?;
        // Even an absent item starts from 0, so no add fits under a bound below 0.
        if most < 0 {
            return Err(rules::ceiling_refusal());
        }
        let key = text(&req.key);
        let idem = req.idempotency_key.as_str();
        let now = now_ms();
        let expires = req.expires_at.as_option().map(rules::ts_to_ms);
        let ns = &self.ns;
        // The keys of an item that has expired go first, so that the guard and the add see only the keys of a live item. The guard
        // does not fail for a repeat, the add does not apply to one (no row comes back), and the key of an add that was made is
        // recorded with the counter and version it answered; the last statement reads them, for the answer to a repeat.
        let stmts = [
            ns.delete_expired_index(&key, now),
            ns.delete_expired_keys(&key, now),
            ns.counter_guard(&key, most, now, idem),
            ns.add(&key, req.delta, expires, now, idem),
            ns.record_key(&key, idem),
            ns.evict_keys(&key, IDEMPOTENT_KEYS),
            ns.get_key(&key, idem),
        ];
        let out = self.rq.request(&stmts, true).await.map_err(engine_down)?;
        if let Some((i, code, message)) = first_failure(&out) {
            if i == 2 && code.is_some_and(|c| c == NOT_NULL_FAILED) {
                return Err(rules::ceiling_refusal());
            }
            return Err(engine_down(anyhow::anyhow!(
                "statement {i} failed: {message}"
            )));
        }
        let made = rows(&out, 3)
            .map_err(engine_down)?
            .first()
            .cloned()
            .filter(|r| !r.is_empty());
        let (row, replayed) = match made {
            Some(row) => (row, false),
            None if !idem.is_empty() => (
                rows(&out, 6)
                    .map_err(engine_down)?
                    .first()
                    .cloned()
                    .unwrap_or_default(),
                true,
            ),
            None => (Vec::new(), false),
        };
        let (Some(counter), Some(version)) = (
            row.first().and_then(Value::as_i64),
            row.get(1).and_then(Value::as_i64),
        ) else {
            return Err(engine_down(anyhow::anyhow!(
                "the add returned no counter and version"
            )));
        };
        Response::ok(AddResponse {
            counter,
            version: u64::try_from(version).map_err(|e| engine_down(e.into()))?,
            replayed,
            ..AddResponse::default()
        })
    }

    async fn tail_log(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, TailLogRequest>,
    ) -> ServiceResult<ServiceStream<TailLogResponse>> {
        let from_sequence = request.from_sequence;
        // The head is read linearizably: a resume point ahead of a lagging answer must not look
        // like a sequence the log never reached.
        let (newest, floor, epoch) = self
            .read(Level::Linearizable, self.ns.log_head())
            .await?
            .into_iter()
            .next()
            .and_then(|r| {
                let epoch = u64::try_from(r.get(2)?.as_i64()?)
                    .ok()
                    .filter(|e| *e != 0)?;
                Some((r.first()?.as_i64()?, r.get(1)?.as_i64()?, epoch))
            })
            .ok_or_else(|| engine_down(anyhow::anyhow!("the log head is not readable")))?;
        let head = newest.max(floor);
        let from = match i64::try_from(from_sequence) {
            Ok(0) => head,
            // A sequence below the floor was trimmed; one above the head was never reached (the
            // log was reset, or the watcher made it up); one under another epoch belongs to another
            // log, where the same number names another position. Either way a change could be missed.
            Ok(n) if n < floor || n > head || request.log_epoch != epoch => return Err(expired()),
            Ok(n) => n,
            Err(_) => return Err(expired()),
        };
        let driver = self.clone();
        // State: the last sequence delivered, the rows read but not yet delivered, and whether the
        // stream has failed (it ends after its error; the watcher resumes from its point).
        Response::stream_ok(futures::stream::unfold(
            (
                from,
                std::collections::VecDeque::<TailLogResponse>::new(),
                false,
            ),
            move |(mut last, mut queued, failed)| {
                let driver = driver.clone();
                async move {
                    if failed {
                        return None;
                    }
                    loop {
                        if let Some(row) = queued.pop_front() {
                            last = i64::try_from(row.sequence).unwrap_or(last);
                            return Some((Ok(row), (last, queued, false)));
                        }
                        match driver.poll(last, epoch).await {
                            Ok(None) => tokio::time::sleep(TAIL_POLL).await,
                            Ok(Some(rows)) => queued.extend(rows),
                            Err(e) => return Some((Err(e), (last, queued, true))),
                        }
                    }
                }
            },
        ))
    }
}

impl Driver {
    /// The log rows after `last` of the log with `epoch`, or `None` when there are none yet. The rows are read first and
    /// the floor after, in one query: the floor only grows, so if it is not above `last` when it
    /// is read, nothing after `last` was trimmed before the rows were read and the rows are
    /// complete. If it is above `last` the tail has fallen behind the retention and the rows it
    /// missed are gone: that is `sequence_expired`, never a silent skip. So is an epoch that is not
    /// the tail's: the log was made again, and its rows are not the ones this tail follows.
    ///
    /// # Errors
    ///
    /// `sequence_expired` as above, or `unavailable` / `engine`.
    pub async fn poll(
        &self,
        last: i64,
        epoch: u64,
    ) -> Result<Option<Vec<TailLogResponse>>, ConnectError> {
        let out = self
            .rq
            .query(Level::Weak, &[self.ns.log_after(last), self.ns.log_state()])
            .await
            .map_err(engine_down)?;
        let (floor, now_epoch) = rows(&out, 1)
            .ok()
            .and_then(|r| r.first())
            .and_then(|r| {
                Some((
                    r.first()?.as_i64()?,
                    u64::try_from(r.get(1)?.as_i64()?).ok()?,
                ))
            })
            .ok_or_else(|| engine_down(anyhow::anyhow!("the log floor is not readable")))?;
        // The rows and the epoch come from one read: rows of another log are never delivered to a tail of this one.
        if floor > last || now_epoch != epoch {
            return Err(expired());
        }
        let found = rows(&out, 0).map_err(engine_down)?;
        if found.is_empty() {
            return Ok(None);
        }
        log_rows(found).map(Some).map_err(engine_down)
    }

    /// The version `RETURNING` gave for the statement at `at`.
    fn returned_version(&self, out: &[Outcome], at: usize) -> anyhow::Result<u64> {
        let v = rows(out, at)?
            .first()
            .and_then(|r| r.first())
            .and_then(Value::as_i64)
            .context("the write returned no version")?;
        Ok(u64::try_from(v)?)
    }
}

/// The head and the epoch of the log from a row of [`Ns::log_head`]: the newest sequence or the floor, whichever is higher,
/// and the epoch, which is never 0 (a log without one is not read: that is an engine failure, not a position).
fn log_position(r: &[Value]) -> Option<(u64, u64)> {
    let head = u64::try_from(r.first()?.as_i64()?.max(r.get(1)?.as_i64()?)).ok()?;
    let epoch = u64::try_from(r.get(2)?.as_i64()?)
        .ok()
        .filter(|e| *e != 0)?;
    Some((head, epoch))
}

fn expired() -> ConnectError {
    refusal::new(
        ErrorCode::FailedPrecondition,
        "sequence_expired",
        "from_sequence",
    )
}

fn log_rows(found: &[Vec<Value>]) -> anyhow::Result<Vec<TailLogResponse>> {
    found
        .iter()
        .map(|r| {
            let [seq, key, version, deleted] = r.as_slice() else {
                bail!("a log row of {} columns, want 4", r.len());
            };
            Ok(TailLogResponse {
                sequence: u64::try_from(seq.as_i64().context("seq")?)?,
                key: key.as_str().context("key")?.as_bytes().to_vec(),
                version: u64::try_from(version.as_i64().context("version")?)?,
                deleted: deleted.as_i64().context("deleted")? != 0,
                ..TailLogResponse::default()
            })
        })
        .collect()
}

/// The expiry of a put as the item keeps it: milliseconds since the epoch, saturating at the bounds of `i64`
/// ([`rules::ts_to_ms`]), or none.
fn expires_ms(p: &Put) -> Option<i64> {
    p.expires_at.as_option().map(rules::ts_to_ms)
}

/// The item a put wrote, as a read would show it: the expiry is the one the row holds ([`expires_ms`]), not the request's, so
/// an expiry out of range answers the bound and one below a millisecond answers it rounded down.
fn written_item(p: &Put, version: u64) -> DriverItem {
    DriverItem {
        key: p.key.clone(),
        version,
        value: p.value.clone(),
        expires_at: expires_ms(p).map(rules::ms_to_ts).into(),
        indexes: dedup_sorted(&p.indexes),
        ..DriverItem::default()
    }
}

/// The index entries of a put as a read would show them: by name, then value, without repeats.
fn dedup_sorted(entries: &[IndexEntry]) -> Vec<IndexEntry> {
    let mut v: Vec<_> = entries
        .iter()
        .map(|e| (e.name.clone(), e.value.clone()))
        .collect();
    v.sort();
    v.dedup();
    v.into_iter()
        .map(|(name, value)| IndexEntry {
            name,
            value,
            ..IndexEntry::default()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_expiring(seconds: i64, nanos: i32) -> Put {
        let mut at = rules::ms_to_ts(0);
        (at.seconds, at.nanos) = (seconds, nanos);
        Put {
            key: b"k".to_vec(),
            value: b"v".to_vec(),
            expires_at: at.into(),
            ..Put::default()
        }
    }

    fn answered(p: &Put) -> Option<(i64, i32)> {
        written_item(p, 1)
            .expires_at
            .as_option()
            .map(|t| (t.seconds, t.nanos))
    }

    /// A put answers the expiry the row holds: an expiry out of range is the bound `rules::ts_to_ms` saturates to, and one below
    /// a millisecond is rounded down, as a read of the row shows it.
    #[test]
    fn a_put_answers_the_expiry_the_row_holds() {
        let bound = |ms: i64| {
            let t = rules::ms_to_ts(ms);
            Some((t.seconds, t.nanos))
        };
        assert_eq!(
            answered(&put_expiring(i64::MAX / 1000 + 1, 0)),
            bound(i64::MAX)
        );
        assert_eq!(
            answered(&put_expiring(i64::MIN / 1000 - 1, 0)),
            bound(i64::MIN)
        );
        assert_eq!(answered(&put_expiring(5, 1_500_000)), Some((5, 1_000_000)));
        assert_eq!(answered(&put_expiring(5, 0)), Some((5, 0)));
        assert_eq!(answered(&Put::default()), None);
    }
}
