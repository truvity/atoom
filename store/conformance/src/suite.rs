//! The item-port suite: the cases every engine behind `atoom.store.v1alpha1.ItemService` must
//! pass (docs/store-port.md "The contract" and "The command line and the suite").
//!
//! The suite speaks the contract and nothing else, over a client the caller dials. It writes under
//! a prefix of its own, `conformance-<run>/`, and removes what it wrote at the end, so it can run
//! against a driver that serves a real namespace.

use std::future::Future;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use atoom_common::atoom::common::v1alpha1::Refusal;
use atoom_socket::{Client, Transport};
use atoom_store::atoom::common::v1alpha1::IndexEntry;
use atoom_store::atoom::store::v1alpha1::__buffa::oneof::condition::Expect;
use atoom_store::atoom::store::v1alpha1::{
    AddRequest, AddResponse, CapabilitiesRequest, CapabilitiesResponse, Condition, Delete,
    DriverItem, Durability, ItemGetRequest, ItemServiceClient, Put, QueryRequest, TailLogRequest,
    TailLogResponse, TransactRequest,
};
use buffa_types::google::protobuf::Timestamp;
use connectrpc::ConnectError;
use connectrpc::error::ErrorCode;

use crate::rules::{self, MAX_PAGE, ms_to_ts, now_ms};
use crate::{Case, run_case, skip_case};

type Rpc = ItemServiceClient<Transport>;

/// How long the suite waits for a message that must arrive, and for one that must not.
const ARRIVES: Duration = Duration::from_secs(10);
const SILENT: Duration = Duration::from_millis(700);

/// Runs every case against the engine behind `client` and returns their results. The caller
/// decides what a failure means ([`crate::report`] fails on any failed case and on none run).
pub async fn item_suite(client: Client) -> Vec<Case> {
    item_suite_expecting(client, Claims::default()).await
}

/// [`item_suite`], holding the driver also to what `expect` says of it (the durability its documentation gives it).
pub async fn item_suite_expecting(client: Client, expect: Claims) -> Vec<Case> {
    let s = Suite::new(client);
    // What the driver declares decides which cases run (plan R4). A driver that does not serve `Capabilities` offers every call, as
    // the drivers did before the call existed; a driver that answers it must answer it truthfully, which the first case holds it to.
    let (caps, caps_case) = match s.capabilities().await {
        Ok(c) => (c, run_case("capabilities", async { Ok(()) }).await),
        Err(e) => (
            None,
            run_case("capabilities", async {
                Err(e).context("the Capabilities call")
            })
            .await,
        ),
    };
    let caps_case = match &caps {
        Some(c) if c.store.is_empty() => {
            run_case("capabilities", async { bail!("the driver names no store") }).await
        }
        _ => caps_case,
    };
    let tail = caps.as_ref().is_none_or(|c| c.tail_log);
    let no_tail = "the driver does not declare the change log (capabilities.tail_log is false)";
    let mut cases = vec![
        caps_case,
        durability_case(caps.as_ref(), expect.durability).await,
        // A crash and a restart are out of the kit's reach through a socket; a test that can restart the engine runs
        // durability_before_crash and durability_after_restart around one (the rqlite driver's tests do).
        skip_case(
            "durability_survives_restart",
            "the kit cannot crash or restart the engine behind a socket; a driver's own test does, with \
             durability_before_crash and durability_after_restart",
        ),
        run_case("item_round_trip", s.item_round_trip()).await,
        run_case("create_if_absent_twice", s.create_if_absent_twice()).await,
        run_case("update_at_version_and_stale", s.update_versions()).await,
        run_case("delete_at_version", s.delete_at_version()).await,
        run_case("transact_all_or_none", s.transact_all_or_none()).await,
        run_case("one_put_one_condition", s.one_put_one_condition()).await,
        run_case(
            "expiry",
            retried_once_on_dynamodb_local("expiry", |n| s.expiry(n)),
        )
        .await,
        run_case(
            "version_never_decreases",
            retried_once_on_dynamodb_local("version_never_decreases", |n| {
                s.version_never_decreases(n)
            }),
        )
        .await,
        run_case(
            "expiry_out_of_range",
            s.expiry_out_of_range(caps.as_ref().is_none_or(|c| c.counter)),
        )
        .await,
        run_case("prefix_query_order_and_paging", s.prefix_paging()).await,
        run_case("index_query", s.index_query()).await,
    ];
    if tail {
        cases.push(run_case("log_order_and_from_sequence", s.log_order()).await);
        cases.push(run_case("sequence_expired", s.sequence_expired()).await);
        cases.push(run_case("query_log_head", s.query_log_head()).await);
        cases.push(run_case("log_epoch", s.log_epoch()).await);
    } else {
        for name in [
            "log_order_and_from_sequence",
            "sequence_expired",
            "query_log_head",
            "log_epoch",
        ] {
            cases.push(skip_case(name, no_tail));
        }
    }
    cases.push(run_case("linearizable_query", s.linearizable_query()).await);
    if tail {
        cases.push(run_case("expired_delete_is_logged", s.expired_delete_is_logged()).await);
        cases.push(run_case("transact_logs_atomically", s.transact_logs_atomically()).await);
    } else {
        cases.push(skip_case("expired_delete_is_logged", no_tail));
        cases.push(skip_case("transact_logs_atomically", no_tail));
        // What a driver without the change log owes instead: it says no, and never takes a log row it will not write.
        cases.push(run_case("no_log_is_refused", s.no_log_is_refused()).await);
    }
    cases.push(
        run_case(
            "concurrent_takers_one_winner",
            s.concurrent_takers_one_winner(),
        )
        .await,
    );
    if caps.as_ref().is_none_or(|c| c.counter) {
        cases.push(run_case("counter_add_and_ceiling", s.counter_add_and_ceiling()).await);
        cases.push(run_case("counter_concurrent_adds", s.counter_concurrent_adds()).await);
        cases.push(run_case("counter_expiry", s.counter_expiry()).await);
        // The idempotency key of an add (record 0044): a driver that declares it is held to it; one that does not owes a refusal.
        // A driver that does not serve Capabilities predates the field and declares nothing.
        cases
            .push(counter_idempotent_declared_case(caps.as_ref(), expect.counter_idempotent).await);
        if caps.as_ref().is_some_and(|c| c.counter_idempotent) {
            cases.push(run_case("counter_idempotent_repeat", s.counter_idempotent_repeat()).await);
            cases.push(
                run_case(
                    "counter_idempotent_concurrent",
                    s.counter_idempotent_concurrent(),
                )
                .await,
            );
            cases.push(run_case("counter_idempotent_keys", s.counter_idempotent_keys()).await);
            cases
                .push(run_case("counter_idempotent_refusal", s.counter_idempotent_refusal()).await);
            cases.push(
                run_case(
                    "counter_idempotent_forgotten",
                    s.counter_idempotent_forgotten(),
                )
                .await,
            );
            let declared = caps.as_ref().map_or(0, |c| c.counter_idempotent_keys);
            if (1..=MAX_DECLARED_KEYS).contains(&declared) {
                cases.push(
                    run_case(
                        "counter_idempotent_newest",
                        s.counter_idempotent_newest(declared),
                    )
                    .await,
                );
            } else {
                cases.push(skip_case(
                    "counter_idempotent_newest",
                    "the driver declares no counter_idempotent_keys (counter_idempotent_declared fails)",
                ));
            }
            cases
                .push(run_case("idempotency_key_is_checked", s.idempotency_key_is_checked()).await);
        } else {
            let none = "the driver does not declare idempotent adds (capabilities.counter_idempotent is false)";
            for name in [
                "counter_idempotent_repeat",
                "counter_idempotent_concurrent",
                "counter_idempotent_keys",
                "counter_idempotent_refusal",
                "counter_idempotent_forgotten",
                "counter_idempotent_newest",
                "idempotency_key_is_checked",
            ] {
                cases.push(skip_case(name, none));
            }
            // What a driver that does not serve the key owes instead: it says no, and never adds without the key's protection.
            cases.push(run_case("no_idempotency_is_refused", s.no_idempotency_is_refused()).await);
        }
    } else {
        let no_counter = "the driver does not declare the counter (capabilities.counter is false)";
        for name in [
            "counter_add_and_ceiling",
            "counter_concurrent_adds",
            "counter_expiry",
        ] {
            cases.push(skip_case(name, no_counter));
        }
        // What a driver without the counter owes instead: it says no, and never adds by a read and a compare-and-set.
        cases.push(run_case("no_counter_is_refused", s.no_counter_is_refused()).await);
    }
    // What the cases wrote is removed; a failure to do so is a failed case of its own, so a driver
    // that cannot delete does not pass.
    cases.push(run_case("cleanup", s.cleanup()).await);
    cases
}

/// What a run holds a driver to beyond the contract.
#[derive(Clone, Copy, Debug, Default)]
pub struct Claims {
    /// The durability the driver must declare (record 0012): `Some(Durability::DURABILITY_UNSPECIFIED)` for a driver that
    /// declares none. `None` holds it only to the closed list: strict, lossy, or none declared.
    pub durability: Option<Durability>,
    /// True: the driver must declare `counter_idempotent` (record 0044), so that its idempotent-add cases run and are not skipped.
    /// False holds it to nothing: a driver that does not declare it runs `no_idempotency_is_refused` instead.
    pub counter_idempotent: bool,
}

/// The most keys of an item that a driver may declare it keeps (`counter_idempotent_keys`): the kit adds more than twice as many to see
/// the oldest forgotten, so the bound keeps a run short.
const MAX_DECLARED_KEYS: u32 = 4096;

/// The case `counter_idempotent_declared`: a driver that is expected to serve the idempotency key of an add declares it. Without
/// an expectation it is skipped.
async fn counter_idempotent_declared_case(
    caps: Option<&CapabilitiesResponse>,
    expect: bool,
) -> Case {
    if !expect {
        return skip_case(
            "counter_idempotent_declared",
            "the run does not hold the driver to the idempotency key (no expectation given)",
        );
    }
    let declared = caps.is_some_and(|c| c.counter && c.counter_idempotent);
    let keys = caps.map_or(0, |c| c.counter_idempotent_keys);
    run_case("counter_idempotent_declared", async move {
        ensure!(
            declared,
            "the driver must declare counter and counter_idempotent (record 0044)"
        );
        ensure!(
            (1..=MAX_DECLARED_KEYS).contains(&keys),
            "the driver must declare counter_idempotent_keys, 1 to {MAX_DECLARED_KEYS} (it says {keys})"
        );
        Ok(())
    })
    .await
}

/// The case `durability`: the driver declares one of the values of record 0012, `strict` or `lossy`, and the one `expect`
/// names when it names one. A driver that declares none (one from before the field) is skipped unless it was expected to declare
/// none; a value outside the list fails.
async fn durability_case(caps: Option<&CapabilitiesResponse>, expect: Option<Durability>) -> Case {
    let Some(caps) = caps else {
        return skip_case(
            "durability",
            "the driver does not serve Capabilities, so it declares no durability",
        );
    };
    let declared = caps.durability.as_known();
    match (declared, expect) {
        (Some(Durability::DURABILITY_UNSPECIFIED), None) => skip_case(
            "durability",
            "the driver declares no durability (capabilities.durability is unset): a driver from before the field",
        ),
        _ => {
            run_case("durability", async move {
                let Some(d) = declared else {
                    bail!(
                        "capabilities.durability is {:?}, a value record 0012 does not name",
                        caps.durability
                    )
                };
                if let Some(want) = expect {
                    ensure!(
                        d == want,
                        "capabilities.durability is {d:?}; this driver must declare {want:?}"
                    );
                }
                Ok(())
            })
            .await
        }
    }
}

/// The items a crash must not lose: what [`durability_before_crash`] wrote and saw acknowledged.
#[derive(Clone, Debug)]
pub struct Survivors {
    base: String,
    items: Vec<DriverItem>,
    /// The counter the adds before the crash left, as the last add answered it (key, counter, version); `None` for a driver
    /// that does not serve `Add`.
    counter: Option<(Vec<u8>, i64, u64)>,
}

/// How many adds [`durability_before_crash`] makes to its counter, and how much each adds.
const SURVIVING_ADDS: i64 = 5;
const SURVIVING_DELTA: i64 = 3;

/// How many items [`durability_before_crash`] writes.
const SURVIVORS: usize = 20;

/// Writes items one transaction at a time and returns what the driver acknowledged, for [`durability_after_restart`] to find
/// again after the engine has crashed and come back. A driver that declares `strict` (record 0012) loses none of them.
///
/// # Errors
///
/// A write that the driver does not acknowledge as written.
pub async fn durability_before_crash(client: Client) -> anyhow::Result<Survivors> {
    let s = Suite::new(client);
    let mut items = Vec::with_capacity(SURVIVORS);
    for i in 0..SURVIVORS {
        let k = s.key("durability", &format!("{i:02}"));
        let value = format!("acknowledged before the crash {i}").into_bytes();
        let wrote = s
            .transact(vec![absent(&k)], vec![put(&k, &value)], vec![])
            .await
            .context("a write before the crash")?;
        ensure!(
            wrote.len() == 1 && wrote[0].version == 1,
            "the write was not acknowledged at version 1"
        );
        items.push(DriverItem {
            key: k,
            version: 1,
            value,
            ..DriverItem::default()
        });
    }
    // The counter: a driver that serves `Add` keeps every acknowledged add across the crash.
    let counter = if s.capabilities().await?.is_none_or(|c| c.counter) {
        let k = s.key("durability", "counter");
        let mut last = (0, 0);
        for _ in 0..SURVIVING_ADDS {
            last = s
                .add(&k, SURVIVING_DELTA, i64::MAX, None)
                .await
                .context("an add before the crash")?;
        }
        ensure!(
            last == (
                SURVIVING_ADDS * SURVIVING_DELTA,
                SURVIVING_ADDS.unsigned_abs()
            ),
            "the adds before the crash were acknowledged as counter {} at version {}",
            last.0,
            last.1
        );
        Some((k, last.0, last.1))
    } else {
        None
    };
    Ok(Survivors {
        base: s.base,
        items,
        counter,
    })
}

/// Reads back, at `linearizable: true`, every item [`durability_before_crash`] wrote, through a client of the engine after its
/// restart, and removes them. Every item must be there with its value and version.
///
/// # Errors
///
/// An item that is gone or changed, or a read or a removal that fails.
pub async fn durability_after_restart(client: Client, survivors: &Survivors) -> anyhow::Result<()> {
    let s = Suite {
        client,
        base: survivors.base.clone(),
    };
    for want in &survivors.items {
        let name = String::from_utf8_lossy(&want.key).into_owned();
        let got = s
            .get(&want.key, true)
            .await
            .with_context(|| format!("{name}, acknowledged before the crash, after the restart"))?;
        ensure!(
            got.value == want.value && got.version == want.version,
            "{name} came back changed after the restart (version {})",
            got.version
        );
    }
    let mut deletes: Vec<Delete> = survivors.items.iter().map(|i| del(&i.key)).collect();
    if let Some((key, counter, version)) = &survivors.counter {
        let got = s
            .get(key, true)
            .await
            .context("the counter, added to before the crash, after the restart")?;
        ensure!(
            got.counter == *counter && got.version == *version,
            "the counter came back as {} at version {} after the restart, want {counter} at version {version}",
            got.counter,
            got.version
        );
        deletes.push(del(key));
    }
    s.transact(vec![], vec![], deletes)
        .await
        .context("removing what durability_before_crash wrote")?;
    Ok(())
}

struct Suite {
    client: Client,
    /// `conformance-<run>`: the one prefix of every key of this run.
    base: String,
}

impl Suite {
    fn new(client: Client) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Self {
            client,
            base: format!("conformance-{:x}{:x}", nanos, std::process::id()),
        }
    }

    fn rpc(&self) -> Rpc {
        ItemServiceClient::new(self.client.transport(), self.client.config())
    }

    /// A key of this run: `conformance-<run>/<case>/<name>`.
    fn key(&self, case: &str, name: &str) -> Vec<u8> {
        format!("{}/{case}/{name}", self.base).into_bytes()
    }

    async fn get(&self, key: &[u8], linearizable: bool) -> Result<DriverItem, ConnectError> {
        let r = self
            .rpc()
            .get(ItemGetRequest {
                key: key.to_vec(),
                linearizable,
                ..ItemGetRequest::default()
            })
            .await?
            .into_owned();
        Ok(r.item.as_option().cloned().unwrap_or_default())
    }

    async fn transact(
        &self,
        conditions: Vec<Condition>,
        puts: Vec<Put>,
        deletes: Vec<Delete>,
    ) -> Result<Vec<DriverItem>, ConnectError> {
        let r = self
            .rpc()
            .transact(TransactRequest {
                conditions,
                puts,
                deletes,
                ..TransactRequest::default()
            })
            .await?
            .into_owned();
        Ok(r.items)
    }

    /// `Add`: the counter and the version it answers.
    async fn add(
        &self,
        key: &[u8],
        delta: i64,
        ceiling: i64,
        expires_ms: Option<i64>,
    ) -> Result<(i64, u64), ConnectError> {
        let r = self
            .rpc()
            .add(AddRequest {
                key: key.to_vec(),
                delta,
                ceiling,
                expires_at: expires_ms.map(ms_to_ts).into(),
                ..AddRequest::default()
            })
            .await?
            .into_owned();
        Ok((r.counter, r.version))
    }

    /// `Add` with an idempotency key: the whole answer.
    async fn add_keyed(
        &self,
        key: &[u8],
        delta: i64,
        ceiling: i64,
        idempotency_key: &str,
    ) -> Result<AddResponse, ConnectError> {
        Ok(self
            .rpc()
            .add(AddRequest {
                key: key.to_vec(),
                delta,
                ceiling,
                idempotency_key: idempotency_key.to_owned(),
                ..AddRequest::default()
            })
            .await?
            .into_owned())
    }

    async fn query(
        &self,
        prefix: &[u8],
        index: Option<(&str, &[u8])>,
        page_size: i32,
        token: Vec<u8>,
    ) -> Result<(Vec<DriverItem>, Vec<u8>), ConnectError> {
        let r = self
            .rpc()
            .query(QueryRequest {
                prefix: prefix.to_vec(),
                index: index.map(|i| i.0.to_owned()).unwrap_or_default(),
                index_value: index.map(|i| i.1.to_vec()).unwrap_or_default(),
                page_size,
                page_token: token,
                ..QueryRequest::default()
            })
            .await?
            .into_owned();
        Ok((r.items, r.next_page_token))
    }

    /// Every item under `prefix`, page by page.
    async fn query_all(&self, prefix: &[u8], page_size: i32) -> anyhow::Result<Vec<DriverItem>> {
        let (mut all, mut token) = (Vec::new(), Vec::new());
        for _ in 0..1000 {
            let (items, next) = self.query(prefix, None, page_size, token).await?;
            all.extend(items);
            if next.is_empty() {
                return Ok(all);
            }
            token = next;
        }
        bail!("a listing that never ends")
    }

    /// What the driver declares, or `None` when it does not serve `Capabilities` (then it offers every call).
    async fn capabilities(
        &self,
    ) -> Result<Option<atoom_store::atoom::store::v1alpha1::CapabilitiesResponse>, ConnectError>
    {
        match self
            .rpc()
            .capabilities(CapabilitiesRequest::default())
            .await
        {
            Ok(r) => Ok(Some(r.into_owned())),
            Err(e) if e.code == ErrorCode::Unimplemented => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// A driver that does not keep the change log refuses what would need it, and writes nothing: `TailLog` is unimplemented, a put or
    /// a delete that asks for a log row is `unimplemented/log` (not silently written without the row), and the refused transaction
    /// leaves the item absent.
    async fn no_log_is_refused(&self) -> anyhow::Result<()> {
        let k = self.key("nolog", "a");
        let logged = Put {
            log: true,
            ..put(&k, b"v")
        };
        let r = self.transact(vec![absent(&k)], vec![logged], vec![]).await;
        expect_refusal(r, ErrorCode::Unimplemented, "log", Some("puts[0].log"))?;
        ensure!(
            is_absent(self.get(&k, true).await),
            "a put that asked for a log row was written without one"
        );
        let delete = Delete {
            key: k.clone(),
            log: true,
            ..Delete::default()
        };
        let r = self.transact(vec![], vec![], vec![delete]).await;
        expect_refusal(r, ErrorCode::Unimplemented, "log", Some("deletes[0].log"))?;
        // Without the flag the same writes are fine.
        self.transact(vec![absent(&k)], vec![put(&k, b"v")], vec![])
            .await?;
        self.transact(vec![], vec![], vec![del(&k)]).await?;
        // The tail is unimplemented, at the call or as the first thing its stream says.
        match self.open_tail(0, 0).await {
            Err(e) => ensure!(
                e.code == ErrorCode::Unimplemented,
                "TailLog answered {:?}, want unimplemented",
                e.code
            ),
            Ok(mut t) => match t.tick(b"", ARRIVES).await {
                Tick::Failed(e) => ensure!(
                    e.code == ErrorCode::Unimplemented,
                    "TailLog answered {:?}, want unimplemented",
                    e.code
                ),
                _ => bail!("TailLog delivered or waits on a driver that declares no change log"),
            },
        }
        Ok(())
    }

    // ---- cases ------------------------------------------------------------------------------

    async fn item_round_trip(&self) -> anyhow::Result<()> {
        let k = self.key("round-trip", "a");
        // Every byte value, and a value large enough to cross a small buffer.
        let mut value: Vec<u8> = (0..=255u8).collect();
        value.extend(std::iter::repeat_n(0xa5, 70_000));
        let expires = ms_to_ts((now_ms() / 1000 + 3600) * 1000);
        let wrote = self
            .transact(
                vec![absent(&k)],
                vec![Put {
                    key: k.clone(),
                    value: value.clone(),
                    expires_at: expires.clone().into(),
                    indexes: vec![index("owner", b"\x00\xff"), index("kind", b"x")],
                    ..Put::default()
                }],
                vec![],
            )
            .await?;
        ensure!(
            wrote.len() == 1,
            "the reply holds {} items, want 1",
            wrote.len()
        );
        ensure!(
            wrote[0].key == k && wrote[0].version == 1,
            "the reply names key/version {:?}/{}",
            String::from_utf8_lossy(&wrote[0].key),
            wrote[0].version
        );
        for lin in [true, false] {
            let got = self.get(&k, lin).await?;
            ensure!(
                got.key == k,
                "key came back as another (linearizable={lin})"
            );
            ensure!(
                got.version == 1,
                "version {} (linearizable={lin})",
                got.version
            );
            ensure!(got.value == value, "value differs (linearizable={lin})");
            ensure!(
                got.expires_at.as_option().map(|t| (t.seconds, t.nanos))
                    == Some((expires.seconds, 0)),
                "expires_at differs (linearizable={lin})"
            );
            // By name, then value: the order a read gives.
            let want = [("kind", b"x".to_vec()), ("owner", b"\x00\xff".to_vec())];
            let have: Vec<_> = got
                .indexes
                .iter()
                .map(|e| (e.name.as_str(), e.value.clone()))
                .collect();
            ensure!(have == want, "indexes differ (linearizable={lin})");
        }
        // An empty value is a value.
        let e = self.key("round-trip", "empty");
        self.transact(vec![absent(&e)], vec![put(&e, b"")], vec![])
            .await?;
        let got = self.get(&e, true).await?;
        ensure!(
            got.value.is_empty() && got.version == 1,
            "the empty value came back as another"
        );
        Ok(())
    }

    async fn create_if_absent_twice(&self) -> anyhow::Result<()> {
        let k = self.key("create", "a");
        let first = self
            .transact(vec![absent(&k)], vec![put(&k, b"one")], vec![])
            .await?;
        ensure!(
            first.first().map(|i| i.version) == Some(1),
            "a create is version 1"
        );
        let second = self
            .transact(vec![absent(&k)], vec![put(&k, b"two")], vec![])
            .await;
        expect_refusal(second, ErrorCode::Aborted, "version", Some("conditions[0]"))?;
        let got = self.get(&k, true).await?;
        ensure!(
            got.value == b"one" && got.version == 1,
            "the second create changed the item"
        );
        Ok(())
    }

    async fn update_versions(&self) -> anyhow::Result<()> {
        let k = self.key("update", "a");
        self.transact(vec![absent(&k)], vec![put(&k, b"v1")], vec![])
            .await?;
        let up = self
            .transact(vec![at_version(&k, 1)], vec![put(&k, b"v2")], vec![])
            .await?;
        ensure!(
            up.first().map(|i| i.version) == Some(2),
            "an update at version 1 gives version 2"
        );
        let stale = self
            .transact(vec![at_version(&k, 1)], vec![put(&k, b"v3")], vec![])
            .await;
        expect_refusal(stale, ErrorCode::Aborted, "version", Some("conditions[0]"))?;
        let got = self.get(&k, true).await?;
        ensure!(
            got.value == b"v2" && got.version == 2,
            "a stale update changed the item"
        );
        // A version condition on a key that is not there fails too.
        let missing = self.key("update", "missing");
        let r = self
            .transact(
                vec![at_version(&missing, 1)],
                vec![put(&missing, b"x")],
                vec![],
            )
            .await;
        expect_refusal(r, ErrorCode::Aborted, "version", Some("conditions[0]"))?;
        ensure!(
            is_absent(self.get(&missing, true).await),
            "a failed update created the item"
        );
        // A put without a condition writes the next version (the consumer's apply).
        let applied = self.transact(vec![], vec![put(&k, b"v3")], vec![]).await?;
        ensure!(
            applied.first().map(|i| i.version) == Some(3),
            "an unconditional put is the next version"
        );
        Ok(())
    }

    async fn delete_at_version(&self) -> anyhow::Result<()> {
        let k = self.key("delete", "a");
        self.transact(vec![absent(&k)], vec![put(&k, b"v1")], vec![])
            .await?;
        let stale = self
            .transact(vec![at_version(&k, 5)], vec![], vec![del(&k)])
            .await;
        expect_refusal(stale, ErrorCode::Aborted, "version", Some("conditions[0]"))?;
        ensure!(
            self.get(&k, true).await?.version == 1,
            "a stale delete removed the item"
        );
        let reply = self
            .transact(vec![at_version(&k, 1)], vec![], vec![del(&k)])
            .await?;
        ensure!(reply.is_empty(), "a delete has no item in the reply");
        ensure!(
            is_absent(self.get(&k, true).await),
            "the deleted item is still there"
        );
        let again = self
            .transact(vec![absent(&k)], vec![put(&k, b"fresh")], vec![])
            .await?;
        ensure!(
            again.first().map(|i| i.version) == Some(1),
            "a key created again starts at version 1"
        );
        Ok(())
    }

    async fn transact_all_or_none(&self) -> anyhow::Result<()> {
        let (a, b, x) = (
            self.key("tx", "a"),
            self.key("tx", "b"),
            self.key("tx", "x"),
        );
        self.transact(vec![absent(&x)], vec![put(&x, b"x1")], vec![])
            .await?;
        // The second condition fails: the first put must not be there, and x must not move.
        let r = self
            .transact(
                vec![absent(&a), at_version(&x, 5)],
                vec![put(&a, b"a1"), put(&x, b"x2")],
                vec![],
            )
            .await;
        expect_refusal(r, ErrorCode::Aborted, "version", Some("conditions[1]"))?;
        ensure!(
            is_absent(self.get(&a, true).await),
            "a put of a refused transaction was written"
        );
        let got = self.get(&x, true).await?;
        ensure!(
            got.value == b"x1" && got.version == 1,
            "an item of a refused transaction changed"
        );
        // Two conditions fail: the first one is named.
        let r = self
            .transact(
                vec![at_version(&x, 9), at_version(&x, 8)],
                vec![put(&a, b"a1")],
                vec![],
            )
            .await;
        expect_refusal(r, ErrorCode::Aborted, "version", Some("conditions[0]"))?;
        // A delete in a refused transaction removes nothing.
        let r = self
            .transact(vec![absent(&x)], vec![put(&a, b"a1")], vec![del(&x)])
            .await;
        expect_refusal(r, ErrorCode::Aborted, "version", Some("conditions[0]"))?;
        ensure!(
            self.get(&x, true).await?.version == 1,
            "a delete of a refused transaction ran"
        );
        // Everything holds: puts and a delete land together.
        let reply = self
            .transact(
                vec![absent(&a), absent(&b), at_version(&x, 1)],
                vec![put(&a, b"a1"), put(&b, b"b1")],
                vec![del(&x)],
            )
            .await?;
        ensure!(
            reply.len() == 2,
            "the reply holds {} items, want the 2 puts",
            reply.len()
        );
        ensure!(
            reply.iter().all(|i| i.version == 1),
            "the puts of the reply are version 1"
        );
        ensure!(
            is_absent(self.get(&x, true).await),
            "the delete of a transaction did not apply"
        );
        ensure!(
            self.get(&b, true).await?.value == b"b1",
            "the puts of a transaction did not apply"
        );
        Ok(())
    }

    async fn one_put_one_condition(&self) -> anyhow::Result<()> {
        // A counter, the way an allowance is kept: each step is one conditional update.
        let k = self.key("counter", "c");
        self.transact(vec![absent(&k)], vec![put(&k, b"1")], vec![])
            .await?;
        for v in 1..=10u64 {
            let r = self
                .transact(
                    vec![at_version(&k, v)],
                    vec![put(&k, format!("{}", v + 1).as_bytes())],
                    vec![],
                )
                .await?;
            ensure!(
                r.first().map(|i| i.version) == Some(v + 1),
                "step {v} gave another version"
            );
        }
        // Many callers at once: exactly one wins each race.
        let r = self.key("counter", "race");
        let results = futures::future::join_all((0..8).map(|i| {
            let r = r.clone();
            async move {
                self.transact(
                    vec![absent(&r)],
                    vec![put(&r, format!("{i}").as_bytes())],
                    vec![],
                )
                .await
            }
        }))
        .await;
        let won = results.iter().filter(|x| x.is_ok()).count();
        ensure!(won == 1, "{won} of 8 concurrent creates won, want 1");
        for res in results.into_iter().filter(Result::is_err) {
            expect_refusal(res, ErrorCode::Aborted, "version", Some("conditions[0]"))?;
        }
        let results = futures::future::join_all((0..8).map(|i| {
            let r = r.clone();
            async move {
                self.transact(
                    vec![at_version(&r, 1)],
                    vec![put(&r, format!("u{i}").as_bytes())],
                    vec![],
                )
                .await
            }
        }))
        .await;
        let won = results.iter().filter(|x| x.is_ok()).count();
        ensure!(
            won == 1,
            "{won} of 8 concurrent updates at one version won, want 1"
        );
        ensure!(
            self.get(&r, true).await?.version == 2,
            "the race left another version"
        );
        Ok(())
    }

    /// An `expires_at` beyond what milliseconds in 64 bits hold is the bound, as [`rules::ts_to_ms`] makes it (saturating, never
    /// wrapping to the other side of zero): a put answers the expiry the engine keeps, the largest or the smallest; the far-future
    /// item is live and the far-past one absent; and, for a driver that serves `Add`, a counter made with a far-future expiry keeps
    /// counting instead of starting again at every add.
    async fn expiry_out_of_range(&self, counter: bool) -> anyhow::Result<()> {
        let far = Timestamp {
            seconds: i64::MAX / 1000 + 1,
            ..Timestamp::default()
        };
        let past = Timestamp {
            seconds: i64::MIN / 1000 - 1,
            ..Timestamp::default()
        };
        let as_pair = |t: &Timestamp| (t.seconds, t.nanos);
        for (name, ts, bound) in [("far", &far, i64::MAX), ("past", &past, i64::MIN)] {
            let k = self.key("expiry-out-of-range", name);
            let wrote = self
                .transact(
                    vec![],
                    vec![Put {
                        key: k.clone(),
                        value: b"v".to_vec(),
                        expires_at: ts.clone().into(),
                        ..Put::default()
                    }],
                    vec![],
                )
                .await?;
            let want = as_pair(&ms_to_ts(bound));
            let answered = wrote
                .first()
                .and_then(|it| it.expires_at.as_option().map(as_pair));
            ensure!(
                answered == Some(want),
                "the put of an expiry {name} out of range answered {answered:?}, want the bound {want:?}"
            );
            let read = self.get(&k, true).await;
            if bound == i64::MAX {
                let got = read.context("the item whose expiry is the largest is absent")?;
                ensure!(
                    got.expires_at.as_option().map(as_pair) == Some(want),
                    "a read answered the expiry {:?}, want {want:?}",
                    got.expires_at.as_option().map(as_pair)
                );
            } else {
                ensure!(
                    is_absent(read),
                    "the item whose expiry is the smallest is not absent"
                );
            }
            // The far-past item is absent, so the listing of the cleanup does not see it: it is deleted here.
            self.transact(vec![], vec![], vec![del(&k)]).await?;
        }
        if counter {
            let c = self.key("expiry-out-of-range", "counter");
            for want in 1..=2 {
                let got = self
                    .rpc()
                    .add(AddRequest {
                        key: c.clone(),
                        delta: 1,
                        ceiling: 10,
                        expires_at: far.clone().into(),
                        ..AddRequest::default()
                    })
                    .await?
                    .into_owned()
                    .counter;
                ensure!(
                    got == want,
                    "add {want} of a counter made with an expiry out of range answered {got}: the counter started again"
                );
            }
        }
        Ok(())
    }

    /// `attempt` is 0, or 1 on the one retry on DynamoDB Local ([`retried_once_on_dynamodb_local`], D13, refs #14); the retry has a key
    /// prefix of its own, so the listing below sees only its own items and not what the first attempt left.
    async fn expiry(&self, attempt: u32) -> anyhow::Result<()> {
        let case = if attempt == 0 {
            "expiry".to_string()
        } else {
            format!("expiry-retry{attempt}")
        };
        let past = ms_to_ts(now_ms() - 10_000);
        let future = ms_to_ts((now_ms() / 1000 + 3600) * 1000);
        let (gone, live, plain) = (
            self.key(&case, "a-gone"),
            self.key(&case, "b-live"),
            self.key(&case, "c-plain"),
        );
        let expiring = |k: &[u8], t: &buffa_types::google::protobuf::Timestamp| Put {
            expires_at: t.clone().into(),
            ..put(k, b"v")
        };
        self.transact(
            vec![absent(&gone), absent(&live), absent(&plain)],
            vec![
                expiring(&gone, &past),
                expiring(&live, &future),
                put(&plain, b"v"),
            ],
            vec![],
        )
        .await?;
        for lin in [true, false] {
            ensure!(
                is_absent(self.get(&gone, lin).await),
                "an item past its expiry is readable (linearizable={lin})"
            );
        }
        ensure!(
            self.get(&live, true).await?.version == 1,
            "an item before its expiry is not readable"
        );
        let listed = self.query_all(&self.key(&case, ""), 0).await?;
        let keys: Vec<_> = listed.iter().map(|i| i.key.clone()).collect();
        ensure!(
            keys == vec![live.clone(), plain.clone()],
            "a listing shows {} items, want the 2 live ones",
            keys.len()
        );
        // An expired item does not satisfy a version condition, and a create may write it again.
        let r = self
            .transact(vec![at_version(&gone, 1)], vec![put(&gone, b"x")], vec![])
            .await;
        expect_refusal(r, ErrorCode::Aborted, "version", Some("conditions[0]"))?;
        let again = self
            .transact(vec![absent(&gone)], vec![expiring(&gone, &future)], vec![])
            .await?;
        ensure!(
            again.first().map(|i| i.version) == Some(2),
            "a create over an expired item continues from its version"
        );
        ensure!(
            self.get(&gone, true).await?.version == 2,
            "the item created over an expired one is not readable"
        );
        Ok(())
    }

    /// A version never goes back while the engine still holds the item: not across an expiry and
    /// a create over it, however often. (A delete, or a sweep that freed the row, starts the key
    /// again; the suite cannot make an engine sweep.) `attempt` is 0, or 1 on the one retry on DynamoDB Local
    /// ([`retried_once_on_dynamodb_local`]); each attempt has keys of its own.
    ///
    /// No step writes an item that is already past its expiry: an expiring step gives an expiry a little ahead and the case
    /// waits it out ([`soon`], [`wait_past`]), so an engine that sweeps in the background (DynamoDB Local, issue #14) has had
    /// no time to free the row before the create over it. A sweep in that short window can still make such a create start
    /// at 1 again, and nothing else can, so a run whose only fall is to 1 at a create over an expired item is run again under
    /// a key of its own, [`SWEPT_RUNS`] runs at most ([`versions_grow`]). A driver that reuses versions without a sweep falls
    /// on every run and fails; any other fall fails at once.
    async fn version_never_decreases(&self, attempt: u32) -> anyhow::Result<()> {
        versions_grow(|run| self.versions_across_expiry(attempt, run)).await
    }

    /// One run of [`Self::version_never_decreases`]: created to expire, created over once expired, given an expiry by an
    /// update, created over again once expired. The versions the four writes returned.
    async fn versions_across_expiry(&self, attempt: u32, run: u32) -> anyhow::Result<Vec<u64>> {
        let k = self.key("aba", &format!("a{attempt}-r{run}"));
        let future = ms_to_ts((now_ms() / 1000 + 3600) * 1000);
        let expiring = |t: &buffa_types::google::protobuf::Timestamp| Put {
            expires_at: t.clone().into(),
            ..put(&k, b"v")
        };
        let write = |conditions: Vec<Condition>, p: Put| async move {
            let wrote = self.transact(conditions, vec![p], vec![]).await?;
            anyhow::Ok(wrote.first().map_or(0, |i| i.version))
        };
        let mut seen = Vec::with_capacity(4);
        let first = soon();
        seen.push(write(vec![absent(&k)], expiring(&ms_to_ts(first))).await?);
        wait_past(first).await;
        seen.push(write(vec![absent(&k)], expiring(&future)).await?);
        let second = soon();
        seen.push(write(vec![], expiring(&ms_to_ts(second))).await?);
        wait_past(second).await;
        seen.push(write(vec![absent(&k)], expiring(&future)).await?);
        ensure!(
            self.get(&k, true).await?.version == seen[3],
            "the item does not hold the version its last write returned"
        );
        Ok(seen)
    }

    async fn prefix_paging(&self) -> anyhow::Result<()> {
        const N: usize = 1200;
        let prefix = self.key("page", "");
        let name = |i: usize| format!("{i:04}");
        // 1,200 items in batches of 100, and decoys on both sides of the prefix's range.
        for chunk in (0..N).collect::<Vec<_>>().chunks(100) {
            let puts = chunk
                .iter()
                .map(|i| put(&self.key("page", &name(*i)), name(*i).as_bytes()))
                .collect();
            self.transact(vec![], puts, vec![]).await?;
        }
        let before = format!("{}/page.x/1", self.base).into_bytes();
        let after = format!("{}/page0/1", self.base).into_bytes();
        self.transact(vec![], vec![put(&before, b"d"), put(&after, b"d")], vec![])
            .await?;

        let want: Vec<Vec<u8>> = (0..N).map(|i| self.key("page", &name(i))).collect();
        let (mut have, mut token, mut sizes) = (Vec::new(), Vec::new(), Vec::new());
        loop {
            let (items, next) = self.query(&prefix, None, 500, token).await?;
            sizes.push(items.len());
            have.extend(items.into_iter().map(|i| i.key));
            if next.is_empty() {
                break;
            }
            token = next;
            ensure!(sizes.len() < 10, "a listing that never ends");
        }
        ensure!(
            sizes == [500, 500, 200],
            "pages of {sizes:?}, want [500, 500, 200]"
        );
        ensure!(
            have == want,
            "the 1,200 keys do not come back once each in key order"
        );
        // A page size above the bound is the bound; a size of 7 is 7.
        let (items, next) = self.query(&prefix, None, 100_000, vec![]).await?;
        ensure!(
            items.len() == MAX_PAGE && !next.is_empty(),
            "a page size above {MAX_PAGE} gave {} items",
            items.len()
        );
        let (items, _) = self.query(&prefix, None, 7, vec![]).await?;
        ensure!(
            items.len() == 7,
            "a page size of 7 gave {} items",
            items.len()
        );
        // A token that is not a key under the prefix is refused.
        let r = self
            .query(&prefix, None, 10, b"not/under/the/prefix".to_vec())
            .await;
        expect_refusal(
            r.map(|_| ()),
            ErrorCode::InvalidArgument,
            "address",
            Some("page_token"),
        )?;
        // The values came back with the keys.
        let (items, _) = self.query(&prefix, None, 3, vec![]).await?;
        ensure!(
            items
                .iter()
                .all(|i| i.value == i.key.rsplit(|b| *b == b'/').next().unwrap_or_default()),
            "a listed item holds another item's value"
        );
        Ok(())
    }

    async fn index_query(&self) -> anyhow::Result<()> {
        let prefix = self.key("index", "");
        let (i1, i2, i3) = (
            self.key("index", "1"),
            self.key("index", "2"),
            self.key("index", "3"),
        );
        let with = |k: &[u8], ix: Vec<IndexEntry>| Put {
            indexes: ix,
            ..put(k, b"v")
        };
        self.transact(
            vec![],
            vec![
                with(
                    &i1,
                    vec![index("by-owner", b"alice"), index("by-state", b"open")],
                ),
                with(&i2, vec![index("by-owner", b"alice")]),
                with(&i3, vec![index("by-owner", b"bob")]),
            ],
            vec![],
        )
        .await?;
        let keys = |items: Vec<DriverItem>| items.into_iter().map(|i| i.key).collect::<Vec<_>>();
        let by = |name: &'static str, v: &'static [u8]| (name, v);
        let (alice, _) = self
            .query(&prefix, Some(by("by-owner", b"alice")), 0, vec![])
            .await?;
        let first = alice.first().cloned().unwrap_or_default();
        ensure!(
            first
                .indexes
                .iter()
                .any(|e| e.name == "by-state" && e.value == b"open"),
            "an item found by one index does not show its other index entries"
        );
        ensure!(
            keys(alice) == vec![i1.clone(), i2.clone()],
            "alice does not find items 1 and 2 in key order"
        );
        let (bob, _) = self
            .query(&prefix, Some(by("by-owner", b"bob")), 0, vec![])
            .await?;
        ensure!(keys(bob) == vec![i3.clone()], "bob does not find item 3");
        let (none, _) = self
            .query(&prefix, Some(by("by-owner", b"nobody")), 0, vec![])
            .await?;
        ensure!(none.is_empty(), "a value nobody has finds items");
        let (other, _) = self
            .query(&prefix, Some(by("by-state", b"alice")), 0, vec![])
            .await?;
        ensure!(
            other.is_empty(),
            "an index entry is found under another index name"
        );
        // The index entries of an item are rewritten by a put, and removed by a delete.
        self.transact(
            vec![at_version(&i1, 1)],
            vec![with(&i1, vec![index("by-owner", b"bob")])],
            vec![],
        )
        .await?;
        let (alice, _) = self
            .query(&prefix, Some(by("by-owner", b"alice")), 0, vec![])
            .await?;
        ensure!(
            keys(alice) == vec![i2.clone()],
            "a rewritten item is still found under its old entry"
        );
        let (bob, next) = self
            .query(&prefix, Some(by("by-owner", b"bob")), 1, vec![])
            .await?;
        ensure!(
            keys(bob) == vec![i1.clone()] && !next.is_empty(),
            "the first page of bob is item 1 and a token"
        );
        let (bob, next) = self
            .query(&prefix, Some(by("by-owner", b"bob")), 1, next)
            .await?;
        ensure!(
            keys(bob) == vec![i3.clone()] && next.is_empty(),
            "the second page of bob is item 3, the last"
        );
        self.transact(vec![], vec![], vec![del(&i3)]).await?;
        let (bob, _) = self
            .query(&prefix, Some(by("by-owner", b"bob")), 0, vec![])
            .await?;
        ensure!(
            keys(bob) == vec![i1.clone()],
            "a deleted item is still found by its index entry"
        );
        // A re-created key does not inherit the entries of the item it replaces.
        self.transact(vec![at_version(&i2, 1)], vec![], vec![del(&i2)])
            .await?;
        self.transact(vec![absent(&i2)], vec![put(&i2, b"v")], vec![])
            .await?;
        let (alice, _) = self
            .query(&prefix, Some(by("by-owner", b"alice")), 0, vec![])
            .await?;
        ensure!(
            alice.is_empty(),
            "a key created again is found under its old index entry"
        );
        Ok(())
    }

    async fn log_order(&self) -> anyhow::Result<()> {
        let (a, b, c) = (
            self.key("log", "a"),
            self.key("log", "b"),
            self.key("log", "c"),
        );
        let mine = self.key("log", "");
        // A tail from now sees what is written after the call returned.
        let mut live = self.open_tail(0, 0).await?;
        let logged = |k: &[u8]| Put {
            log: true,
            ..put(k, b"v")
        };
        self.transact(vec![absent(&a)], vec![logged(&a)], vec![])
            .await?;
        self.transact(vec![at_version(&a, 1)], vec![logged(&a)], vec![])
            .await?;
        // No row for a write that did not ask for one.
        self.transact(vec![absent(&b)], vec![put(&b, b"v")], vec![])
            .await?;
        let delete = Delete {
            key: a.clone(),
            log: true,
            ..Delete::default()
        };
        self.transact(vec![at_version(&a, 2)], vec![], vec![delete])
            .await?;
        self.transact(vec![absent(&c)], vec![logged(&c)], vec![])
            .await?;

        let mut rows = Vec::new();
        while rows.len() < 4 {
            rows.push(live.row(&mine, ARRIVES).await?);
        }
        // A delete's row carries the version the item had when it was removed.
        let shape: Vec<_> = rows
            .iter()
            .map(|r| (r.key.clone(), r.version, r.deleted))
            .collect();
        let want = vec![
            (a.clone(), 1, false),
            (a.clone(), 2, false),
            (a.clone(), 2, true),
            (c.clone(), 1, false),
        ];
        ensure!(
            shape == want,
            "the log rows are not the 3 logged writes and the logged delete, in order"
        );
        ensure!(
            rows.windows(2).all(|w| w[0].sequence < w[1].sequence),
            "the sequences do not grow"
        );
        // From a sequence: the rows after it, in order, and then what is written later.
        let after = rows[1].sequence;
        let (_, epoch) = self.query_position(&mine).await?;
        let mut tail = self.open_tail(after, epoch).await?;
        let mut again = Vec::new();
        while again.len() < 2 {
            let m = tail.row(&mine, ARRIVES).await?;
            again.push((m.sequence, m.key));
        }
        ensure!(
            again == vec![(rows[2].sequence, a.clone()), (rows[3].sequence, c.clone())],
            "a tail from sequence {after} does not give the rows after it"
        );
        ensure!(
            matches!(tail.tick(&mine, SILENT).await, Tick::Silent),
            "a tail delivers a row nobody wrote"
        );
        self.transact(vec![at_version(&c, 1)], vec![logged(&c)], vec![])
            .await?;
        let m = tail.row(&mine, ARRIVES).await?;
        ensure!(
            m.key == c && m.version == 2,
            "the later write came as another row"
        );
        Ok(())
    }

    /// The log position that a page of a query reflects: never 0 (0 means "from now"), at least the
    /// newest row, and a tail from it misses nothing written after the page.
    async fn query_log_head(&self) -> anyhow::Result<()> {
        let (a, b) = (self.key("head", "a"), self.key("head", "b"));
        let mine = self.key("head", "");
        let (h0, epoch) = self.query_position(&mine).await?;
        ensure!(
            h0 >= 1,
            "the log head of a query is 0: a snapshot of an empty log would have no position to watch from"
        );
        let logged = |k: &[u8]| Put {
            log: true,
            ..put(k, b"v")
        };
        // A tail from the head of a page sees what was written after the page, and nothing of it is lost.
        let mut tail = self.open_tail(h0, epoch).await?;
        self.transact(vec![absent(&a)], vec![logged(&a)], vec![])
            .await?;
        let (h1, _) = self.query_position(&mine).await?;
        ensure!(
            h1 > h0,
            "a logged write did not move the log head of a query ({h0} then {h1})"
        );
        let row = tail.row(&mine, ARRIVES).await?;
        ensure!(
            row.key == a && row.sequence > h0 && row.sequence <= h1,
            "the tail from the head of a query did not give the write after it"
        );
        // A write that follows the page is behind its head, and a tail from that head gives it.
        let mut later = self.open_tail(h1, epoch).await?;
        self.transact(vec![absent(&b)], vec![logged(&b)], vec![])
            .await?;
        let row = later.row(&mine, ARRIVES).await?;
        ensure!(
            row.key == b,
            "the tail from the second head did not give the next write"
        );
        self.transact(vec![], vec![], vec![del(&a), del(&b)])
            .await?;
        Ok(())
    }

    /// A query that asks for `linearizable` sees every write that was acknowledged before it (docs/store-port.md "The
    /// contract"): after each of fifty acknowledged writes the listing holds all of them, in order. An engine that
    /// cannot answer at that level refuses the query; one that answers must have this property, whatever it does for
    /// a query that does not ask. (A one-node cluster cannot tell the two levels apart, so this case holds an engine
    /// to the property, and the driver's own tests hold its client to asking for the level.)
    async fn linearizable_query(&self) -> anyhow::Result<()> {
        let mine = self.key("lin", "");
        let mut written: Vec<Vec<u8>> = Vec::new();
        for i in 0..50 {
            let k = self.key("lin", &format!("{i:03}"));
            self.transact(vec![absent(&k)], vec![put(&k, b"v")], vec![])
                .await?;
            written.push(k);
            let r = self
                .rpc()
                .query(QueryRequest {
                    prefix: mine.clone(),
                    page_size: 100,
                    linearizable: true,
                    ..QueryRequest::default()
                })
                .await?
                .into_owned();
            let seen: Vec<&Vec<u8>> = r.items.iter().map(|i| &i.key).collect();
            ensure!(
                seen.iter().copied().eq(written.iter()),
                "a linearizable query after {} acknowledged writes lists {} items",
                written.len(),
                seen.len()
            );
        }
        let dels = written.iter().map(|k| del(k)).collect();
        self.transact(vec![], vec![], dels).await?;
        Ok(())
    }

    /// An item that was written with a log row is logged when it is removed, whatever the path: a delete of an
    /// expired item that is not swept yet, which no read shows, still leaves its delete row, because nothing else
    /// would. An item written without a log row leaves none.
    async fn expired_delete_is_logged(&self) -> anyhow::Result<()> {
        let (a, b) = (self.key("xdel", "a"), self.key("xdel", "b"));
        let past = ms_to_ts(now_ms() - 10_000);
        let mut tail = self.open_tail(0, 0).await?;
        let expiring = |k: &[u8], log: bool| Put {
            expires_at: past.clone().into(),
            log,
            ..put(k, b"v")
        };
        self.transact(vec![absent(&a)], vec![expiring(&a, true)], vec![])
            .await?;
        self.transact(vec![absent(&b)], vec![expiring(&b, false)], vec![])
            .await?;
        let written = tail.row(&a, ARRIVES).await?;
        ensure!(
            !written.deleted,
            "the write of a logged item came as a delete"
        );
        // Removed without asking for a row: the item had one, so the removal has one.
        self.transact(vec![], vec![], vec![del(&a), del(&b)])
            .await?;
        let removed = tail.row(&a, ARRIVES).await?;
        ensure!(
            removed.deleted && removed.version == 1,
            "the removal of an expired logged item left no delete row (or the wrong one)"
        );
        ensure!(
            matches!(tail.tick(&b, SILENT).await, Tick::Silent),
            "the removal of an item written without a log row left a row"
        );
        Ok(())
    }

    /// The change-log row of a change is written in the transaction of the change: a transaction that is refused leaves
    /// no row for any of its puts and deletes, one that holds leaves one row for each of them and nothing else.
    async fn transact_logs_atomically(&self) -> anyhow::Result<()> {
        let (a, x) = (self.key("atomic", "a"), self.key("atomic", "x"));
        let mine = self.key("atomic", "");
        let logged = |k: &[u8]| Put {
            log: true,
            ..put(k, b"v")
        };
        let logged_del = |k: &[u8]| Delete {
            key: k.to_vec(),
            log: true,
            ..Delete::default()
        };
        let mut tail = self.open_tail(0, 0).await?;
        self.transact(vec![absent(&x)], vec![logged(&x)], vec![])
            .await?;
        let first = tail.row(&mine, ARRIVES).await?;
        ensure!(
            (first.key.as_slice(), first.version, first.deleted) == (x.as_slice(), 1, false),
            "the write of x left no row of its own"
        );

        // A condition fails: neither the put of a nor the delete of x happens, and neither leaves a row.
        let r = self
            .transact(
                vec![at_version(&x, 9)],
                vec![logged(&a)],
                vec![logged_del(&x)],
            )
            .await;
        expect_refusal(r, ErrorCode::Aborted, "version", Some("conditions[0]"))?;
        ensure!(
            is_absent(self.get(&a, true).await) && self.get(&x, true).await?.version == 1,
            "a refused transaction changed an item"
        );

        // The same changes with the condition met: one row each. A row of the refused transaction would come before them.
        self.transact(
            vec![absent(&a), at_version(&x, 1)],
            vec![logged(&a)],
            vec![logged_del(&x)],
        )
        .await?;
        let mut rows = [
            tail.row(&mine, ARRIVES).await?,
            tail.row(&mine, ARRIVES).await?,
        ];
        rows.sort_by(|p, q| p.key.cmp(&q.key));
        let shape: Vec<_> = rows
            .iter()
            .map(|r| (r.key.clone(), r.version, r.deleted))
            .collect();
        ensure!(
            shape == vec![(a.clone(), 1, false), (x.clone(), 1, true)],
            "the rows after a refused and a granted transaction are not the put of a and the delete of x"
        );
        ensure!(
            matches!(tail.tick(&mine, SILENT).await, Tick::Silent),
            "a transaction left a row nobody asked for"
        );
        Ok(())
    }

    /// `Add` adds to the counter of a key and answers it with the version; a sum that would pass the ceiling is refused
    /// (`resource_exhausted/ceiling`) and writes nothing; a bad request is refused before anything is read. The counter sits
    /// beside the value: an add keeps the value and the indexes of an item, a put starts the counter again at 0, and a read
    /// and a listing show it.
    async fn counter_add_and_ceiling(&self) -> anyhow::Result<()> {
        let k = self.key("counter-add", "c");
        ensure!(
            self.add(&k, 3, 10, None).await? == (3, 1),
            "the first add of 3 to an absent key does not answer counter 3 at version 1"
        );
        ensure!(
            self.add(&k, 7, 10, None).await? == (10, 2),
            "an add up to the ceiling does not answer counter 10 at version 2"
        );
        let over = self.add(&k, 1, 10, None).await;
        expect_refusal(
            over,
            ErrorCode::ResourceExhausted,
            "ceiling",
            Some("ceiling"),
        )?;
        let got = self.get(&k, true).await?;
        ensure!(
            got.counter == 10 && got.version == 2 && got.value.is_empty(),
            "a refused add changed the counter (counter {} at version {})",
            got.counter,
            got.version
        );
        ensure!(
            self.add(&k, 1, 11, None).await? == (11, 3),
            "an add under a higher ceiling does not answer counter 11 at version 3"
        );
        // A first add that passes the ceiling makes nothing.
        let none = self.key("counter-add", "over");
        expect_refusal(
            self.add(&none, 5, 4, None).await,
            ErrorCode::ResourceExhausted,
            "ceiling",
            Some("ceiling"),
        )?;
        ensure!(
            is_absent(self.get(&none, true).await),
            "a refused first add made the item"
        );
        // A bad request.
        for (delta, ceiling, path) in [(0, 10, "delta"), (-1, 10, "delta"), (1, -1, "ceiling")] {
            expect_refusal(
                self.add(&k, delta, ceiling, None).await,
                ErrorCode::InvalidArgument,
                "counter",
                Some(path),
            )?;
        }
        expect_refusal(
            self.add(b"a b", 1, 10, None).await,
            ErrorCode::InvalidArgument,
            "address",
            Some("key"),
        )?;
        ensure!(
            self.get(&k, true).await?.version == 3,
            "a refused request changed the counter"
        );
        // Beside a value.
        let item = self.key("counter-add", "item");
        self.transact(
            vec![absent(&item)],
            vec![Put {
                indexes: vec![index("owner", b"o")],
                ..put(&item, b"value")
            }],
            vec![],
        )
        .await?;
        ensure!(
            self.add(&item, 2, 5, None).await? == (2, 2),
            "an add to an item that a put made does not answer counter 2 at version 2"
        );
        let got = self.get(&item, true).await?;
        ensure!(
            got.value == b"value" && got.counter == 2 && got.indexes.len() == 1,
            "an add did not keep the value and the indexes of the item"
        );
        let (by_index, _) = self
            .query(
                &self.key("counter-add", ""),
                Some(("owner", b"o")),
                0,
                Vec::new(),
            )
            .await?;
        ensure!(
            by_index.len() == 1 && by_index[0].key == item && by_index[0].counter == 2,
            "a listing by index does not show the item with its counter"
        );
        let listed = self.query_all(&self.key("counter-add", ""), 0).await?;
        let counters: Vec<_> = listed.iter().map(|i| i.counter).collect();
        ensure!(
            counters == vec![11, 2],
            "a listing shows the counters {counters:?}, want [11, 2]"
        );
        let put_over = self
            .transact(
                vec![at_version(&item, 2)],
                vec![put(&item, b"again")],
                vec![],
            )
            .await?;
        ensure!(
            put_over.first().map(|i| (i.version, i.counter)) == Some((3, 0)),
            "a put over a counter does not start it again at 0 at the next version"
        );
        ensure!(
            self.get(&item, true).await?.counter == 0,
            "the counter is not 0 after a put"
        );
        Ok(())
    }

    /// Many callers add at once to one counter, more than its ceiling admits: every unit up to the ceiling is answered to
    /// exactly one add (none is lost, none is counted twice), every add past it is refused with `ceiling`, the counter ends at
    /// the ceiling and never passes it, and each admitted add has a version of its own.
    async fn counter_concurrent_adds(&self) -> anyhow::Result<()> {
        const WRITERS: i64 = 8;
        const EACH: i64 = 10;
        const CEILING: i64 = 50;
        let key = self.key("counter-race", "c");
        let k = key.as_slice();
        let runs = futures::future::join_all((0..WRITERS).map(|_| async move {
            let mut admitted = Vec::new();
            let mut refused = 0i64;
            for _ in 0..EACH {
                match self.add(k, 1, CEILING, None).await {
                    Ok(answer) => admitted.push(answer),
                    Err(e) => {
                        expect_refusal(
                            Err::<(), _>(e),
                            ErrorCode::ResourceExhausted,
                            "ceiling",
                            Some("ceiling"),
                        )?;
                        refused += 1;
                    }
                }
            }
            anyhow::Ok((admitted, refused))
        }))
        .await;
        let (mut counters, mut versions, mut refused) = (Vec::new(), Vec::new(), 0);
        for run in runs {
            let (admitted, r) = run?;
            refused += r;
            for (c, v) in admitted {
                counters.push(c);
                versions.push(v);
            }
        }
        counters.sort_unstable();
        versions.sort_unstable();
        ensure!(
            counters == (1..=CEILING).collect::<Vec<_>>(),
            "the admitted adds answered {} counters, not each of 1 to {CEILING} once: {counters:?}",
            counters.len()
        );
        ensure!(
            versions == (1..=CEILING.unsigned_abs()).collect::<Vec<_>>(),
            "the admitted adds did not each get a version of their own: {versions:?}"
        );
        ensure!(
            refused == WRITERS * EACH - CEILING,
            "{refused} adds were refused, want {}",
            WRITERS * EACH - CEILING
        );
        let got = self.get(k, true).await?;
        ensure!(
            got.counter == CEILING && got.version == CEILING.unsigned_abs(),
            "the counter ended at {} (version {}), want {CEILING}",
            got.counter,
            got.version
        );
        Ok(())
    }

    /// A counter past its expiry is absent: a read does not find it, and the next add starts it again from 0, whatever it
    /// held, under its own ceiling. The add that makes a counter gives it its expiry; a later add keeps it, whatever it
    /// passes.
    async fn counter_expiry(&self) -> anyhow::Result<()> {
        let k = self.key("counter-ttl", "c");
        let expires = soon();
        ensure!(
            self.add(&k, 4, 10, Some(expires)).await? == (4, 1),
            "the first add does not answer counter 4 at version 1"
        );
        let got = self.get(&k, true).await?;
        ensure!(
            got.expires_at.as_option().map(rules::ts_to_ms) == Some(expires),
            "the counter does not hold the expiry its add gave"
        );
        wait_past(expires).await;
        ensure!(
            is_absent(self.get(&k, true).await),
            "a counter past its expiry is readable"
        );
        // 4 + 2 would pass a ceiling of 2; from 0 it does not. The version continues over the expired item, or starts at 1
        // where the engine has swept it.
        let later = (now_ms() / 1000 + 3600) * 1000;
        let (counter, version) = self.add(&k, 2, 2, Some(later)).await?;
        ensure!(
            counter == 2 && (version == 2 || version == 1),
            "an add over an expired counter answered counter {counter} at version {version}, want 2 at version 2 (or 1 after a sweep)"
        );
        let got = self.get(&k, true).await?;
        ensure!(
            got.counter == 2 && got.expires_at.as_option().map(rules::ts_to_ms) == Some(later),
            "the counter made again does not hold its add's counter and expiry"
        );
        // A later add keeps the expiry, with another one or with none.
        for expiry in [Some(later + 60_000), None] {
            self.add(&k, 1, 10, expiry).await?;
            ensure!(
                self.get(&k, true)
                    .await?
                    .expires_at
                    .as_option()
                    .map(rules::ts_to_ms)
                    == Some(later),
                "an add to a live counter changed its expiry"
            );
        }
        // One made with no expiry has none, and a later add with one does not give it one.
        let plain = self.key("counter-ttl", "plain");
        self.add(&plain, 1, 10, None).await?;
        self.add(&plain, 1, 10, Some(later)).await?;
        let got = self.get(&plain, true).await?;
        ensure!(
            got.counter == 2 && got.expires_at.as_option().is_none(),
            "an add to a counter with no expiry gave it one"
        );
        Ok(())
    }

    /// A repeat of an add with the same idempotency key adds nothing and answers the first answer, whatever the counter is by
    /// then and whatever delta and ceiling the repeat carries (the key names the operation); it is judged before the ceiling.
    /// The first answer is a make of the item (the key is recorded as the item is made) and a later add (recorded as it
    /// counts). Two keys add twice, and an add without a key counts each time.
    async fn counter_idempotent_repeat(&self) -> anyhow::Result<()> {
        let k = self.key("counter-idem", "c");
        let first = self.add_keyed(&k, 3, 10, "op-1").await?;
        ensure!(
            (first.counter, first.version, first.replayed) == (3, 1, false),
            "the first add with a key answered counter {} at version {} (replayed: {}), want 3 at version 1, not a repeat",
            first.counter,
            first.version,
            first.replayed
        );
        let again = self.add_keyed(&k, 3, 10, "op-1").await?;
        ensure!(
            (again.counter, again.version, again.replayed) == (3, 1, true),
            "a repeat answered counter {} at version {} (replayed: {}), want the first answer, 3 at version 1, as a repeat",
            again.counter,
            again.version,
            again.replayed
        );
        let got = self.get(&k, true).await?;
        ensure!(
            (got.counter, got.version) == (3, 1),
            "a repeat changed the item: counter {} at version {}",
            got.counter,
            got.version
        );
        // A second key adds; the repeat of the first, after it, still answers the first answer.
        let second = self.add_keyed(&k, 2, 10, "op-2").await?;
        ensure!(
            (second.counter, second.version, second.replayed) == (5, 2, false),
            "a second key answered counter {} at version {} (replayed: {}), want 5 at version 2, not a repeat",
            second.counter,
            second.version,
            second.replayed
        );
        for (delta, ceiling) in [(3, 10), (7, 20), (1, 1)] {
            let again = self.add_keyed(&k, delta, ceiling, "op-1").await?;
            ensure!(
                (again.counter, again.version, again.replayed) == (3, 1, true),
                "a repeat with delta {delta} and ceiling {ceiling} did not answer the first answer: counter {} at version {}",
                again.counter,
                again.version
            );
        }
        let again = self.add_keyed(&k, 2, 10, "op-2").await?;
        ensure!(
            (again.counter, again.version, again.replayed) == (5, 2, true),
            "the repeat of the second key did not answer its first answer"
        );
        let got = self.get(&k, true).await?;
        ensure!(
            (got.counter, got.version) == (5, 2),
            "the repeats changed the item: counter {} at version {}",
            got.counter,
            got.version
        );
        // No key: every add counts, and is never taken for a repeat.
        for want in [(6, 3), (7, 4)] {
            let r = self.add_keyed(&k, 1, 10, "").await?;
            ensure!(
                (r.counter, r.version, r.replayed) == (want.0, want.1, false),
                "an add with no key answered counter {} at version {} (replayed: {}), want {} at version {}",
                r.counter,
                r.version,
                r.replayed,
                want.0,
                want.1
            );
        }
        Ok(())
    }

    /// Many callers send one add with one idempotency key at once, to an item that is not there yet: it is added once, and every
    /// caller is answered the same counter and version, one of them as the first and the others as repeats. Then the same
    /// against an item that is there.
    async fn counter_idempotent_concurrent(&self) -> anyhow::Result<()> {
        const CALLERS: usize = 8;
        let fresh = self.key("counter-idem-race", "fresh");
        let live = self.key("counter-idem-race", "live");
        self.add(&live, 4, 50, None).await?;
        for (k, want, before) in [(&fresh, (1, 1), 0), (&live, (5, 2), 4)] {
            let key = k.as_slice();
            let answers = futures::future::join_all(
                (0..CALLERS).map(|_| async move { self.add_keyed(key, 1, 50, "op-race").await }),
            )
            .await;
            let mut firsts = 0;
            for a in answers {
                let a = a?;
                ensure!(
                    (a.counter, a.version) == want,
                    "a caller was answered counter {} at version {}, want {} at version {}",
                    a.counter,
                    a.version,
                    want.0,
                    want.1
                );
                firsts += i32::from(!a.replayed);
            }
            ensure!(
                firsts == 1,
                "{firsts} callers were answered as the first, want exactly 1"
            );
            let got = self.get(key, true).await?;
            ensure!(
                got.counter == before + 1 && got.version == want.1,
                "{CALLERS} callers with one key left counter {} at version {}, want {} at version {}",
                got.counter,
                got.version,
                before + 1,
                want.1
            );
        }
        // Different keys at once add each once: none is lost, none is counted twice.
        let many = self.key("counter-idem-race", "many");
        let m = many.as_slice();
        let answers = futures::future::join_all((0..CALLERS).map(|i| async move {
            let key = format!("op-{i}");
            let first = self.add_keyed(m, 1, 50, &key).await?;
            let again = self.add_keyed(m, 1, 50, &key).await?;
            Ok::<_, ConnectError>((first, again))
        }))
        .await;
        let mut counters = Vec::new();
        for a in answers {
            let (first, again) = a?;
            ensure!(
                !first.replayed
                    && again.replayed
                    && (first.counter, first.version) == (again.counter, again.version),
                "a key was not added once and answered again as it was"
            );
            counters.push(first.counter);
        }
        counters.sort_unstable();
        ensure!(
            counters == (1..=8).collect::<Vec<_>>(),
            "{CALLERS} keys at once answered the counters {counters:?}, want 1 to {CALLERS} once each"
        );
        Ok(())
    }

    /// The scope of a key is the item: the same key on another item is another add. A key that names a different add on an item
    /// the other item never saw is not a repeat there.
    async fn counter_idempotent_keys(&self) -> anyhow::Result<()> {
        let a = self.key("counter-idem-scope", "a");
        let b = self.key("counter-idem-scope", "b");
        ensure!(
            self.add_keyed(&a, 1, 10, "op").await?.counter == 1,
            "the add to the first item did not count"
        );
        let r = self.add_keyed(&b, 5, 10, "op").await?;
        ensure!(
            (r.counter, r.version, r.replayed) == (5, 1, false),
            "the same key on another item was taken for a repeat or did not count: counter {} (replayed: {})",
            r.counter,
            r.replayed
        );
        let r = self.add_keyed(&b, 5, 10, "op").await?;
        ensure!(
            r.replayed && r.counter == 5,
            "the repeat on the second item was not a repeat"
        );
        Ok(())
    }

    /// A refusal at the ceiling is not remembered as an add: a repeat of it is judged again and stays refused while the counter is
    /// where it was (a counter only grows), writes nothing, and a repeat of an add that was made is still answered, though
    /// the counter now stands at the ceiling.
    async fn counter_idempotent_refusal(&self) -> anyhow::Result<()> {
        let k = self.key("counter-idem-refused", "c");
        let first = self.add_keyed(&k, 2, 2, "op-a").await?;
        ensure!(
            (first.counter, first.version) == (2, 1),
            "the add up to the ceiling did not answer counter 2 at version 1"
        );
        for _ in 0..3 {
            expect_refusal(
                self.add_keyed(&k, 1, 2, "op-b").await,
                ErrorCode::ResourceExhausted,
                "ceiling",
                Some("ceiling"),
            )?;
        }
        let got = self.get(&k, true).await?;
        ensure!(
            (got.counter, got.version) == (2, 1),
            "a refused add with a key changed the item: counter {} at version {}",
            got.counter,
            got.version
        );
        let again = self.add_keyed(&k, 2, 2, "op-a").await?;
        ensure!(
            (again.counter, again.version, again.replayed) == (2, 1, true),
            "the repeat of the add that was made, at the ceiling, was not answered as it was"
        );
        // A refused key is no add: with room made by a higher ceiling it counts, once.
        let late = self.add_keyed(&k, 1, 3, "op-b").await?;
        ensure!(
            (late.counter, late.replayed) == (3, false),
            "a key that was only refused did not count when it fitted"
        );
        let late = self.add_keyed(&k, 1, 3, "op-b").await?;
        ensure!(
            late.replayed && late.counter == 3,
            "its repeat was not a repeat"
        );
        Ok(())
    }

    /// A key lives with the item: a put starts the counter again at 0 and the keys with it, and an item made again after its
    /// expiry counts the key as new.
    async fn counter_idempotent_forgotten(&self) -> anyhow::Result<()> {
        let k = self.key("counter-idem-forgotten", "put");
        self.add_keyed(&k, 2, 10, "op").await?;
        self.transact(vec![], vec![put(&k, b"value")], vec![])
            .await?;
        let r = self.add_keyed(&k, 2, 10, "op").await?;
        ensure!(
            (r.counter, r.replayed) == (2, false),
            "a key was remembered across a put: counter {} (replayed: {})",
            r.counter,
            r.replayed
        );
        let t = self.key("counter-idem-forgotten", "ttl");
        let expires = soon();
        let first = self
            .rpc()
            .add(AddRequest {
                key: t.clone(),
                delta: 3,
                ceiling: 10,
                expires_at: Some(ms_to_ts(expires)).into(),
                idempotency_key: "op".to_owned(),
                ..AddRequest::default()
            })
            .await?
            .into_owned();
        ensure!(
            first.counter == 3 && !first.replayed,
            "the first add did not count"
        );
        wait_past(expires).await;
        let r = self.add_keyed(&t, 3, 10, "op").await?;
        ensure!(
            (r.counter, r.replayed) == (3, false),
            "a key was remembered past the expiry of its item: counter {} (replayed: {})",
            r.counter,
            r.replayed
        );
        Ok(())
    }

    /// An item keeps the newest `n` keys (`counter_idempotent_keys`) and at most `2n`, and never refuses an add because it holds many:
    /// `2n + 1` distinct keys all count (past `n`, and past `2n`, as much as before), the newest `n` still answer as repeats, with
    /// their own first answers, when the item has held `n + 1` and when it has held `2n + 1`, and the first key, replayed after `2n`
    /// newer ones, counts again.
    async fn counter_idempotent_newest(&self, n: u32) -> anyhow::Result<()> {
        let n = usize::try_from(n)?;
        let k = self.key("counter-idem-newest", "k");
        let ceiling = 1_i64 << 40;
        let name = |i: usize| format!("op-{i}");
        for i in 1..=2 * n + 1 {
            let counter = i64::try_from(i)?;
            let r = self.add_keyed(&k, 1, ceiling, &name(i)).await?;
            ensure!(
                (r.counter, r.version, r.replayed) == (counter, u64::try_from(i)?, false),
                "the add of key {i} answered counter {} at version {} (replayed: {}), want {i} at version {i}, not a repeat: the item \
                 refused or forgot a key it should count",
                r.counter,
                r.version,
                r.replayed
            );
            if i == n + 1 || i == 2 * n + 1 {
                for j in i - n + 1..=i {
                    let r = self.add_keyed(&k, 1, ceiling, &name(j)).await?;
                    ensure!(
                        r.replayed
                            && r.counter == i64::try_from(j)?
                            && r.version == u64::try_from(j)?,
                        "after {i} keys the repeat of key {j}, one of the newest {n}, answered counter {} at version {} (replayed: {}), \
                         want {j} at version {j}, a repeat",
                        r.counter,
                        r.version,
                        r.replayed
                    );
                }
            }
        }
        let counter = i64::try_from(2 * n + 2)?;
        let r = self.add_keyed(&k, 1, ceiling, &name(1)).await?;
        ensure!(
            (r.counter, r.replayed) == (counter, false),
            "the first key was still held after {} newer keys: counter {} (replayed: {}), want an add to {counter}",
            2 * n,
            r.counter,
            r.replayed
        );
        Ok(())
    }

    /// A key that is not 1 to 64 bytes of printable ASCII without a space is `invalid_argument` with the reason
    /// `idempotency_key`, and nothing is written.
    async fn idempotency_key_is_checked(&self) -> anyhow::Result<()> {
        let k = self.key("counter-idem-bad", "c");
        for bad in ["a b", "tab\t", "é", &"k".repeat(65)] {
            expect_refusal(
                self.add_keyed(&k, 1, 10, bad).await,
                ErrorCode::InvalidArgument,
                "idempotency_key",
                Some("idempotency_key"),
            )?;
        }
        ensure!(
            is_absent(self.get(&k, true).await),
            "a refused key made the item"
        );
        let ok = "k".repeat(64);
        ensure!(
            self.add_keyed(&k, 1, 10, &ok).await?.counter == 1,
            "a key of 64 bytes was refused"
        );
        Ok(())
    }

    /// A driver that serves `Add` and not its idempotency key answers an add that names a key `unimplemented` with the reason
    /// `idempotency_key`, and writes nothing: it does not add without the key's protection, a repeat counted twice.
    async fn no_idempotency_is_refused(&self) -> anyhow::Result<()> {
        let k = self.key("noidem", "c");
        expect_refusal(
            self.add_keyed(&k, 1, 10, "op").await,
            ErrorCode::Unimplemented,
            "idempotency_key",
            None,
        )?;
        ensure!(
            is_absent(self.get(&k, true).await),
            "a refused add made the item"
        );
        Ok(())
    }

    /// A driver that does not serve `Add` answers `unimplemented` and writes nothing: it does not count by a read and a
    /// compare-and-set in its place.
    async fn no_counter_is_refused(&self) -> anyhow::Result<()> {
        let k = self.key("nocounter", "c");
        match self.add(&k, 1, 10, None).await {
            Err(e) => ensure!(
                e.code == ErrorCode::Unimplemented,
                "Add answered {:?}, want unimplemented",
                e.code
            ),
            Ok(_) => bail!("Add was served by a driver that declares no counter"),
        }
        ensure!(
            is_absent(self.get(&k, true).await),
            "a refused add made the item"
        );
        Ok(())
    }

    /// Takers racing for one key with the same condition: one wins and the others are refused, at the creation and at
    /// each takeover, and the version of the winner is the next one (a lease's fencing token grows by one at a time).
    async fn concurrent_takers_one_winner(&self) -> anyhow::Result<()> {
        const TAKERS: usize = 6;
        let key = self.key("race", "lease");
        let k = key.as_slice();
        for round in 0..4u64 {
            let tries = futures::future::join_all((0..TAKERS).map(|i| {
                let value = format!("taker-{round}-{i}");
                let condition = if round == 0 {
                    absent(k)
                } else {
                    at_version(k, round)
                };
                async move {
                    let r = self
                        .transact(vec![condition], vec![put(k, value.as_bytes())], vec![])
                        .await;
                    (value, r)
                }
            }))
            .await;
            let mut winner = None;
            for (value, r) in tries {
                match r {
                    Ok(items) => {
                        ensure!(
                            winner.is_none(),
                            "two takers won round {round} of the same condition"
                        );
                        ensure!(
                            items.first().map(|i| i.version) == Some(round + 1),
                            "the winner of round {round} did not get version {}",
                            round + 1
                        );
                        winner = Some(value);
                    }
                    Err(e) => expect_refusal(
                        Err::<(), _>(e),
                        ErrorCode::Aborted,
                        "version",
                        Some("conditions[0]"),
                    )?,
                }
            }
            let Some(winner) = winner else {
                bail!("no taker won round {round}");
            };
            let held = self.get(k, true).await?;
            ensure!(
                held.version == round + 1 && held.value == winner.as_bytes(),
                "the key does not hold the winner of round {round}"
            );
        }
        Ok(())
    }

    /// The `log_head` and the `log_epoch` of a query for `prefix`.
    async fn query_position(&self, prefix: &[u8]) -> Result<(u64, u64), ConnectError> {
        let r = self
            .rpc()
            .query(QueryRequest {
                prefix: prefix.to_vec(),
                page_size: 1,
                ..QueryRequest::default()
            })
            .await?
            .into_owned();
        Ok((r.log_head, r.log_epoch))
    }

    async fn sequence_expired(&self) -> anyhow::Result<()> {
        // A sequence the log does not hold: one it has not reached is as unusable to a watcher as
        // one it dropped, because a change could be missed. (A dropped one is the rqlite
        // driver's own test: the suite cannot make an engine drop rows.)
        let (_, epoch) = self.query_position(&self.key("expired", "")).await?;
        expect_refusal(
            Err::<(), _>(self.tail_refusal(u64::MAX, epoch).await?),
            ErrorCode::FailedPrecondition,
            "sequence_expired",
            None,
        )
    }

    /// The refusal of a tail that must not be given: at the call, or as the first thing its stream says.
    async fn tail_refusal(&self, from: u64, epoch: u64) -> anyhow::Result<ConnectError> {
        match self.open_tail(from, epoch).await {
            Err(e) => Ok(e),
            Ok(mut t) => match t.tick(b"", ARRIVES).await {
                Tick::Failed(e) => Ok(e),
                _ => bail!("a tail from sequence {from} under epoch {epoch} delivered or waits"),
            },
        }
    }

    /// The epoch of the change log (docs/store-port.md "The contract"): every query names one, never 0, the same one while
    /// the log lasts; a position is only good under it. A tail from a sequence the log holds is given under that epoch and
    /// refused under any other, an absent one (0) included, because after a restore or a reset the same number names
    /// another position. From "now" there is no position to mistake, and the epoch is not looked at. (That a log made
    /// again has another epoch is the test of each engine: the suite cannot reset one.)
    async fn log_epoch(&self) -> anyhow::Result<()> {
        let (a, mine) = (self.key("epoch", "a"), self.key("epoch", ""));
        let (h0, e0) = self.query_position(&mine).await?;
        ensure!(
            e0 != 0,
            "the log epoch of a query is 0: a position would belong to no log"
        );
        let (_, e1) = self.query_position(&self.key("epoch", "other")).await?;
        ensure!(
            e1 == e0,
            "the log epoch changed between two queries ({e0}, {e1}) with no reset"
        );
        let logged = Put {
            log: true,
            ..put(&a, b"v")
        };
        let mut tail = self.open_tail(h0, e0).await?;
        self.transact(vec![absent(&a)], vec![logged], vec![])
            .await?;
        let row = tail.row(&mine, ARRIVES).await?;
        ensure!(
            row.key == a && row.sequence > h0,
            "a tail from the head under the epoch of the log did not give the write after it"
        );
        for foreign in [0, e0.wrapping_add(1), e0 ^ (1 << 40)] {
            let err = self.tail_refusal(h0, foreign).await?;
            expect_refusal(
                Err::<(), _>(err),
                ErrorCode::FailedPrecondition,
                "sequence_expired",
                None,
            )
            .map_err(|e| {
                anyhow::anyhow!("a tail from a held sequence under epoch {foreign}: {e}")
            })?;
        }
        // From now, the epoch is not looked at.
        let mut live = self.open_tail(0, e0.wrapping_add(1)).await?;
        ensure!(
            matches!(live.tick(&mine, SILENT).await, Tick::Silent),
            "a tail from now delivered a row nobody wrote"
        );
        self.transact(vec![], vec![], vec![del(&a)]).await?;
        Ok(())
    }

    /// A tail of the change log from `from`, read by a task so that waiting for a row with a
    /// bound never cancels a read half way.
    async fn open_tail(&self, from: u64, epoch: u64) -> Result<Tail, ConnectError> {
        let mut stream = self
            .rpc()
            .tail_log(TailLogRequest {
                from_sequence: from,
                log_epoch: epoch,
                ..TailLogRequest::default()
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
        Ok(Tail { rx, task })
    }

    /// Removes every key of this run.
    async fn cleanup(&self) -> anyhow::Result<()> {
        let prefix = format!("{}/", self.base).into_bytes();
        let items = self.query_all(&prefix, 0).await?;
        // Twenty-five at a time: a driver may count the index entries of an item against its limit on one transaction (DynamoDB's is
        // 100 writes), and an item of this run carries up to two.
        for chunk in items.chunks(25) {
            let deletes = chunk.iter().map(|i| del(&i.key)).collect();
            self.transact(vec![], vec![], deletes).await?;
        }
        ensure!(
            self.query_all(&prefix, 0).await?.is_empty(),
            "the suite's keys are still there"
        );
        Ok(())
    }
}

/// What a tail gave within a bound.
enum Tick {
    Row(TailLogResponse),
    Silent,
    Ended,
    Failed(ConnectError),
}

struct Tail {
    rx: tokio::sync::mpsc::Receiver<Result<TailLogResponse, ConnectError>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Tail {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Tail {
    /// The next row whose key starts with `mine` (rows of other writers are skipped), or why not.
    async fn tick(&mut self, mine: &[u8], within: Duration) -> Tick {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                Err(_) => return Tick::Silent,
                Ok(None) => return Tick::Ended,
                Ok(Some(Err(e))) => return Tick::Failed(e),
                Ok(Some(Ok(row))) if row.key.starts_with(mine) => return Tick::Row(row),
                Ok(Some(Ok(_))) => {}
            }
        }
    }

    async fn row(&mut self, mine: &[u8], within: Duration) -> anyhow::Result<TailLogResponse> {
        match self.tick(mine, within).await {
            Tick::Row(r) => Ok(r),
            Tick::Silent => bail!("the change log did not deliver a row in {within:?}"),
            Tick::Ended => bail!("the change log ended"),
            Tick::Failed(e) => bail!("the change log failed: {:?}", e.code),
        }
    }
}

// ---- builders and checks ---------------------------------------------------------------------

fn put(key: &[u8], value: &[u8]) -> Put {
    Put {
        key: key.to_vec(),
        value: value.to_vec(),
        ..Put::default()
    }
}

fn del(key: &[u8]) -> Delete {
    Delete {
        key: key.to_vec(),
        ..Delete::default()
    }
}

fn absent(key: &[u8]) -> Condition {
    Condition {
        key: key.to_vec(),
        expect: Some(Expect::Absent(true)),
        ..Condition::default()
    }
}

fn at_version(key: &[u8], v: u64) -> Condition {
    Condition {
        key: key.to_vec(),
        expect: Some(Expect::Version(v)),
        ..Condition::default()
    }
}

fn index(name: &str, value: &[u8]) -> IndexEntry {
    IndexEntry {
        name: name.to_owned(),
        value: value.to_vec(),
        ..IndexEntry::default()
    }
}

/// The `Refusal` detail of an error.
fn refusal_of(err: &ConnectError) -> Option<Refusal> {
    atoom_common::refusal::detail(err)
}

/// Checks that `res` is the refusal `code` with `reason` and, when given, `field_path`.
fn expect_refusal<T>(
    res: Result<T, ConnectError>,
    code: ErrorCode,
    reason: &str,
    field_path: Option<&str>,
) -> anyhow::Result<()> {
    let Err(err) = res else {
        bail!("want the refusal {code:?}/{reason}, got success");
    };
    let r = refusal_of(&err);
    ensure!(
        err.code == code && r.as_ref().is_some_and(|r| r.reason == reason),
        "want {code:?}/{reason}, got {:?}/{:?}",
        err.code,
        r.as_ref().map(|r| r.reason.as_str())
    );
    if let Some(path) = field_path {
        let have = r.map(|r| r.field_path).unwrap_or_default();
        ensure!(have == path, "want the field path {path:?}, got {have:?}");
    }
    Ok(())
}

/// Whether a read said `not_found` with the reason `absent`.
fn is_absent(res: Result<DriverItem, ConnectError>) -> bool {
    res.err().is_some_and(|e| {
        e.code == ErrorCode::NotFound && refusal_of(&e).is_some_and(|r| r.reason == "absent")
    })
}

/// The environment variable that tells the kit the driver under test runs on DynamoDB Local (`1`); `tools/scripts/conformance-store.sh`
/// sets it for that one run and for no other.
pub(crate) const DYNAMODB_LOCAL_ENV: &str = "ATOOM_CONFORMANCE_DYNAMODB_LOCAL";

/// The cases the kit retries on DynamoDB Local: a short allow-list, and the only one. Both read a row that DynamoDB Local's background
/// sweep of expired items can free between two steps (issue #14; D9 C added `version_never_decreases`, D13 A added `expiry`).
pub(crate) const RETRIED_ON_DYNAMODB_LOCAL: [&str; 2] = ["version_never_decreases", "expiry"];

/// Whether the case `name` is retried once, given the value of [`DYNAMODB_LOCAL_ENV`]: it is on the allow-list and the value is `1`.
fn retries_on_dynamodb_local(env: Option<&str>, name: &str) -> bool {
    env == Some("1") && RETRIED_ON_DYNAMODB_LOCAL.contains(&name)
}

/// Runs a case, and on DynamoDB Local runs it once more when the first run fails, printing `RETRIED <name>: <first failure>`.
///
/// This is the one retry of the kit and it is narrow on purpose: only the cases of [`RETRIED_ON_DYNAMODB_LOCAL`]
/// (`version_never_decreases` and `expiry`), only when [`DYNAMODB_LOCAL_ENV`] is `1`, only once. DynamoDB Local deletes expired items
/// in the background, and a sweep that lands between the steps of a case frees the row: the version starts again at 1 (versions
/// `[1, 2, 3, 1]` on the arm64 runner), or an item is not where the case just put it. Refs #14.
/// The cause stays; the retry makes the case tell a real regression (it fails twice) from that race. Any other driver, and a real
/// DynamoDB, run the case once. The second attempt writes under other keys (`attempt` is passed to the case).
pub(crate) async fn retried_once_on_dynamodb_local<F, Fut>(
    name: &str,
    attempt: F,
) -> anyhow::Result<()>
where
    F: Fn(u32) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    retried_once(
        retries_on_dynamodb_local(std::env::var(DYNAMODB_LOCAL_ENV).ok().as_deref(), name),
        name,
        attempt,
    )
    .await
}

async fn retried_once<F, Fut>(enabled: bool, name: &str, attempt: F) -> anyhow::Result<()>
where
    F: Fn(u32) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    match attempt(0).await {
        Err(first) if enabled => {
            println!("RETRIED {name}: {first:#}");
            attempt(1).await
        }
        result => result,
    }
}

/// How far past an expiry [`wait_past`] waits, for a driver whose clock is a little behind the kit's.
const EXPIRY_MARGIN_MS: i64 = 250;

/// An expiry a little ahead, in milliseconds since the epoch: one millisecond past the next whole second, so 1 to 2 seconds
/// from now. An engine that frees space by whole seconds rounded up (DynamoDB's time to live) frees such an item only from the
/// second after, so a write just after the expiry finds the row still held.
fn soon() -> i64 {
    (now_ms() / 1000 + 1) * 1000 + 1
}

/// Sleeps until `expiry_ms` (and [`EXPIRY_MARGIN_MS`]) has passed on the kit's clock.
async fn wait_past(expiry_ms: i64) {
    let left = expiry_ms + EXPIRY_MARGIN_MS - now_ms();
    if let Ok(ms) = u64::try_from(left) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

/// How many runs `version_never_decreases` makes when each one may have met a sweep.
const SWEPT_RUNS: u32 = 3;

/// The steps of a run of `version_never_decreases` that create over an item past its expiry: the only ones a sweep can
/// start at 1 again.
const OVER_EXPIRED: [usize; 2] = [1, 3];

/// What one run of `version_never_decreases` shows.
#[derive(Debug, PartialEq, Eq)]
enum Versions {
    /// Every write gave a greater version than the one before.
    Grow,
    /// The only falls are to 1, at a create over an expired item: a sweep may have freed the row, or the driver reuses
    /// versions. Another run tells them apart.
    MaybeSwept,
    /// A fall no sweep explains.
    Fall,
}

fn judge_versions(seen: &[u64]) -> Versions {
    if seen.first() != Some(&1) {
        return Versions::Fall;
    }
    let mut swept = false;
    for (i, w) in seen.windows(2).enumerate() {
        if w[0] < w[1] {
            continue;
        }
        if w[1] == 1 && OVER_EXPIRED.contains(&(i + 1)) {
            swept = true;
        } else {
            return Versions::Fall;
        }
    }
    if swept {
        Versions::MaybeSwept
    } else {
        Versions::Grow
    }
}

/// Runs `run` until one run shows the versions grow, [`SWEPT_RUNS`] times at most while each run may have met a sweep, and
/// fails at once on a fall no sweep explains.
async fn versions_grow<F, Fut>(run: F) -> anyhow::Result<()>
where
    F: Fn(u32) -> Fut,
    Fut: Future<Output = anyhow::Result<Vec<u64>>>,
{
    let mut runs = Vec::new();
    for n in 0..SWEPT_RUNS {
        let seen = run(n).await?;
        match judge_versions(&seen) {
            Versions::Grow => return Ok(()),
            Versions::Fall => {
                bail!("the versions across expiry and create are {seen:?}, want them to grow")
            }
            Versions::MaybeSwept => runs.push(seen),
        }
    }
    bail!(
        "a create over an expired item started again at version 1 on each of {SWEPT_RUNS} runs ({runs:?}): the driver \
         reuses the versions of an item it still holds"
    )
}

/// Awaits a case under the suite's bound.
pub(crate) async fn bounded(fut: impl Future<Output = anyhow::Result<()>>) -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(180), fut)
        .await
        .context("the case ran past its bound")?
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::{
        SWEPT_RUNS, Versions, judge_versions, retried_once, retries_on_dynamodb_local,
        versions_grow,
    };

    #[test]
    fn a_fall_is_judged_by_where_it_happens() {
        assert_eq!(judge_versions(&[1, 2, 3, 4]), Versions::Grow);
        // A sweep before the second or the fourth write: the create over the expired item starts at 1.
        assert_eq!(judge_versions(&[1, 1, 2, 3]), Versions::MaybeSwept);
        assert_eq!(judge_versions(&[1, 2, 3, 1]), Versions::MaybeSwept);
        // A driver that reuses versions shows the same on every run.
        assert_eq!(judge_versions(&[1, 1, 2, 1]), Versions::MaybeSwept);
        // The update of a live item, a fall to anything but 1, a repeat, a first write that is not 1: no sweep explains them.
        assert_eq!(judge_versions(&[1, 2, 1, 2]), Versions::Fall);
        assert_eq!(judge_versions(&[1, 2, 3, 2]), Versions::Fall);
        assert_eq!(judge_versions(&[1, 2, 3, 3]), Versions::Fall);
        assert_eq!(judge_versions(&[2, 3, 4, 5]), Versions::Fall);
        assert_eq!(judge_versions(&[]), Versions::Fall);
    }

    #[tokio::test]
    async fn a_driver_that_reuses_versions_fails_and_a_sweep_once_does_not() {
        let calls = Cell::new(0);
        let r = versions_grow(|_| {
            calls.set(calls.get() + 1);
            async { Ok(vec![1, 1, 2, 1]) }
        })
        .await;
        assert!(r.is_err(), "a driver that reuses versions passed");
        assert_eq!(calls.get(), SWEPT_RUNS);
        let calls = Cell::new(0);
        let r = versions_grow(|n| {
            calls.set(calls.get() + 1);
            async move {
                Ok(if n == 0 {
                    vec![1, 2, 3, 1]
                } else {
                    vec![1, 2, 3, 4]
                })
            }
        })
        .await;
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(calls.get(), 2);
        let calls = Cell::new(0);
        let r = versions_grow(|_| {
            calls.set(calls.get() + 1);
            async { Ok(vec![1, 2, 1, 2]) }
        })
        .await;
        assert!(r.is_err(), "a fall at an update passed");
        assert_eq!(calls.get(), 1, "a fall no sweep explains is not run again");
    }

    #[test]
    fn only_the_two_cases_on_dynamodb_local_are_retried() {
        for name in ["version_never_decreases", "expiry"] {
            assert!(retries_on_dynamodb_local(Some("1"), name), "{name}");
            assert!(!retries_on_dynamodb_local(None, name), "{name} unset");
            assert!(!retries_on_dynamodb_local(Some("0"), name), "{name} 0");
            assert!(!retries_on_dynamodb_local(Some(""), name), "{name} empty");
        }
        for name in [
            "item_round_trip",
            "expiry_other",
            "expired_delete_is_logged",
            "cleanup",
        ] {
            assert!(!retries_on_dynamodb_local(Some("1"), name), "{name}");
        }
    }

    #[tokio::test]
    async fn a_failure_is_retried_once_when_enabled() {
        let calls = Cell::new(0);
        let r = retried_once(true, "c", |n| {
            calls.set(calls.get() + 1);
            async move {
                anyhow::ensure!(n == 1, "first");
                Ok(())
            }
        })
        .await;
        assert!(r.is_ok());
        assert_eq!(calls.get(), 2);
        let calls = Cell::new(0);
        let r = retried_once(true, "c", |_| {
            calls.set(calls.get() + 1);
            async { anyhow::bail!("again") }
        })
        .await;
        assert!(r.is_err());
        assert_eq!(calls.get(), 2, "one retry, not more");
    }

    #[tokio::test]
    async fn a_failure_is_not_retried_when_not_enabled() {
        let calls = Cell::new(0);
        let r = retried_once(false, "c", |_| {
            calls.set(calls.get() + 1);
            async { anyhow::bail!("first") }
        })
        .await;
        assert!(r.is_err());
        assert_eq!(calls.get(), 1);
    }
}

#[cfg(test)]
mod durability_tests {
    use super::*;

    fn caps(d: Durability) -> CapabilitiesResponse {
        CapabilitiesResponse {
            store: "fake".to_owned(),
            durability: d.into(),
            ..CapabilitiesResponse::default()
        }
    }

    #[tokio::test]
    async fn each_value_of_the_record_passes_and_an_expected_one_must_match() {
        for d in [Durability::DURABILITY_STRICT, Durability::DURABILITY_LOSSY] {
            let c = durability_case(Some(&caps(d)), None).await;
            assert!(c.passed && !c.skipped, "{d:?}: {c:?}");
            let c = durability_case(Some(&caps(d)), Some(d)).await;
            assert!(c.passed && !c.skipped, "{d:?} expected: {c:?}");
        }
        let c = durability_case(
            Some(&caps(Durability::DURABILITY_LOSSY)),
            Some(Durability::DURABILITY_STRICT),
        )
        .await;
        assert!(!c.passed, "lossy where strict is expected: {c:?}");
    }

    #[tokio::test]
    async fn none_declared_is_skipped_unless_it_was_expected_and_fails_where_a_value_was() {
        let none = caps(Durability::DURABILITY_UNSPECIFIED);
        let c = durability_case(Some(&none), None).await;
        assert!(
            c.skipped && c.detail.contains("declares no durability"),
            "{c:?}"
        );
        let c = durability_case(Some(&none), Some(Durability::DURABILITY_UNSPECIFIED)).await;
        assert!(c.passed && !c.skipped, "{c:?}");
        let c = durability_case(Some(&none), Some(Durability::DURABILITY_STRICT)).await;
        assert!(!c.passed, "{c:?}");
        let c = durability_case(None, None).await;
        assert!(c.skipped, "{c:?}");
    }

    #[tokio::test]
    async fn a_value_the_record_does_not_name_fails() {
        let mut c = caps(Durability::DURABILITY_STRICT);
        c.durability = buffa::EnumValue::Unknown(7);
        let case = durability_case(Some(&c), None).await;
        assert!(!case.passed, "{case:?}");
    }
}
