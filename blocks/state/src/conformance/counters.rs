//! The cases of the kit for the counters (record 0041): a counter kind kept by its TTL in the temp or the durable store, `Count` with
//! its ceiling and its refusals, the counter read by `Get` and `List`, the verbs a counter kind does not take, the start refused over a
//! store that serves no counter, and the typed client's `count`.

use std::time::{Duration, SystemTime};

use anyhow::{Context, bail, ensure};
use atoom_socket::{Client, Transport};
use buffa_types::google::protobuf::{Duration as PbDuration, Empty};
use connectrpc::ConnectError;
use connectrpc::error::ErrorCode;

use super::cases::{
    HITS_DEFAULT, HITS_MAX, Host, READER, Setup, addr, declaration, get, identify, new_scope, op,
    refused, write,
};
use super::list_watch::{list, listing, rig, watch_in, watch_refused};
use super::{Case, run_case};
use crate::atoom::state::v1alpha1::{
    Address, CountRequest, CountResponse, ListRequest, StateServiceClient, Verb as WireVerb,
};
use crate::client::{self, CountOpts, State};
use crate::service::from_timestamp;
use crate::{Binding, Options, StartError, hooks, start};

/// The counter kind of a tenant, with a TTL: kept in the temp store.
const HITS: &str = "hits";
/// The counter kind of the scope, with no TTL: kept in the durable store.
const TOTAL: &str = "total";

/// Runs the cases of the counters against a store driver reached through `store`, which must serve `Add`.
pub(super) async fn suite(store: &Client) -> Vec<Case> {
    vec![
        run_case("counter_kind_declared", Box::pin(declared(store))).await,
        run_case("count_and_read", Box::pin(count_and_read(store))).await,
        run_case("count_at_the_ceiling", Box::pin(ceiling(store))).await,
        run_case("count_concurrently", Box::pin(concurrently(store))).await,
        run_case("count_ttl", Box::pin(ttl(store))).await,
        run_case("count_refusals", Box::pin(refusals(store))).await,
        run_case(
            "counter_kind_takes_no_write_or_watch",
            Box::pin(no_write_or_watch(store)),
        )
        .await,
        run_case(
            "store_without_counters_refused",
            Box::pin(no_counter_store(store)),
        )
        .await,
        run_case("typed_count", Box::pin(typed(store))).await,
        run_case("count_idempotent", Box::pin(idempotent(store))).await,
        run_case(
            "count_idempotent_concurrently",
            Box::pin(idempotent_concurrently(store)),
        )
        .await,
        run_case(
            "count_idempotent_refusals",
            Box::pin(idempotent_refusals(store)),
        )
        .await,
        run_case(
            "store_without_idempotency_refused",
            Box::pin(no_idempotency_store(store)),
        )
        .await,
    ]
}

fn pb(d: Duration) -> PbDuration {
    PbDuration {
        seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        ..PbDuration::default()
    }
}

fn counting(a: Address, delta: i64, ceiling: i64) -> CountRequest {
    // The kit's rules want the tenant's authorization for every call that changes data.
    let authorization = if a.tenant.is_empty() {
        Vec::new()
    } else {
        format!("tenant:{}", a.tenant).into_bytes()
    };
    CountRequest {
        address: a.into(),
        delta,
        ceiling,
        authorization,
        ..CountRequest::default()
    }
}

async fn count(
    c: &StateServiceClient<Transport>,
    r: CountRequest,
) -> Result<CountResponse, ConnectError> {
    c.count(r)
        .await
        .map(connectrpc::client::UnaryResponse::into_owned)
}

/// Whether an expiry is the one wanted: a store may keep it to the second, and the call takes a moment.
fn near(got: SystemTime, want: SystemTime) -> bool {
    let slack = Duration::from_secs(5);
    got + slack >= want && got <= want + slack
}

/// The counter an item shows on `Get`.
async fn counter_of(c: &StateServiceClient<Transport>, a: Address) -> anyhow::Result<i64> {
    let r = get(c, a).await.context("the get of the counter")?;
    Ok(r.item.as_option().map_or(-1, |i| i.counter))
}

// ---- the declaration and the start ----

/// A counter kind with a TTL is held by the temp binding and one with none by the durable binding: each without its binding refuses
/// the start. A watchable counter kind and one with an index refuse it too.
async fn declared(store: &Client) -> anyhow::Result<()> {
    let kit = declaration();
    let kind = |name: &str| {
        kit.kinds
            .iter()
            .find(|k| k.name == name)
            .cloned()
            .context("a kind of the kit")
    };
    let only = |k| crate::atoom::state::v1alpha1::Declaration {
        name: "counters".into(),
        kinds: vec![k],
        ..Default::default()
    };
    let hits = kind("Hits")?;
    let total = kind("Total")?;
    let r = start(
        Options::new(new_scope(), super::cases::KitRules, identify)
            .declare(only(hits.clone()))
            .durable(Binding::new(store.clone()).allow_lossy_for_durable()),
    )
    .await;
    match r {
        Err(StartError::Unbound { class, kind }) => {
            ensure!(class == "temp" && kind == "Hits", "unbound {class} {kind}")
        }
        Err(e) => bail!("a counter kind with a TTL: refused for another reason: {e}"),
        Ok(_) => bail!("a counter kind with a TTL started with no temp binding"),
    }
    let r = start(
        Options::new(new_scope(), super::cases::KitRules, identify)
            .declare(only(total.clone()))
            .temp(Binding::new(store.clone())),
    )
    .await;
    match r {
        Err(StartError::Unbound { class, kind }) => ensure!(
            class == "durable" && kind == "Total",
            "unbound {class} {kind}"
        ),
        Err(e) => bail!("a counter kind with no TTL: refused for another reason: {e}"),
        Ok(_) => bail!("a counter kind with no TTL started with no durable binding"),
    }
    for (what, k) in [
        ("watchable", {
            let mut k = total.clone();
            k.watchable = true;
            k
        }),
        ("indexed", {
            let mut k = hits.clone();
            k.indexes = vec!["by-owner".into()];
            k
        }),
    ] {
        let r = start(
            Options::new(new_scope(), super::cases::KitRules, identify)
                .declare(only(k))
                .durable(Binding::new(store.clone()).allow_lossy_for_durable())
                .temp(Binding::new(store.clone())),
        )
        .await;
        match r {
            Err(StartError::Declaration(e)) => ensure!(
                e.kind.as_deref() == Some(if what == "watchable" { "Total" } else { "Hits" }),
                "a {what} counter kind: {e}"
            ),
            Err(e) => bail!("a {what} counter kind: refused for another reason: {e}"),
            Ok(_) => bail!("a {what} counter kind started"),
        }
    }
    Ok(())
}

// ---- Count, Get and List ----

/// `Count` adds and answers the counter and the version; `Get` and `List` show the counter, with no value, and the expiry of a kind
/// with a TTL (the default when the call names none). A counter of no TTL has no expiry.
async fn count_and_read(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let before = SystemTime::now();
    let r = count(&w, counting(addr("acme", HITS, "a"), 1, 10)).await?;
    ensure!(
        (r.counter, r.version) == (1, 1),
        "the first count: {} at {}",
        r.counter,
        r.version
    );
    let r = count(&w, counting(addr("acme", HITS, "a"), 3, 10)).await?;
    ensure!(
        (r.counter, r.version) == (4, 2),
        "the second count: {} at {}",
        r.counter,
        r.version
    );
    count(&w, counting(addr("acme", HITS, "b"), 2, 10)).await?;
    count(&w, counting(addr("globex", HITS, "a"), 7, 10)).await?;

    let got = get(&w, addr("acme", HITS, "a")).await?;
    let item = got.item.as_option().context("no item")?;
    ensure!(
        item.counter == 4 && item.version == 2 && item.value.is_empty(),
        "get: counter {}, version {}, {} bytes of value",
        item.counter,
        item.version,
        item.value.len()
    );
    let expires = item
        .expires_at
        .as_option()
        .and_then(from_timestamp)
        .context("a counter of a kind with a TTL has no expiry")?;
    ensure!(
        near(expires, before + HITS_DEFAULT),
        "the expiry is not the kind's default"
    );

    let page = list(&w, listing(HITS, "acme")).await?;
    let mut seen: Vec<(String, i64)> = page
        .items
        .iter()
        .map(|i| {
            (
                i.address
                    .as_option()
                    .map(|a| a.id.clone())
                    .unwrap_or_default(),
                i.counter,
            )
        })
        .collect();
    seen.sort();
    ensure!(
        seen == [("a".to_owned(), 4), ("b".to_owned(), 2)],
        "the listing of the tenant: {seen:?}"
    );
    ensure!(
        (page.resume_point, page.log_epoch) == (0, 0),
        "a counter kind has no change log, so its listing names no position"
    );

    let r = count(&w, counting(addr("", TOTAL, "all"), 5, i64::MAX)).await?;
    ensure!(r.counter == 5, "the counter of no TTL: {}", r.counter);
    let got = get(&w, addr("", TOTAL, "all")).await?;
    let item = got.item.as_option().context("no item")?;
    ensure!(
        item.counter == 5 && item.expires_at.as_option().is_none(),
        "a counter of no TTL: counter {}, expiry {:?}",
        item.counter,
        item.expires_at.as_option().is_some()
    );
    // An item of any other kind shows 0.
    write(
        &w,
        vec![op(WireVerb::CREATE, addr("acme", "note", "n"), b"v", 0)],
        "tenant:acme",
    )
    .await?;
    ensure!(
        counter_of(&w, addr("acme", "note", "n")).await? == 0,
        "an item of a durable kind shows a counter"
    );
    Ok(())
}

/// A count that would pass the ceiling is `resource_exhausted`/`ceiling` at `ceiling`, adds nothing, and its refusal carries no value
/// of the counter: the message is the reason, and the one detail is the `Refusal` with the reason and the path.
async fn ceiling(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let a = addr("acme", HITS, "limit");
    ensure!(
        count(&w, counting(a.clone(), 37, 40)).await?.counter == 37,
        "the first count"
    );
    let r = count(&w, counting(a.clone(), 4, 40)).await;
    let Err(e) = r else {
        bail!("a count past the ceiling was accepted");
    };
    refused(
        Err::<(), _>(e.clone()),
        ErrorCode::ResourceExhausted,
        "ceiling",
        "ceiling",
    )?;
    ensure!(
        e.message.as_deref() == Some("ceiling") && e.details.len() == 1,
        "the refusal carries more than its reason: {:?}, {} details",
        e.message,
        e.details.len()
    );
    ensure!(
        !format!("{e:?}").contains("37"),
        "the refusal carries the counter"
    );
    ensure!(
        counter_of(&w, a.clone()).await? == 37,
        "a refused count added"
    );
    ensure!(
        count(&w, counting(a.clone(), 3, 40)).await?.counter == 40,
        "a count up to the ceiling is refused"
    );
    refused(
        count(&w, counting(a.clone(), 1, 40)).await,
        ErrorCode::ResourceExhausted,
        "ceiling",
        "ceiling",
    )?;
    // A ceiling of 0 refuses every count, and makes no item.
    let zero = addr("acme", HITS, "zero");
    refused(
        count(&w, counting(zero.clone(), 1, 0)).await,
        ErrorCode::ResourceExhausted,
        "ceiling",
        "ceiling",
    )?;
    refused(
        get(&w, zero).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )?;
    ensure!(
        h.heard.take().iter().any(|e| matches!(
            e,
            hooks::Event::Refused { reason, verb: Some(hooks::Verb::Count), code: ErrorCode::ResourceExhausted, .. }
                if reason == "ceiling"
        )),
        "the refusal at the ceiling is not heard"
    );
    Ok(())
}

/// Concurrent counts never pass the ceiling and never lose a unit: eight callers, eighty counts of 1 against a ceiling of 50, each unit
/// answered once and thirty refused.
async fn concurrently(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let a = addr("", TOTAL, "race");
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let w = h.writer();
        let a = a.clone();
        tasks.push(tokio::spawn(async move {
            let mut got = Vec::new();
            let mut over = 0;
            for _ in 0..10 {
                match count(&w, counting(a.clone(), 1, 50)).await {
                    Ok(r) => got.push(r.counter),
                    Err(e) if e.code == ErrorCode::ResourceExhausted => over += 1,
                    Err(e) => return Err(anyhow::anyhow!("a count failed: {e}")),
                }
            }
            Ok((got, over))
        }));
    }
    let (mut all, mut over) = (Vec::new(), 0);
    for t in tasks {
        let (got, o) = t.await.context("a caller")??;
        all.extend(got);
        over += o;
    }
    all.sort_unstable();
    ensure!(
        all == (1..=50).collect::<Vec<_>>() && over == 30,
        "{} counts answered, {over} refused",
        all.len()
    );
    ensure!(
        counter_of(&h.writer(), a).await? == 50,
        "the counter is not 50"
    );
    Ok(())
}

/// The TTL of a count: within the kind's maximum, refused above it, refused on a kind with no TTL; it reaches the store, so an item
/// that expired starts again from 0.
async fn ttl(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let with = |a: Address, d: Duration| {
        let mut r = counting(a, 1, 100);
        r.ttl = pb(d).into();
        r
    };
    let before = SystemTime::now();
    count(&w, with(addr("acme", HITS, "max"), HITS_MAX)).await?;
    let got = get(&w, addr("acme", HITS, "max")).await?;
    let expires = got
        .item
        .as_option()
        .and_then(|i| i.expires_at.as_option())
        .and_then(from_timestamp)
        .context("no expiry")?;
    ensure!(
        near(expires, before + HITS_MAX),
        "the expiry is not the TTL asked"
    );
    refused(
        count(
            &w,
            with(
                addr("acme", HITS, "over"),
                HITS_MAX + Duration::from_secs(1),
            ),
        )
        .await,
        ErrorCode::InvalidArgument,
        "ttl",
        "ttl",
    )
    .context("a TTL above the kind's maximum")?;
    refused(
        count(&w, with(addr("acme", HITS, "zero"), Duration::ZERO)).await,
        ErrorCode::InvalidArgument,
        "ttl",
        "ttl",
    )
    .context("a TTL of zero")?;
    refused(
        count(&w, with(addr("", TOTAL, "t"), Duration::from_secs(5))).await,
        ErrorCode::InvalidArgument,
        "ttl",
        "ttl",
    )
    .context("a TTL on a counter kind with none")?;
    // The store expires a counter by the time the call gave: a count after it starts again from 0.
    let short = addr("acme", HITS, "short");
    count(&w, with(short.clone(), Duration::from_secs(1))).await?;
    ensure!(
        count(&w, with(short.clone(), Duration::from_secs(1)))
            .await?
            .counter
            == 2,
        "the second count of a short counter"
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let r = count(&w, with(short, Duration::from_secs(1))).await?;
    ensure!(
        r.counter == 1,
        "a count over an expired item does not start from 0: {}",
        r.counter
    );
    // The block hides an expired counter, by its own clock.
    count(&w, counting(addr("acme", HITS, "old"), 2, 100)).await?;
    h.advance(HITS_DEFAULT + Duration::from_secs(1));
    refused(
        get(&w, addr("acme", HITS, "old")).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
    .context("an expired counter")?;
    Ok(())
}

/// The refusals of `Count`: the address, a kind that is not a counter (before the rules), the rules hook with the request's
/// authorization, the delta and the ceiling.
async fn refusals(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    refused(
        count(&w, counting(addr("acme", "note", "x"), 1, 10)).await,
        ErrorCode::InvalidArgument,
        "address",
        "address.kind",
    )
    .context("a count of a durable kind")?;
    refused(
        count(&w, counting(addr("", HITS, "x"), 1, 10)).await,
        ErrorCode::InvalidArgument,
        "address",
        "address.tenant",
    )
    .context("a counter of a tenant with none")?;
    refused(
        count(&w, counting(addr("acme", HITS, "../x"), 1, 10)).await,
        ErrorCode::InvalidArgument,
        "address",
        "address.id[0]",
    )
    .context("an id that is not one")?;
    refused(
        count(
            &h.rpc(Some(READER)),
            counting(addr("acme", HITS, "x"), 1, 10),
        )
        .await,
        ErrorCode::PermissionDenied,
        "kit-rule",
        "",
    )
    .context("a caller the rules do not allow to count")?;
    let mut unauthorised = counting(addr("acme", HITS, "x"), 1, 10);
    unauthorised.authorization = b"tenant:globex".to_vec();
    refused(
        count(&w, unauthorised).await,
        ErrorCode::PermissionDenied,
        "kit-authorization",
        "",
    )
    .context("the authorization reaches the rules")?;
    refused(
        count(&w, counting(addr("acme", HITS, "x"), 0, 10)).await,
        ErrorCode::InvalidArgument,
        "counter",
        "delta",
    )?;
    refused(
        count(&w, counting(addr("acme", HITS, "x"), -1, 10)).await,
        ErrorCode::InvalidArgument,
        "counter",
        "delta",
    )?;
    refused(
        count(&w, counting(addr("acme", HITS, "x"), 1, -1)).await,
        ErrorCode::InvalidArgument,
        "counter",
        "ceiling",
    )?;
    refused(
        get(&w, addr("acme", HITS, "x")).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
    .context("a refused count made an item")?;
    ensure!(
        h.heard.take().iter().any(|e| matches!(
            e,
            hooks::Event::Refused { reason, verb: Some(hooks::Verb::Count), .. } if reason == "kit-rule"
        )),
        "the rules hook did not see the verb count"
    );
    Ok(())
}

/// A counter kind takes `Get`, `List`, `Count` and a `DELETE`: a write that puts (`CREATE`, `UPDATE`, `APPLY`) is
/// `permission_denied`/`rule` at the verb, a watch is `invalid_argument`/`address` at `kind`, a listing by an index is `index`; a
/// `DELETE` removes the counter, and a count after it starts again from 0.
async fn no_write_or_watch(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let a = addr("acme", HITS, "c");
    count(&w, counting(a.clone(), 3, 10)).await?;
    for verb in [WireVerb::CREATE, WireVerb::UPDATE, WireVerb::APPLY] {
        refused(
            write(&w, vec![op(verb, a.clone(), b"", 1)], "tenant:acme").await,
            ErrorCode::PermissionDenied,
            "rule",
            "operations[0].verb",
        )
        .with_context(|| format!("a {verb:?} of a counter"))?;
    }
    ensure!(
        counter_of(&w, a.clone()).await? == 3,
        "a refused write changed the counter"
    );
    watch_refused(
        watch_in(&w, HITS, "acme", 0, 0).await,
        ErrorCode::InvalidArgument,
        "address",
    )
    .context("a watch of a counter kind")?;
    refused(
        list(
            &w,
            ListRequest {
                index: "by-owner".into(),
                index_value: b"x".to_vec(),
                ..listing(HITS, "acme")
            },
        )
        .await,
        ErrorCode::InvalidArgument,
        "index",
        "index",
    )
    .context("a listing of a counter kind by an index")?;
    // A delete at a version that moved is refused; at the version, or with none, it removes the counter.
    refused(
        write(
            &w,
            vec![op(WireVerb::DELETE, a.clone(), b"", 9)],
            "tenant:acme",
        )
        .await,
        ErrorCode::Aborted,
        "version",
        "operations[0].if_version",
    )?;
    write(
        &w,
        vec![op(WireVerb::DELETE, a.clone(), b"", 1)],
        "tenant:acme",
    )
    .await?;
    refused(
        get(&w, a.clone()).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )?;
    ensure!(
        count(&w, counting(a.clone(), 1, 10)).await?.counter == 1,
        "a count after a delete does not start from 0"
    );
    // A batch may delete a counter with no TTL and a durable item at once: one store holds both.
    count(&w, counting(addr("", TOTAL, "d"), 1, 10)).await?;
    write(
        &w,
        vec![op(WireVerb::CREATE, addr("", "setting", "d"), b"v", 0)],
        "",
    )
    .await?;
    write(
        &w,
        vec![
            op(WireVerb::DELETE, addr("", TOTAL, "d"), b"", 0),
            op(WireVerb::DELETE, addr("", "setting", "d"), b"", 0),
        ],
        "",
    )
    .await
    .context("a delete of a durable counter and a durable item in one batch")?;
    Ok(())
}

/// A counter kind over a store that says it serves no counter refuses the start, naming the kind and its binding; a store that says
/// it does and then answers `Add` with `unimplemented` has the call refused `unimplemented`/`counter`, never counted another way.
async fn no_counter_store(store: &Client) -> anyhow::Result<()> {
    let (binding, rig) = rig(store);
    rig.set_no_counter();
    let r = Host::start_with(
        store,
        Setup {
            binding: Some(binding),
            ..Setup::default()
        },
    )
    .await;
    match r {
        Ok(_) => bail!("the block started over a store that serves no counter"),
        Err(e) => {
            let text = format!("{e:#}");
            ensure!(
                text.contains("does not serve counters")
                    && (text.contains("\"Hits\"") || text.contains("\"Total\"")),
                "refused for another reason: {text}"
            );
        }
    }
    let (binding, rig) = self::rig(store);
    rig.set_add_unimplemented();
    let h = Host::start_with(
        store,
        Setup {
            binding: Some(binding),
            ..Setup::default()
        },
    )
    .await?;
    let w = h.writer();
    refused(
        count(&w, counting(addr("acme", HITS, "u"), 1, 10)).await,
        ErrorCode::Unimplemented,
        "counter",
        "",
    )?;
    refused(
        get(&w, addr("acme", HITS, "u")).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )?;
    Ok(())
}

/// The kit's counter kind for the typed client: its items have no value.
struct Hits;

impl client::Kind for Hits {
    type Value = Empty;
    const SEGMENT: &'static str = HITS;
}

/// The typed client's `count`: the counter and the version, the counter on `get` and `list`, and [`client::Error::Ceiling`].
async fn typed(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let s: State<Hits> = State::from_client(h.writer());
    let opts = CountOpts {
        authorization: b"tenant:acme".to_vec(),
        ttl: Some(Duration::from_secs(120)),
        idempotency_key: None,
    };
    let c = s.count("acme", "t", 2, 5, &opts).await?;
    ensure!(
        (c.counter, c.version, c.replayed) == (2, 1, false),
        "count: {c:?}"
    );
    let c = s.count("acme", "t", 3, 5, &opts).await?;
    ensure!((c.counter, c.version) == (5, 2), "count: {c:?}");
    let item = s.get("acme", "t").await?;
    ensure!(
        item.counter == 5 && item.version == 2 && item.expires_at.is_some(),
        "get: {item:?}"
    );
    let (items, _) = s.list("acme", None).await?;
    ensure!(
        items.iter().map(|i| i.counter).collect::<Vec<_>>() == [5],
        "list"
    );
    // The idempotency key of the typed client (record 0044): a repeat answers the first answer, with `replayed`.
    let keyed = CountOpts {
        idempotency_key: Some("op-1".to_owned()),
        ..opts.clone()
    };
    let other = "t-keyed";
    let first = s.count("acme", other, 2, 5, &keyed).await?;
    let again = s.count("acme", other, 2, 5, &keyed).await?;
    ensure!(
        (first.counter, first.version, first.replayed) == (2, 1, false)
            && (again.counter, again.version, again.replayed) == (2, 1, true),
        "keyed count: {first:?}, {again:?}"
    );
    ensure!(
        s.get("acme", other).await?.counter == 2,
        "a repeat of a keyed count added"
    );
    match s.count("acme", "t", 1, 5, &opts).await {
        Err(client::Error::Ceiling) => {}
        other => bail!("a count past the ceiling: {other:?}"),
    }
    ensure!(
        matches!(
            s.count("acme", "../t", 1, 5, &opts).await,
            Err(client::Error::Address(_))
        ),
        "a bad id reached the block"
    );
    Ok(())
}

/// A `Count` with an idempotency key (record 0044) adds once: a repeat with the same key, whatever its delta and ceiling, answers the
/// first answer with `replayed` and adds nothing; another key adds; no key adds each time; the key's scope is the item.
async fn idempotent(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let keyed = |a: Address, delta: i64, ceiling: i64, key: &str| {
        let mut r = counting(a, delta, ceiling);
        r.idempotency_key = key.to_owned();
        r
    };
    let a = addr("acme", HITS, "keyed");
    let first = count(&w, keyed(a.clone(), 3, 10, "op-1")).await?;
    ensure!(
        (first.counter, first.version, first.replayed) == (3, 1, false),
        "the first count with a key: {first:?}"
    );
    for (delta, ceiling) in [(3, 10), (7, 20), (1, 1)] {
        let again = count(&w, keyed(a.clone(), delta, ceiling, "op-1")).await?;
        ensure!(
            (again.counter, again.version, again.replayed) == (3, 1, true),
            "a repeat with delta {delta} and ceiling {ceiling}: {again:?}"
        );
    }
    ensure!(
        counter_of(&w, a.clone()).await? == 3,
        "a repeat added to the counter"
    );
    let second = count(&w, keyed(a.clone(), 2, 10, "op-2")).await?;
    ensure!(
        (second.counter, second.version, second.replayed) == (5, 2, false),
        "a second key: {second:?}"
    );
    // The repeat of the first, after another add, answers the first answer.
    let again = count(&w, keyed(a.clone(), 3, 10, "op-1")).await?;
    ensure!(
        (again.counter, again.version, again.replayed) == (3, 1, true),
        "the repeat after another add: {again:?}"
    );
    // No key: every count adds.
    for want in [6, 7] {
        let r = count(&w, counting(a.clone(), 1, 10)).await?;
        ensure!(
            r.counter == want && !r.replayed,
            "a count with no key: {r:?}"
        );
    }
    // The scope of a key is the item.
    let b = addr("acme", HITS, "keyed-other");
    let r = count(&w, keyed(b, 4, 10, "op-1")).await?;
    ensure!(
        (r.counter, r.replayed) == (4, false),
        "the same key on another item: {r:?}"
    );
    // A key the block does not take is refused before the store is asked, and adds nothing.
    for bad in ["a b", "é", &"k".repeat(65)] {
        refused(
            count(&w, keyed(addr("acme", HITS, "bad"), 1, 10, bad)).await,
            ErrorCode::InvalidArgument,
            "idempotency_key",
            "idempotency_key",
        )
        .context("a key the store port does not take")?;
    }
    refused(
        get(&w, addr("acme", HITS, "bad")).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )?;
    Ok(())
}

/// Eight callers send one `Count` with one key at once: it is added once, and every caller is answered the same counter and version,
/// one of them as the first and seven as repeats.
async fn idempotent_concurrently(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let a = addr("acme", HITS, "keyed-race");
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let w = h.writer();
        let a = a.clone();
        tasks.push(tokio::spawn(async move {
            let mut r = counting(a, 1, 50);
            r.idempotency_key = "op-race".to_owned();
            count(&w, r).await
        }));
    }
    let mut firsts = 0;
    for t in tasks {
        let r = t.await.context("a caller")??;
        ensure!(
            (r.counter, r.version) == (1, 1),
            "a caller was answered {r:?}, want counter 1 at version 1"
        );
        firsts += i32::from(!r.replayed);
    }
    ensure!(firsts == 1, "{firsts} callers were answered as the first");
    ensure!(
        counter_of(&h.writer(), a).await? == 1,
        "the counter is not 1"
    );
    Ok(())
}

/// A refusal at the ceiling is not remembered as an add: a repeat of it stays refused while the counter is where it was and adds nothing,
/// and a repeat of an add that was made is still answered at the ceiling.
async fn idempotent_refusals(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let keyed = |delta: i64, ceiling: i64, key: &str| {
        let mut r = counting(addr("acme", HITS, "keyed-full"), delta, ceiling);
        r.idempotency_key = key.to_owned();
        r
    };
    let first = count(&w, keyed(2, 2, "op-a")).await?;
    ensure!(first.counter == 2, "the count up to the ceiling");
    for _ in 0..3 {
        refused(
            count(&w, keyed(1, 2, "op-b")).await,
            ErrorCode::ResourceExhausted,
            "ceiling",
            "ceiling",
        )?;
    }
    ensure!(
        counter_of(&w, addr("acme", HITS, "keyed-full")).await? == 2,
        "a refused count with a key added"
    );
    let again = count(&w, keyed(2, 2, "op-a")).await?;
    ensure!(
        (again.counter, again.version, again.replayed) == (2, 1, true),
        "the repeat of the add that was made, at the ceiling: {again:?}"
    );
    Ok(())
}

/// A store that does not declare the idempotency key never sees one: a `Count` that names a key is refused `unimplemented` with the
/// reason `idempotency_key` and adds nothing, and a `Count` with no key is served as before.
async fn no_idempotency_store(store: &Client) -> anyhow::Result<()> {
    let (binding, rig) = rig(store);
    rig.set_no_idempotency();
    let h = Host::start_with(
        store,
        Setup {
            binding: Some(binding),
            ..Setup::default()
        },
    )
    .await?;
    let w = h.writer();
    let a = addr("acme", HITS, "no-keys");
    let mut r = counting(a.clone(), 1, 10);
    r.idempotency_key = "op".to_owned();
    refused(
        count(&w, r).await,
        ErrorCode::Unimplemented,
        "idempotency_key",
        "idempotency_key",
    )?;
    refused(
        get(&w, a.clone()).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )?;
    ensure!(
        rig.keyed_adds() == 0,
        "a key reached a store that does not declare it"
    );
    ensure!(
        count(&w, counting(a, 1, 10)).await?.counter == 1,
        "a count with no key is refused too"
    );
    Ok(())
}
