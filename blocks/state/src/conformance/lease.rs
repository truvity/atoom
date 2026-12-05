//! The cases of the kit for the lease form (record 0042): a temp kind that declares `lease_hold`, whose version, the fencing token of a
//! lease, only grows. The cases move the block's clock (`Host::advance`), so a lease ends while the store, which keeps its own clock,
//! still holds the item for `lease_hold`: that is the tombstone of the record. They run over every store driver the kit is given.

use std::time::{Duration, SystemTime};

use anyhow::{Context, bail, ensure};
use atoom_socket::Client;
use atoom_store::atoom::store::v1alpha1::{ItemGetRequest, ItemServiceClient};
use connectrpc::error::ErrorCode;
use futures::future::join_all;

use super::cases::{
    Host, LEASE_DEFAULT, LEASE_HOLD, LEASE_MAX, READER, WATCHER, addr, declaration, get, identify,
    new_scope, op, refused, write,
};
use super::list_watch::{kind_of, list, listing, watch_in};
use super::{Case, run_case};
use crate::atoom::state::v1alpha1::{
    Address, ChangeType, Class, Declaration, KindDeclaration, StateServiceClient, Verb as WireVerb,
};
use crate::service::from_timestamp;
use crate::{Binding, Options, StartError, start};

/// The lease kind of the kit: temp, of the scope, watchable, with a hold.
const LEASE: &str = "lease";

/// Runs the cases of the lease form against a store driver reached through `store`.
pub(super) async fn suite(store: &Client) -> Vec<Case> {
    vec![
        run_case("lease_kind_declared", Box::pin(declared(store))).await,
        run_case(
            "lease_token_grows_after_expiry",
            Box::pin(grows_after_expiry(store)),
        )
        .await,
        run_case(
            "lease_token_grows_after_release",
            Box::pin(grows_after_release(store)),
        )
        .await,
        run_case("lease_one_taker_wins", Box::pin(one_taker_wins(store))).await,
        run_case(
            "lease_listed_and_watched",
            Box::pin(listed_and_watched(store)),
        )
        .await,
        run_case(
            "lease_item_from_before_the_form",
            Box::pin(before_the_form(store)),
        )
        .await,
    ]
}

fn lease(id: &str) -> Address {
    addr("", LEASE, id)
}

/// The version of the one item a write answered.
fn version_of(r: &crate::atoom::state::v1alpha1::WriteResponse) -> anyhow::Result<u64> {
    r.items
        .first()
        .map(|i| i.version)
        .context("the write answered no item")
}

async fn create(
    c: &StateServiceClient<atoom_socket::Transport>,
    id: &str,
    by: &str,
) -> Result<u64, anyhow::Error> {
    let r = write(
        c,
        vec![op(WireVerb::CREATE, lease(id), by.as_bytes(), 0)],
        "",
    )
    .await
    .map_err(|e| anyhow::anyhow!("the create: {} {e}", e.code.as_str()))?;
    version_of(&r)
}

async fn update(
    c: &StateServiceClient<atoom_socket::Transport>,
    id: &str,
    by: &str,
    at: u64,
) -> Result<u64, anyhow::Error> {
    let r = write(
        c,
        vec![op(WireVerb::UPDATE, lease(id), by.as_bytes(), at)],
        "",
    )
    .await
    .map_err(|e| anyhow::anyhow!("the update at {at}: {} {e}", e.code.as_str()))?;
    version_of(&r)
}

/// A lease kind is marked by `lease_hold`: one shorter than the longest TTL, or on a kind that is not temp, or with an index, refuses
/// the start; one as long as the longest TTL starts.
async fn declared(store: &Client) -> anyhow::Result<()> {
    let kit = declaration();
    let base = kit
        .kinds
        .iter()
        .find(|k| k.name == "Lease")
        .cloned()
        .context("the kit declares no Lease kind")?;
    let secs = |s: u64| {
        buffa_types::google::protobuf::Duration {
            seconds: i64::try_from(s).unwrap_or(i64::MAX),
            ..Default::default()
        }
        .into()
    };
    let start_with = |k: KindDeclaration| {
        let d = Declaration {
            name: "leases".into(),
            kinds: vec![k],
            ..Declaration::default()
        };
        start(
            Options::new(new_scope(), super::cases::KitRules, identify)
                .declare(d)
                .temp(Binding::new(store.clone()))
                .durable(Binding::new(store.clone()).allow_lossy_for_durable()),
        )
    };
    let mut short = base.clone();
    short.lease_hold = secs(LEASE_MAX.as_secs() - 1);
    match start_with(short).await {
        Err(StartError::Declaration(e)) => ensure!(
            e.to_string().contains("lease_hold"),
            "the refusal does not name lease_hold: {e}"
        ),
        Err(e) => bail!("a hold shorter than ttl_max: refused for another reason: {e}"),
        Ok(_) => bail!("a hold shorter than ttl_max started"),
    }
    let mut zero = base.clone();
    zero.lease_hold = secs(0);
    ensure!(
        matches!(start_with(zero).await, Err(StartError::Declaration(_))),
        "a hold of zero started"
    );
    let mut indexed = base.clone();
    indexed.indexes = vec!["by-holder".into()];
    ensure!(
        matches!(start_with(indexed).await, Err(StartError::Declaration(_))),
        "a lease kind with an index started"
    );
    let mut durable = base.clone();
    durable.class = Class::CLASS_DURABLE.into();
    ensure!(
        matches!(start_with(durable).await, Err(StartError::Declaration(_))),
        "a durable kind with a hold started"
    );
    let mut exact = base;
    exact.lease_hold = secs(LEASE_MAX.as_secs());
    start_with(exact)
        .await
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("a hold as long as ttl_max was refused: {e}"))
}

/// Expire, re-create, and the token is greater than every earlier token: the lease ends by its TTL, the store still holds the item,
/// and a create at the address continues from its version. Taken from record 0042, the issue the record closes.
async fn grows_after_expiry(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let id = "adapter/sync";
    let mut top = 0u64;

    let v1 = create(&w, id, "holder-a").await?;
    ensure!(v1 > top, "the first token");
    top = v1;
    // A takeover by update keeps the item and raises its version.
    let v2 = update(&w, id, "holder-a", v1).await?;
    let v3 = update(&w, id, "holder-a", v2).await?;
    ensure!(v2 > top && v3 > v2, "an update does not raise the token");
    top = v3;
    refused(
        write(
            &w,
            vec![op(WireVerb::CREATE, lease(id), b"holder-b", 0)],
            "",
        )
        .await,
        ErrorCode::AlreadyExists,
        "taken",
        "operations[0].address",
    )
    .context("a create over a live lease")?;

    // The lease shows the kind's bytes and its own end, and the store keeps the item `lease_hold` longer.
    let before = SystemTime::now();
    let shown = get(&w, lease(id)).await?;
    let item = shown.item.as_option().context("no item")?;
    ensure!(
        item.value == b"holder-a",
        "the value is not the kind's bytes"
    );
    let ends = item
        .expires_at
        .as_option()
        .and_then(from_timestamp)
        .context("a lease with no end")?;
    ensure!(
        ends + Duration::from_secs(5) >= before + LEASE_DEFAULT - Duration::from_secs(5),
        "the end of the lease is not its TTL"
    );
    let items = ItemServiceClient::new(h.store.transport(), h.store.config());
    let raw = items
        .get(ItemGetRequest {
            key: format!("{}/-/{LEASE}/{id}", h.scope).into_bytes(),
            linearizable: true,
            ..ItemGetRequest::default()
        })
        .await
        .context("the driver has no lease item")?
        .into_owned();
    let raw = raw.item.as_option().context("no raw item")?;
    let kept = raw
        .expires_at
        .as_option()
        .and_then(from_timestamp)
        .context("the store item has no expiry")?;
    let want = ends + LEASE_HOLD;
    ensure!(
        kept + Duration::from_secs(2) >= want && kept <= want + Duration::from_secs(2),
        "the store keeps the item until {kept:?}, not {want:?}, the end plus the hold"
    );

    // Three leases end by their TTL, one after the other, and each next one is above every token before it.
    for round in 0..3 {
        h.advance(LEASE_DEFAULT + Duration::from_secs(1));
        refused(
            get(&w, lease(id)).await,
            ErrorCode::NotFound,
            "absent",
            "address",
        )
        .with_context(|| format!("round {round}: a lease that has ended"))?;
        ensure!(
            list(&w, listing(LEASE, "")).await?.items.is_empty(),
            "round {round}: a lease that has ended is listed"
        );
        refused(
            write(&w, vec![op(WireVerb::UPDATE, lease(id), b"late", top)], "").await,
            ErrorCode::Aborted,
            "version",
            "operations[0].if_version",
        )
        .with_context(|| format!("round {round}: an update of a lease that has ended"))?;
        refused(
            write(&w, vec![op(WireVerb::DELETE, lease(id), b"", top)], "").await,
            ErrorCode::Aborted,
            "version",
            "operations[0].if_version",
        )
        .with_context(|| {
            format!("round {round}: a delete at the version of a lease that has ended")
        })?;
        let next = create(&w, id, &format!("holder-{round}")).await?;
        ensure!(
            next > top,
            "round {round}: the token {next} is not above the earlier {top}"
        );
        top = next;
        let again = update(&w, id, "renewed", top).await?;
        ensure!(again > top, "round {round}: a renewal");
        top = again;
    }

    // An apply over a lease that has ended continues the version too.
    h.advance(LEASE_DEFAULT + Duration::from_secs(1));
    let applied = version_of(
        &write(&w, vec![op(WireVerb::APPLY, lease(id), b"applied", 0)], "")
            .await
            .context("an apply over a lease that has ended")?,
    )?;
    ensure!(applied > top, "an apply: {applied} is not above {top}");
    Ok(())
}

/// Release by delete, re-create, and the token is greater than every earlier token: a delete ends the lease and keeps the item, so
/// the version goes on.
async fn grows_after_release(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let id = "export/run";
    // A delete of a lease that is not there removes nothing, and at a version it is not at it is refused.
    write(&w, vec![op(WireVerb::DELETE, lease(id), b"", 0)], "")
        .await
        .context("a delete of a lease that is not there")?;
    refused(
        write(&w, vec![op(WireVerb::DELETE, lease(id), b"", 3)], "").await,
        ErrorCode::Aborted,
        "version",
        "operations[0].if_version",
    )
    .context("a delete at a version of a lease that is not there")?;

    let mut top = create(&w, id, "holder-a").await?;
    let next = update(&w, id, "holder-a", top).await?;
    ensure!(next > top);
    top = next;
    refused(
        write(&w, vec![op(WireVerb::DELETE, lease(id), b"", top + 1)], "").await,
        ErrorCode::Aborted,
        "version",
        "operations[0].if_version",
    )
    .context("a delete at another version")?;
    write(&w, vec![op(WireVerb::DELETE, lease(id), b"", top)], "")
        .await
        .context("the release")?;
    refused(
        get(&w, lease(id)).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
    .context("a lease that was released")?;
    refused(
        write(&w, vec![op(WireVerb::UPDATE, lease(id), b"late", top)], "").await,
        ErrorCode::Aborted,
        "version",
        "operations[0].if_version",
    )
    .context("an update of a lease that was released")?;
    // A second release removes nothing.
    write(&w, vec![op(WireVerb::DELETE, lease(id), b"", 0)], "")
        .await
        .context("a second release")?;
    for round in 0..3 {
        let taken = create(&w, id, &format!("holder-{round}")).await?;
        ensure!(
            taken > top,
            "round {round}: the token {taken} is not above the earlier {top}"
        );
        top = taken;
        write(&w, vec![op(WireVerb::DELETE, lease(id), b"", 0)], "")
            .await
            .with_context(|| format!("round {round}: a release with no version"))?;
    }
    // The release in a batch with another write is one transaction.
    let top2 = create(&w, "other", "holder-c").await?;
    let r = write(
        &w,
        vec![
            op(WireVerb::DELETE, lease("other"), b"", top2),
            op(WireVerb::APPLY, lease("third"), b"holder-d", 0),
        ],
        "",
    )
    .await
    .context("a release and an apply in one batch")?;
    ensure!(
        r.items.len() == 1,
        "the answer of the batch names the apply only"
    );
    refused(
        get(&w, lease("other")).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
    .context("a lease released in a batch")?;
    let again = create(&w, "other", "holder-e").await?;
    ensure!(
        again > top2,
        "the token {again} is not above the earlier {top2}"
    );
    Ok(())
}

/// Several callers create a lease that has ended at once: one wins, and the rest are told it is taken.
async fn one_taker_wins(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let id = "contended";
    let first = create(&w, id, "holder-0").await?;
    h.advance(LEASE_DEFAULT + Duration::from_secs(1));
    let tries = (1..=6).map(|n| {
        let w = h.writer();
        async move { create(&w, id, &format!("holder-{n}")).await }
    });
    let results = join_all(tries).await;
    let won: Vec<u64> = results
        .iter()
        .filter_map(|r| r.as_ref().ok().copied())
        .collect();
    ensure!(won.len() == 1, "{} callers won, not one", won.len());
    ensure!(
        won[0] > first,
        "the winner's token {} is not above {first}",
        won[0]
    );
    for r in results.iter().filter_map(|r| r.as_ref().err()) {
        ensure!(
            r.to_string().contains("already_exists"),
            "a loser was refused for another reason: {r}"
        );
    }
    Ok(())
}

/// A listing skips a lease that has ended, and a watch says a release or an end that a later row shows as a delete, with the kind's
/// bytes on a put.
async fn listed_and_watched(store: &Client) -> anyhow::Result<()> {
    let h = Host::start(store).await?;
    let w = h.writer();
    let reader = h.rpc(Some(WATCHER));
    let mut watch = watch_in(&reader, LEASE, "", 0, 0)
        .await
        .context("the watch of the lease kind")?;
    let v1 = create(&w, "a", "holder-a").await?;
    create(&w, "b", "holder-b").await?;
    let m = watch.msg().await?;
    ensure!(kind_of(&m) == ChangeType::CHANGE_TYPE_PUT, "a put");
    let item = m.item.as_option().context("no item")?;
    ensure!(
        item.value == b"holder-a" && item.version == v1,
        "the put carries the kind's bytes and the version"
    );
    watch.msg().await.context("the put of the second lease")?;
    write(&w, vec![op(WireVerb::DELETE, lease("a"), b"", v1)], "").await?;
    let m = watch.msg().await.context("the release")?;
    ensure!(
        kind_of(&m) == ChangeType::CHANGE_TYPE_DELETE,
        "a release is a delete to a watcher, not {:?}",
        kind_of(&m)
    );
    ensure!(
        m.item.as_option().is_some_and(|i| i.value.is_empty()),
        "a delete carries no value"
    );
    let listed = list(&reader, listing(LEASE, "")).await?;
    let ids: Vec<&str> = listed
        .items
        .iter()
        .filter_map(|i| i.address.as_option().map(|a| a.id.as_str()))
        .collect();
    ensure!(
        ids == ["b"],
        "the listing shows {ids:?}, not the lease that is held"
    );
    ensure!(
        listed.items[0].value == b"holder-b",
        "the listing carries the kind's bytes"
    );
    h.advance(LEASE_DEFAULT + Duration::from_secs(1));
    ensure!(
        list(&reader, listing(LEASE, "")).await?.items.is_empty(),
        "a lease that has ended is listed"
    );
    // A reader the rules allow `Get` only sees the same.
    refused(
        get(&h.rpc(Some(READER)), lease("b")).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
    .context("a lease that has ended, read by the reader")?;
    Ok(())
}

/// An item written before the kind was a lease kind has no frame: it ends at the store's expiry, and the block reads its bytes as
/// they are.
async fn before_the_form(store: &Client) -> anyhow::Result<()> {
    use atoom_store::atoom::store::v1alpha1::{Put, TransactRequest};
    let h = Host::start(store).await?;
    let w = h.writer();
    let items = ItemServiceClient::new(h.store.transport(), h.store.config());
    let ends = SystemTime::now() + Duration::from_secs(60);
    let stamp = crate::service::to_timestamp(ends);
    items
        .transact(TransactRequest {
            puts: vec![Put {
                key: format!("{}/-/{LEASE}/legacy", h.scope).into_bytes(),
                value: b"\x0a\x03old".to_vec(),
                expires_at: stamp.into(),
                ..Put::default()
            }],
            ..TransactRequest::default()
        })
        .await
        .context("the raw write of an item with no frame")?;
    let got = get(&w, lease("legacy")).await?;
    let item = got.item.as_option().context("no item")?;
    ensure!(
        item.value == b"\x0a\x03old",
        "the bytes of an item with no frame"
    );
    let shown = item.expires_at.as_option().and_then(from_timestamp);
    ensure!(
        shown.is_some_and(
            |s| s + Duration::from_secs(2) >= ends && s <= ends + Duration::from_secs(2)
        ),
        "its end is not the store's expiry"
    );
    let v = update(&w, "legacy", "holder-new", item.version).await?;
    ensure!(v > item.version, "an update of an item with no frame");
    let got = get(&w, lease("legacy")).await?;
    ensure!(
        got.item
            .as_option()
            .is_some_and(|i| i.value == b"holder-new"),
        "the framed item reads back"
    );
    h.advance(LEASE_DEFAULT + Duration::from_secs(1));
    refused(
        get(&w, lease("legacy")).await,
        ErrorCode::NotFound,
        "absent",
        "address",
    )
    .context("the item with no frame, rewritten as a lease, after its end")?;
    Ok(())
}
