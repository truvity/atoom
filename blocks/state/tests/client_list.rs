#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine
#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The listing of the typed client (`State::list`, `State::list_linearizable`) against an in-memory `StateService` called in process,
//! which pages two items at a time and records the consistency of every `List`. Moved from sluis's kit (`sluis-store`,
//! `tests/store.rs`) and made generic.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use atoom_blocks_state::atoom::state::v1alpha1::{
    Address, Consistency, CountRequest, CountResponse, DescribeRequest, DescribeResponse,
    GetRequest, GetResponse, GetSignedConfigRequest, GetSignedConfigResponse, Item as WireItem,
    ListRequest, ListResponse, Provenance, StateService, StateServiceExt, Verb, WatchRequest,
    WatchResponse, WriteRequest, WriteResponse,
};
use atoom_blocks_state::client::{Error, Kind, State, WriteOpts};
use atoom_common::refusal::new as refusal;
use atoom_socket::Client;
use connectrpc::error::ErrorCode;
use connectrpc::{RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream};

/// A kind with a tenant, with any message as its value.
struct Member;
impl Kind for Member {
    type Value = Provenance;
    const SEGMENT: &'static str = "member";
}

/// A kind with no tenant.
struct Note;
impl Kind for Note {
    type Value = Provenance;
    const SEGMENT: &'static str = "note";
}

type Key = (String, String, String);

#[derive(Default)]
struct Mem {
    items: Mutex<BTreeMap<Key, (u64, Vec<u8>)>>,
    /// The `consistency` of every `List` it took, in order.
    consistency: Mutex<Vec<Consistency>>,
}

fn key(a: &Address) -> Key {
    (a.kind.clone(), a.tenant.clone(), a.id.clone())
}

fn wire(k: &Key, v: u64, value: &[u8]) -> WireItem {
    WireItem {
        address: Address {
            kind: k.0.clone(),
            tenant: k.1.clone(),
            id: k.2.clone(),
            ..Address::default()
        }
        .into(),
        version: v,
        value: value.to_vec(),
        ..WireItem::default()
    }
}

impl StateService for Mem {
    async fn get(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, GetRequest>,
    ) -> ServiceResult<GetResponse> {
        let r = request.to_owned_message();
        let k = key(r.address.as_option().unwrap());
        let items = self.items.lock().unwrap();
        match items.get(&k) {
            Some((v, bytes)) => Response::ok(GetResponse {
                item: wire(&k, *v, bytes).into(),
                ..GetResponse::default()
            }),
            None => Err(refusal(ErrorCode::NotFound, "absent", "address")),
        }
    }

    async fn list(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ListRequest>,
    ) -> ServiceResult<ListResponse> {
        let r = request.to_owned_message();
        self.consistency
            .lock()
            .unwrap()
            .push(r.consistency.as_known().unwrap_or_default());
        let from: usize = r.page_token.parse().unwrap_or(0);
        let items = self.items.lock().unwrap();
        let all: Vec<_> = items
            .iter()
            .filter(|(k, _)| k.0 == r.kind && k.1 == r.tenant)
            .map(|(k, (v, b))| wire(k, *v, b))
            .collect();
        let page: Vec<_> = all.iter().skip(from).take(2).cloned().collect();
        let next = if from + 2 < all.len() {
            (from + 2).to_string()
        } else {
            String::new()
        };
        Response::ok(ListResponse {
            items: page,
            next_page_token: next,
            ..ListResponse::default()
        })
    }

    async fn write(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, WriteRequest>,
    ) -> ServiceResult<WriteResponse> {
        let r = request.to_owned_message();
        let mut items = self.items.lock().unwrap();
        let mut out = Vec::new();
        for op in &r.operations {
            let k = key(op.address.as_option().unwrap());
            let cur = items.get(&k).map(|(v, _)| *v);
            match op.verb.as_known() {
                Some(Verb::CREATE) => {
                    if cur.is_some() {
                        return Err(refusal(ErrorCode::AlreadyExists, "taken", "address"));
                    }
                    items.insert(k.clone(), (1, op.value.clone()));
                    out.push(wire(&k, 1, &op.value));
                }
                _ => {
                    return Err(refusal(
                        ErrorCode::InvalidArgument,
                        "batch",
                        "operations[0].verb",
                    ));
                }
            }
        }
        Response::ok(WriteResponse {
            items: out,
            ..WriteResponse::default()
        })
    }

    async fn get_signed_config(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, GetSignedConfigRequest>,
    ) -> ServiceResult<GetSignedConfigResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn watch(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, WatchRequest>,
    ) -> ServiceResult<ServiceStream<WatchResponse>> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn describe(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, DescribeRequest>,
    ) -> ServiceResult<DescribeResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn count(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, CountRequest>,
    ) -> ServiceResult<CountResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
}

struct Up {
    mem: Arc<Mem>,
    client: Client,
}

fn up() -> Up {
    let mem = Arc::new(Mem::default());
    let router = Arc::clone(&mem).register(Router::new());
    Up {
        mem,
        client: atoom_socket::in_process(router),
    }
}

fn prov(path: &str) -> Provenance {
    Provenance {
        field_path: path.into(),
        version: 3,
        ..Provenance::default()
    }
}

/// The pages of a listing, each with the token of the next, and the tenant on the wire. Whether a kind takes a tenant is the block's
/// check (the client binds a segment and knows no declaration); the client refuses `-`, which is never a tenant, and a bad id before
/// the call.
#[tokio::test]
async fn list_pages_and_the_tenant_rules() {
    let up = up();
    let p = State::<Member>::new(&up.client);
    for i in 0..5 {
        p.create(
            "acme",
            &format!("id-{i}"),
            &prov("x"),
            &WriteOpts::default(),
        )
        .await
        .unwrap();
    }
    let (first, next) = p.list("acme", None).await.unwrap();
    assert_eq!(first.len(), 2);
    let mut all = first;
    let mut token = next;
    while let Some(t) = token {
        let (page, next) = p.list("acme", Some(t)).await.unwrap();
        all.extend(page);
        token = next;
    }
    let ids: Vec<_> = all.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["id-0", "id-1", "id-2", "id-3", "id-4"]);
    assert!(all.iter().all(|i| i.tenant == "acme"));

    // "-" is never a tenant, on a read and on a listing.
    assert!(matches!(p.get("-", "x").await, Err(Error::Address(f)) if f == "tenant"));
    assert!(matches!(p.list("-", None).await, Err(Error::Address(f)) if f == "tenant"));
    let l = State::<Note>::new(&up.client);
    assert!(matches!(l.get("-", "x").await, Err(Error::Address(f)) if f == "tenant"));
    l.create("", "owner/sync", &prov("l"), &WriteOpts::default())
        .await
        .unwrap();
    // The tenant of a kind with none is empty on the wire.
    assert_eq!(l.get("", "owner/sync").await.unwrap().tenant, "");
    let (notes, _) = l.list("", None).await.unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].tenant, "");

    // A bad id never reaches the wire.
    assert!(matches!(p.get("acme", "Bad").await, Err(Error::Address(f)) if f == "id[0]"));
}

/// A listing that asks for it is linearizable on every page, and one that does not ask is not marked as one
/// (`ListRequest.consistency`): a leader that cannot confirm it still leads may answer the second from before a change, so a reader
/// that decides on what it lists must ask.
#[tokio::test]
async fn a_linearizable_listing_asks_for_it_on_every_page() {
    let up = up();
    let p = State::<Member>::new(&up.client);
    for i in 0..5 {
        p.create(
            "acme",
            &format!("id-{i}"),
            &prov("x"),
            &WriteOpts::default(),
        )
        .await
        .unwrap();
    }
    let mut token = None;
    let mut n = 0;
    loop {
        let (page, next) = p.list_linearizable("acme", token).await.unwrap();
        n += page.len();
        token = next;
        if token.is_none() {
            break;
        }
    }
    assert_eq!(n, 5);
    let asked = up.mem.consistency.lock().unwrap().clone();
    assert_eq!(asked.len(), 3, "three pages");
    assert!(
        asked.iter().all(|c| *c == Consistency::LINEARIZABLE),
        "{asked:?}"
    );

    up.mem.consistency.lock().unwrap().clear();
    p.list("acme", None).await.unwrap();
    assert_eq!(
        up.mem.consistency.lock().unwrap().clone(),
        [Consistency::CONSISTENCY_UNSPECIFIED],
        "a plain list leaves the field unset"
    );

    // A listing by a declared index is linearizable too, and names the index and its value.
    up.mem.consistency.lock().unwrap().clear();
    p.list_by_index_linearizable("acme", "by-owner", b"o", None)
        .await
        .unwrap();
    assert_eq!(
        up.mem.consistency.lock().unwrap().clone(),
        [Consistency::LINEARIZABLE]
    );
}
