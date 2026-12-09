//! The typed client of one kind (record 0028, "The Rust crate and the Go client"), moved from sluis's kit (`sluis-store`): `State<K: Kind>`
//! binds one kind by its segment and its Protobuf message, validates the address before the call, and encodes and decodes the message.
//! The client binds the kind; the declaration describes it. It names no caller (the host learns it from the transport) and no scope (the
//! instance's).
//!
//! It has `get`, `list`, the writes and, for a counter kind, `count` (record 0041), and [`watch`] follows a kind: the list-watch loop
//! with its resume point, resyncs, reconnects and the confirmation that the stream is caught up.

use std::fmt;
use std::time::{Duration, SystemTime};

use atoom_socket::{Client, Transport};
use buffa::Message;
use buffa_types::google::protobuf::Duration as PbDuration;
use connectrpc::ConnectError;
use connectrpc::error::ErrorCode;

use crate::address::{invalid_id_part, valid_part};
use crate::atoom::common::v1alpha1::IndexEntry;
use crate::atoom::state::v1alpha1::{
    Address, Consistency, CountRequest, GetRequest, Item as WireItem, ListRequest, Operation,
    StateServiceClient, Verb, WriteRequest,
};
use crate::service::from_timestamp;

pub mod watch;

pub use watch::{Backoff, Confirmation, Event, ResumePoint, ResyncCause, Watch, WatchOpts};

/// A kind, bound to its Protobuf message at compile time.
pub trait Kind {
    /// The kind's Protobuf message.
    type Value: Message + Default;
    /// The kind's segment, as its declaration gives it: `"session-chain"`.
    const SEGMENT: &'static str;
}

/// An item as the block returned it.
pub struct Item<K: Kind> {
    /// The tenant; empty for a kind with none, and for an item of an either kind written with none.
    pub tenant: String,
    /// The id.
    pub id: String,
    /// 1 at create, plus 1 at each change.
    pub version: u64,
    /// The decoded message.
    pub value: K::Value,
    /// When the item expires, for a kind with a TTL.
    pub expires_at: Option<SystemTime>,
    /// The counter of an item of a counter kind (record 0041); 0 for any other kind.
    pub counter: i64,
}

impl<K: Kind> fmt::Debug for Item<K>
where
    K::Value: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("tenant", &self.tenant)
            .field("id", &self.id)
            .field("version", &self.version)
            .field("value", &self.value)
            .field("expires_at", &self.expires_at)
            .field("counter", &self.counter)
            .finish()
    }
}

/// What a write may carry.
#[derive(Clone, Debug, Default)]
pub struct WriteOpts {
    /// The host's authorization (`WriteRequest.authorization`), passed as it is.
    pub authorization: Vec<u8>,
    /// A TTL within the kind's maximum; without it the kind's default applies.
    pub ttl: Option<Duration>,
    /// The entries of the kind's declared indexes, computed by the writer.
    pub indexes: Vec<(String, Vec<u8>)>,
}

/// What a `count` may carry.
#[derive(Clone, Debug, Default)]
pub struct CountOpts {
    /// The host's authorization (`CountRequest.authorization`), passed as it is.
    pub authorization: Vec<u8>,
    /// The lifetime of an item the call makes, within the kind's maximum; without it the kind's default applies. A live item keeps
    /// its expiry.
    pub ttl: Option<Duration>,
    /// The idempotency key of the add (record 0044), or none: a repeat of a `count` with the same key, on the same item, adds nothing
    /// and answers the first answer (`Counted::replayed`). 1 to 64 bytes of printable ASCII without a space.
    pub idempotency_key: Option<String>,
}

/// A counter after a `count`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counted {
    /// The counter after the add.
    pub counter: i64,
    /// The item's version after the add.
    pub version: u64,
    /// True when the call was a repeat of one that its idempotency key names: nothing was added now, and `counter` and `version` are those
    /// of the first answer (record 0044).
    pub replayed: bool,
}

/// Why a call did not give an item.
#[derive(Debug)]
pub enum Error {
    /// No such item, or an expired one (`not_found`).
    NotFound,
    /// A create found the address in use (`already_exists`).
    Exists,
    /// An update or delete named a version that is no longer current (`aborted`).
    Version,
    /// A count would pass its ceiling (`resource_exhausted`, reason `ceiling`): nothing was added. The refusal carries no value of the
    /// counter.
    Ceiling,
    /// A get with `if_none_match` found the item still at that version.
    Unchanged,
    /// The address is not well formed; the string is a field path, never the value.
    Address(String),
    /// The block returned bytes that are not the kind's message.
    Decode,
    /// The kind has no change log to follow: a kind that is not watchable.
    NotWatchable,
    /// The block answered something outside its contract.
    Protocol(&'static str),
    /// A [`Watch`] whose failures went on for [`WatchOpts::give_up_after`].
    GaveUp,
    /// A [`Watch`] that ended with an error is used again.
    Closed,
    /// Any other refusal or transport failure, with the reason of its `Refusal` detail if any.
    Rpc(ConnectError, Option<String>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound => write!(f, "not found"),
            Error::Exists => write!(f, "already exists"),
            Error::Version => write!(f, "version moved"),
            Error::Ceiling => write!(f, "the count would pass its ceiling"),
            Error::Unchanged => write!(f, "unchanged since the version"),
            Error::Address(p) => write!(f, "address: {p}"),
            Error::Decode => write!(f, "the stored value is not the kind's message"),
            Error::NotWatchable => write!(f, "the kind cannot be watched"),
            Error::Protocol(w) => write!(f, "protocol: {w}"),
            Error::GaveUp => write!(f, "the watch gave up: the block stayed unreachable"),
            Error::Closed => write!(f, "the watch has ended"),
            Error::Rpc(e, r) => write!(f, "{} ({})", e.code.as_str(), r.as_deref().unwrap_or("-")),
        }
    }
}

impl std::error::Error for Error {}

impl From<ConnectError> for Error {
    fn from(e: ConnectError) -> Self {
        match e.code {
            ErrorCode::NotFound => Error::NotFound,
            ErrorCode::AlreadyExists => Error::Exists,
            ErrorCode::Aborted => Error::Version,
            ErrorCode::ResourceExhausted
                if atoom_common::refusal::reason(&e).as_deref() == Some("ceiling") =>
            {
                Error::Ceiling
            }
            _ => {
                let reason = atoom_common::refusal::reason(&e);
                Error::Rpc(e, reason)
            }
        }
    }
}

/// One page of a listing, with the position of the listing (the same on every page of one listing).
pub(crate) struct Page<K: Kind> {
    pub(crate) items: Vec<Item<K>>,
    pub(crate) next: Option<String>,
    pub(crate) resume_point: ResumePoint,
}

/// The typed client of one kind.
pub struct State<K: Kind> {
    client: StateServiceClient<Transport>,
    _kind: std::marker::PhantomData<fn() -> K>,
}

impl<K: Kind> Clone for State<K> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            _kind: std::marker::PhantomData,
        }
    }
}

impl<K: Kind> State<K> {
    /// A client of the kind `K` over a client of the block (a socket, or the block in process).
    #[must_use]
    pub fn new(client: &Client) -> Self {
        Self {
            client: StateServiceClient::new(client.transport(), client.config()),
            _kind: std::marker::PhantomData,
        }
    }

    /// A client of the kind `K` over a generated client of the block, for a caller that sets its own options (a default header, say).
    #[must_use]
    pub fn from_client(client: StateServiceClient<Transport>) -> Self {
        Self {
            client,
            _kind: std::marker::PhantomData,
        }
    }

    /// The tenant of a call: empty or a part (never `-`, the text form of "no tenant"). Whether the kind takes a tenant is the block's
    /// check: a kind of the scope takes none, a kind of a tenant one, and an either kind (`SCOPE_EITHER`) either.
    fn wire_tenant(tenant: &str) -> Result<String, Error> {
        if !tenant.is_empty() && (tenant == "-" || !valid_part(tenant)) {
            return Err(Error::Address("tenant".into()));
        }
        Ok(tenant.to_owned())
    }

    /// The address of a call: a tenant (see [`State::wire_tenant`]) and an id of parts.
    fn address(tenant: &str, id: &str) -> Result<Address, Error> {
        Self::wire_tenant(tenant)?;
        if let Some(i) = invalid_id_part(id) {
            return Err(Error::Address(format!("id[{i}]")));
        }
        Ok(Address {
            tenant: tenant.to_owned(),
            kind: K::SEGMENT.to_owned(),
            id: id.to_owned(),
            ..Address::default()
        })
    }

    fn item(w: &WireItem) -> Result<Item<K>, Error> {
        let value = K::Value::decode_from_slice(&w.value).map_err(|_| Error::Decode)?;
        let address = w
            .address
            .as_option()
            .ok_or(Error::Protocol("an item with no address"))?;
        Ok(Item {
            tenant: address.tenant.clone(),
            id: address.id.clone(),
            version: w.version,
            value,
            expires_at: w.expires_at.as_option().and_then(from_timestamp),
            counter: w.counter,
        })
    }

    /// One item by address, read linearizably.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::Address`], or the block's refusal.
    pub async fn get(&self, tenant: &str, id: &str) -> Result<Item<K>, Error> {
        self.get_with(tenant, id, Consistency::LINEARIZABLE, 0)
            .await
    }

    /// One item by address, with the read guarantee and the version the caller holds: an item still at `if_none_match` (not 0) is
    /// [`Error::Unchanged`].
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::Unchanged`], [`Error::Address`], or the block's refusal.
    pub async fn get_with(
        &self,
        tenant: &str,
        id: &str,
        consistency: Consistency,
        if_none_match: u64,
    ) -> Result<Item<K>, Error> {
        let req = GetRequest {
            address: Self::address(tenant, id)?.into(),
            consistency: consistency.into(),
            if_none_match,
            ..GetRequest::default()
        };
        let resp = self.client.get(req).await?.into_owned();
        if resp.unchanged {
            return Err(Error::Unchanged);
        }
        let item = resp.item.as_option().ok_or(Error::Protocol("no item"))?;
        Self::item(item)
    }

    /// One page of the tenant's items of the kind, and the token of the next page. The listing is not linearizable: the leader
    /// answers it without confirming that it still leads (`ListRequest.consistency`).
    ///
    /// # Errors
    ///
    /// [`Error::Address`], or the block's refusal.
    pub async fn list(
        &self,
        tenant: &str,
        page: Option<String>,
    ) -> Result<(Vec<Item<K>>, Option<String>), Error> {
        let p = self.list_page(tenant, page).await?;
        Ok((p.items, p.next))
    }

    /// As [`State::list`], for a reader that a decision rests on: the listing sees every write acknowledged before it. A `List` that
    /// does not ask is not linearizable, unlike a `Get`; a reader that fails closed on what a listing says, such as a list of
    /// revocations, asks for this one.
    ///
    /// # Errors
    ///
    /// [`Error::Address`], or the block's refusal, which includes a store that cannot provide the read.
    pub async fn list_linearizable(
        &self,
        tenant: &str,
        page: Option<String>,
    ) -> Result<(Vec<Item<K>>, Option<String>), Error> {
        let p = self
            .list_page_by(tenant, None, page, Consistency::LINEARIZABLE)
            .await?;
        Ok((p.items, p.next))
    }

    /// The items that a declared index of the kind maps to `value`, in place of the tenant's items, with a listing that sees every
    /// write acknowledged before it (see [`State::list_linearizable`]). An item the writer did not give the index entry is not in the
    /// answer, so a reader that decides on it must know that the writer always does.
    ///
    /// # Errors
    ///
    /// As [`State::list`]; the block refuses an index the kind does not declare.
    pub async fn list_by_index_linearizable(
        &self,
        tenant: &str,
        index: &str,
        value: &[u8],
        page: Option<String>,
    ) -> Result<(Vec<Item<K>>, Option<String>), Error> {
        let p = self
            .list_page_by(
                tenant,
                Some((index, value)),
                page,
                Consistency::LINEARIZABLE,
            )
            .await?;
        Ok((p.items, p.next))
    }

    /// A page with the `resume_point` of the listing (the same on every page of one listing).
    pub(crate) async fn list_page(
        &self,
        tenant: &str,
        page: Option<String>,
    ) -> Result<Page<K>, Error> {
        self.list_page_by(tenant, None, page, Consistency::CONSISTENCY_UNSPECIFIED)
            .await
    }

    async fn list_page_by(
        &self,
        tenant: &str,
        index: Option<(&str, &[u8])>,
        page: Option<String>,
        consistency: Consistency,
    ) -> Result<Page<K>, Error> {
        let (index, index_value) = index.unwrap_or(("", &[]));
        let req = ListRequest {
            kind: K::SEGMENT.to_owned(),
            tenant: Self::wire_tenant(tenant)?,
            index: index.to_owned(),
            index_value: index_value.to_vec(),
            page_token: page.unwrap_or_default(),
            consistency: consistency.into(),
            ..ListRequest::default()
        };
        let resp = self.client.list(req).await?.into_owned();
        let items = resp
            .items
            .iter()
            .map(Self::item)
            .collect::<Result<Vec<_>, _>>()?;
        let next = (!resp.next_page_token.is_empty()).then_some(resp.next_page_token);
        Ok(Page {
            items,
            next,
            resume_point: ResumePoint {
                epoch: resp.log_epoch,
                sequence: resp.resume_point,
            },
        })
    }

    /// A TTL as the wire's duration.
    fn wire_ttl(ttl: Option<Duration>) -> Result<Option<PbDuration>, Error> {
        ttl.map(|d| {
            Ok(PbDuration {
                seconds: i64::try_from(d.as_secs()).map_err(|_| Error::Address("ttl".into()))?,
                nanos: i32::try_from(d.subsec_nanos()).unwrap_or(0),
                ..PbDuration::default()
            })
        })
        .transpose()
    }

    fn operation(
        verb: Verb,
        tenant: &str,
        id: &str,
        value: Option<&K::Value>,
        if_version: u64,
        opts: &WriteOpts,
    ) -> Result<Operation, Error> {
        let ttl = Self::wire_ttl(opts.ttl)?;
        Ok(Operation {
            verb: verb.into(),
            address: Self::address(tenant, id)?.into(),
            value: value.map(Message::encode_to_vec).unwrap_or_default(),
            if_version,
            ttl: ttl.into(),
            indexes: opts
                .indexes
                .iter()
                .map(|(name, value)| IndexEntry {
                    name: name.clone(),
                    value: value.clone(),
                    ..IndexEntry::default()
                })
                .collect(),
            ..Operation::default()
        })
    }

    async fn write_one(&self, op: Operation, opts: &WriteOpts) -> Result<Option<Item<K>>, Error> {
        let delete = op.verb.as_known() == Some(Verb::DELETE);
        let resp = self
            .client
            .write(WriteRequest {
                operations: vec![op],
                authorization: opts.authorization.clone(),
                ..WriteRequest::default()
            })
            .await?
            .into_owned();
        if delete {
            return Ok(None);
        }
        match resp.items.as_slice() {
            [one] => Self::item(one).map(Some),
            _ => Err(Error::Protocol(
                "a write of one item answered another number",
            )),
        }
    }

    /// Writes a new item, only if the address is free; a taken address is [`Error::Exists`].
    ///
    /// # Errors
    ///
    /// [`Error::Exists`], [`Error::Address`], or the block's refusal.
    pub async fn create(
        &self,
        tenant: &str,
        id: &str,
        value: &K::Value,
        opts: &WriteOpts,
    ) -> Result<Item<K>, Error> {
        let op = Self::operation(Verb::CREATE, tenant, id, Some(value), 0, opts)?;
        self.write_one(op, opts)
            .await?
            .ok_or(Error::Protocol("no item"))
    }

    /// Writes the item only at `if_version`, the version the caller read; a moved version is [`Error::Version`].
    ///
    /// # Errors
    ///
    /// [`Error::Version`], [`Error::Address`], or the block's refusal.
    pub async fn update(
        &self,
        tenant: &str,
        id: &str,
        value: &K::Value,
        if_version: u64,
        opts: &WriteOpts,
    ) -> Result<Item<K>, Error> {
        let op = Self::operation(Verb::UPDATE, tenant, id, Some(value), if_version, opts)?;
        self.write_one(op, opts)
            .await?
            .ok_or(Error::Protocol("no item"))
    }

    /// Creates the item or sets it to the value, for a writer that owns the whole item and replays idempotently.
    ///
    /// # Errors
    ///
    /// [`Error::Address`], or the block's refusal.
    pub async fn apply(
        &self,
        tenant: &str,
        id: &str,
        value: &K::Value,
        opts: &WriteOpts,
    ) -> Result<Item<K>, Error> {
        let op = Self::operation(Verb::APPLY, tenant, id, Some(value), 0, opts)?;
        self.write_one(op, opts)
            .await?
            .ok_or(Error::Protocol("no item"))
    }

    /// Removes the item, at `if_version` when it is not 0; a moved version is [`Error::Version`].
    ///
    /// # Errors
    ///
    /// [`Error::Version`], [`Error::Address`], or the block's refusal.
    pub async fn delete(
        &self,
        tenant: &str,
        id: &str,
        if_version: u64,
        opts: &WriteOpts,
    ) -> Result<(), Error> {
        let op = Self::operation(Verb::DELETE, tenant, id, None, if_version, opts)?;
        self.write_one(op, opts).await.map(|_| ())
    }

    /// Adds `delta` (1 or more) to the counter of an item of a counter kind, only if the sum is at most `ceiling` (0 or more; a caller
    /// with no ceiling passes `i64::MAX`), in one conditional write of the store (record 0041). An absent or expired item starts from
    /// 0. A sum past the ceiling is [`Error::Ceiling`], and nothing is added.
    ///
    /// # Errors
    ///
    /// [`Error::Ceiling`], [`Error::Address`], or the block's refusal.
    pub async fn count(
        &self,
        tenant: &str,
        id: &str,
        delta: i64,
        ceiling: i64,
        opts: &CountOpts,
    ) -> Result<Counted, Error> {
        let req = CountRequest {
            address: Self::address(tenant, id)?.into(),
            delta,
            ceiling,
            ttl: Self::wire_ttl(opts.ttl)?.into(),
            authorization: opts.authorization.clone(),
            idempotency_key: opts.idempotency_key.clone().unwrap_or_default(),
            ..CountRequest::default()
        };
        let resp = self.client.count(req).await?.into_owned();
        Ok(Counted {
            counter: resp.counter,
            version: resp.version,
            replayed: resp.replayed,
        })
    }
}
