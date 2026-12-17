//! The host's hooks (record 0028, "Hooks"): the host plugs its rules into the block as Rust traits, the way the seal and token blocks
//! take a rules hook (record 0008).
//!
//! - [`Rules`] is required: the block asks it before any data is touched, on every call, and there is no default allow. An allow
//!   may narrow the call to the caller's own ids ([`Allow::OwnIds`], record 0031).
//! - [`Values`] (optional) checks a durable or temp value for what the declaration cannot say.
//! - [`ConfigSet`] (optional) checks a whole config snapshot before it is first served and before every swap (record 0032).
//! - [`Events`] (optional) hears the start, each load and reload of the config, and every refusal, and turns them into the host's own
//!   facts. Its failure never fails a call.

use std::collections::BTreeMap;
use std::sync::Arc;

use connectrpc::RequestContext;
use connectrpc::error::ErrorCode;
use futures::future::BoxFuture;

use crate::registry::Kind;

/// What a call does, as the rules hook sees it. A write names the verb of each operation. A verb may be added (as `Count` was, record
/// 0041), so a host matches it with a wildcard arm that refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Verb {
    /// `Get`.
    Get,
    /// `List`.
    List,
    /// A `CREATE` operation of a `Write`.
    Create,
    /// An `UPDATE` operation of a `Write`.
    Update,
    /// A `DELETE` operation of a `Write`.
    Delete,
    /// An `APPLY` operation of a `Write`.
    Apply,
    /// `Watch`.
    Watch,
    /// `Describe`: no kind.
    Describe,
    /// `Count`: an add to the counter of an item of a counter kind (record 0041).
    Count,
}

impl Verb {
    /// The verb as a word: `get`, `list`, `create`, `update`, `delete`, `apply`, `watch`, `describe`, `count`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Verb::Get => "get",
            Verb::List => "list",
            Verb::Create => "create",
            Verb::Update => "update",
            Verb::Delete => "delete",
            Verb::Apply => "apply",
            Verb::Watch => "watch",
            Verb::Describe => "describe",
            Verb::Count => "count",
        }
    }

    /// Whether the verb changes data: the operations of a write, and `Count`.
    #[must_use]
    pub fn writes(self) -> bool {
        matches!(
            self,
            Verb::Create | Verb::Update | Verb::Delete | Verb::Apply | Verb::Count
        )
    }
}

/// One call, or one operation of a batch, as the rules hook sees it: who calls, what it does, to which kind and address, and the
/// authorization the request carries.
#[derive(Clone, Copy, Debug)]
pub struct Call<'a> {
    /// The caller, as the host named it from the transport ([`crate::Options::new`]). No request field says who calls.
    pub caller: &'a str,
    /// What the call does.
    pub verb: Verb,
    /// The kind; None for `Describe`.
    pub kind: Option<&'a Kind>,
    /// The tenant of the address (or of the listing); empty for none.
    pub tenant: &'a str,
    /// The id of the address; None for a call that names none (`List`, `Watch`, `Describe`).
    pub id: Option<&'a str>,
    /// `WriteRequest.authorization` or `CountRequest.authorization`, as the caller sent it; empty for every other call. The block never
    /// reads it.
    pub authorization: &'a [u8],
}

/// A refusal by a hook: the Connect code, the reason (the name of the rule) and the path of the field at fault, never its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub(crate) code: ErrorCode,
    pub(crate) reason: String,
    pub(crate) path: String,
}

impl Refusal {
    /// The call is not allowed: `permission_denied` with the name of the rule as its reason.
    #[must_use]
    pub fn denied(rule: impl Into<String>) -> Self {
        Self::new(ErrorCode::PermissionDenied, rule, "")
    }

    /// The hook could not decide (a dependency is down): `unavailable`. The block fails closed.
    #[must_use]
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unavailable, reason, "")
    }

    /// Any other refusal: a code, a reason and the path of the field at fault (an address the host's rule does not accept, say).
    #[must_use]
    pub fn new(code: ErrorCode, reason: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
            path: path.into(),
        }
    }

    /// The Connect code.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// The reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// What the rules hook allows (record 0031): the call as it was asked, or the call narrowed to the caller's own ids, decided per caller,
/// kind and verb. An id is the caller's own when its first part is the caller's name (`<caller>/...`), as for a self-scoped kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Allow {
    /// The call as it was asked.
    #[default]
    Any,
    /// The caller's own ids only. The block applies it: a `Get` or a write of an id that is not the caller's own is `permission_denied`
    /// with the reason `rule` at the id; a `List` or a `Watch` sees the caller's own ids only, and a listing by an index is
    /// `permission_denied`/`rule` at `index`, as for a self-scoped kind. `Describe` names no id, and it means nothing there.
    OwnIds,
}

/// The host's rules: asked before any data is touched, on every call and on every operation of a batch. There is no default allow: a
/// host cannot start the block without one.
pub trait Rules: Send + Sync + 'static {
    /// Allows the call, as asked ([`Allow::Any`]) or to the caller's own ids only ([`Allow::OwnIds`]), or refuses it with the name of the
    /// rule.
    fn check<'a>(&'a self, call: Call<'a>) -> BoxFuture<'a, Result<Allow, Refusal>>;
}

/// The host's check of a durable or temp value, for what the declaration cannot say (a field within a bound of the host's). It is
/// asked for every value a write puts, after the block's own checks; a sealed kind's value is the envelope.
pub trait Values: Send + Sync + 'static {
    /// Whether the value is one the kind accepts. A refusal is `invalid_argument` with the reason `schema`.
    fn check(&self, kind: &Kind, tenant: &str, id: &str, value: &[u8]) -> bool;
}

/// A config snapshot as the [`ConfigSet`] hook sees it: the items of each config kind, by segment and id, as the block serves them (a
/// typed kind's message bytes, an untyped kind's canonical JSON, an opaque kind's payload; record 0032).
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub(crate) kinds: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
}

impl Snapshot {
    /// The items of a config kind, by id, or None when the snapshot holds no document of it.
    #[must_use]
    pub fn items(&self, segment: &str) -> Option<&BTreeMap<String, Vec<u8>>> {
        self.kinds.get(segment)
    }

    /// The segments of the config kinds the snapshot holds.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.kinds.keys().map(String::as_str)
    }
}

/// The host's check of a whole config snapshot before it is served, for rules that span kinds. A refusal at the start refuses the start;
/// a refusal of a reload keeps the snapshot in force.
pub trait ConfigSet: Send + Sync + 'static {
    /// Accepts the snapshot, or refuses it with the name of the rule it breaks.
    ///
    /// # Errors
    ///
    /// The name of the rule the snapshot breaks.
    fn check(&self, snapshot: &Snapshot) -> Result<(), String>;
}

/// What the block reports to the host's [`Events`] hook.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The block started.
    Started {
        /// The scope of the instance.
        scope: String,
        /// The names of the declarations merged, in order.
        declarations: Vec<String>,
        /// The store of the durable binding, as its driver names itself; None without one.
        durable: Option<String>,
        /// The store of the temp binding; None without one.
        temp: Option<String>,
    },
    /// A call, or an operation of a batch, was refused.
    Refused {
        /// The caller; `unknown` when the host named none.
        caller: String,
        /// The verb, when the call got as far as naming one.
        verb: Option<Verb>,
        /// The kind's name, when the call got as far as naming one.
        kind: Option<String>,
        /// The Connect code.
        code: ErrorCode,
        /// The reason: the block's (`address`, `batch`, `ttl`, `index`, `schema`, `version`, `taken`, `absent`, `engine`,
        /// `resume_point_expired`, `watch_limit`, `counter`, `ceiling`, and `rule` for a call the block refuses itself) or the rule the
        /// host's hook named. A
        /// watch stream that ends in an error is heard too, after its call returned.
        reason: String,
    },
    /// The config was loaded at the start, or a reload swapped a new snapshot in: every document in force (record 0032).
    Loaded {
        /// Each document of the snapshot, in the order of the registry.
        documents: Vec<Loaded>,
    },
    /// A reload of the config was refused, and the snapshot in force stays.
    ConfigRefused {
        /// The name of the kind whose document failed; None for the source or the set as a whole.
        kind: Option<String>,
        /// The rule that was broken, never a value.
        reason: String,
    },
}

/// A document of a config kind as the block reports it: what an audit fact names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// The kind's name.
    pub kind: String,
    /// The document's revision, which this process counts: 1 at the start, plus 1 for each document of the kind that differs (record
    /// 0052). It is not in the document.
    pub seq: u64,
    /// The SHA-384 of the document in lower-case hex: `sha384sum` of the reviewed file.
    pub sha384: String,
}

/// The host's hearing of what the block does. The block waits for it, so a host that writes facts bounds its own time; a failure of
/// the hook is the host's to count and never fails a call.
pub trait Events: Send + Sync + 'static {
    /// Hears one event.
    fn emit(&self, event: Event) -> BoxFuture<'_, ()>;
}

/// The function that names the caller of a call from its context: the socket guard's peer, a header an in-process host sets, a Lambda
/// role. None refuses the call.
pub type Identify = Arc<dyn Fn(&RequestContext) -> Option<String> + Send + Sync>;
