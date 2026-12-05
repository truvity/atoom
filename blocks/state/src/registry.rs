//! The registry of kinds (record 0028, "The registry of kinds"): each consumer declares its kinds as data (a [`Declaration`]), and the
//! host merges every declaration at the start. A name or a segment declared twice refuses the start and names both declarations. The
//! registry is fixed for the life of the instance.
//!
//! What the registry holds is what the block itself needs: the kind's name and segment, its storage class, its scope, its treatment, its
//! TTL, its index names, whether it may be watched or is self-scoped, and for a config kind the form of its payload and, optionally, the
//! Protobuf message of its items with the message's protovalidate rules (record 0032). A counter kind (record 0041) is kept in the temp
//! store when it has a TTL and in the durable store when it has none ([`Kind::store_class`]); it is never watchable, declares no index
//! and is not sealed. A temp kind that declares `lease_hold` is a lease kind (record 0042): its version only grows, and the block keeps
//! the highest one for that long after the lease ends. Who may read or write a kind is each host's rules hook ([`crate::hooks::Rules`]), not the registry.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use buffa_types::google::protobuf::Duration as PbDuration;
use prost_protovalidate::Validator;
use prost_reflect::{DescriptorPool, DynamicMessage, MessageDescriptor};

use crate::address::valid_part;
use crate::atoom::state::v1alpha1::{
    Class, Declaration, DescribeResponse, DescribedKind, KindDeclaration, PayloadForm, Scope,
    Treatment,
};

/// One kind of the registry, checked.
#[derive(Clone, Debug, PartialEq)]
pub struct Kind {
    /// PascalCase: `SessionChain`.
    pub name: String,
    /// kebab-case, the kind's part of an address: `session-chain`.
    pub segment: String,
    /// The storage class.
    pub class: Class,
    /// Whether an address of the kind names a tenant: never (scope), always (tenant) or either.
    pub scope: Scope,
    /// How the value is kept.
    pub treatment: Treatment,
    /// The lifetime of an item written with no TTL; zero for none.
    pub ttl_default: Duration,
    /// The longest lifetime a writer may ask for; zero means the default is the maximum.
    pub ttl_max: Duration,
    /// How long the block keeps the highest version of a lease after it ends (record 0042); zero for a kind that is not a lease kind.
    pub lease_hold: Duration,
    /// The names of the declared indexes.
    pub indexes: Vec<String>,
    /// Whether the kind may be watched: its writes go to the store's change log.
    pub watchable: bool,
    /// Whether the ids of the kind start with the name of an owner. The rules hook checks whose.
    pub self_scoped: bool,
    /// A config kind: the form of its payload.
    pub payload: PayloadForm,
    /// An items config kind that declares the Protobuf message of its items (record 0032): the message and its rules.
    pub(crate) typed: Option<Typed>,
    /// The name of the declaration that declared it.
    pub declared_by: String,
    /// The kind as it was declared, for `Describe`.
    declared: KindDeclaration,
}

impl Kind {
    /// The kind as it was declared.
    #[must_use]
    pub fn declaration(&self) -> &KindDeclaration {
        &self.declared
    }

    /// The storage class whose binding holds the kind's items: a counter kind's is the temp class when it declares a TTL and the
    /// durable class when it declares none (record 0041); every other kind's is its own class.
    #[must_use]
    pub fn store_class(&self) -> Class {
        match self.class {
            Class::CLASS_COUNTER if self.ttl_default.is_zero() && self.ttl_max.is_zero() => {
                Class::CLASS_DURABLE
            }
            Class::CLASS_COUNTER => Class::CLASS_TEMP,
            c => c,
        }
    }

    /// Whether the kind is a lease kind (record 0042): a temp kind that declares `lease_hold`, whose version only grows.
    #[must_use]
    pub fn is_lease(&self) -> bool {
        !self.lease_hold.is_zero()
    }

    /// The full name of the Protobuf message of a config kind's items, when it declares one (record 0032).
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.typed.as_ref().map(|t| t.descriptor.full_name())
    }
}

/// The message of a typed config kind, from its declared descriptor set, and the validator of the message's protovalidate rules.
#[derive(Clone)]
pub(crate) struct Typed {
    pub(crate) descriptor: MessageDescriptor,
    pub(crate) validator: Arc<Validator>,
}

impl fmt::Debug for Typed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Typed")
            .field("message", &self.descriptor.full_name())
            .finish_non_exhaustive()
    }
}

impl PartialEq for Typed {
    fn eq(&self, other: &Self) -> bool {
        self.descriptor == other.descriptor
    }
}

/// The message of a typed config kind: the descriptor set decodes, holds the message, and the message's rules compile.
fn typed_of(k: &KindDeclaration) -> Result<Typed, &'static str> {
    let pool = DescriptorPool::decode(k.message_descriptors.as_slice()).map_err(
        |_| "message_descriptors is not a FileDescriptorSet that holds every file it imports",
    )?;
    let descriptor = pool
        .get_message_by_name(&k.message)
        .ok_or("message names no message of message_descriptors")?;
    // One validator per kind: its cache is keyed by the message's name, and two declarations may use one name in two pools.
    let validator = Validator::new();
    // The rules are compiled when a message is first validated: an empty message compiles them all, and a rule that cannot be compiled
    // (or a CEL expression that does not parse) refuses the declaration here rather than every document later. A violation of a rule
    // by the empty message is not a fault of the declaration.
    if let Err(prost_protovalidate::Error::Compilation(_)) =
        validator.validate(&DynamicMessage::new(descriptor.clone()))
    {
        return Err("a protovalidate rule of the message does not compile");
    }
    Ok(Typed {
        descriptor,
        validator: Arc::new(validator),
    })
}

/// Why a declaration, or the merge of several, is refused. It names the declaration, the kind when there is one, and the rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclarationError {
    /// The declaration at fault (for a collision, the later one).
    pub declaration: String,
    /// The kind at fault, when the problem is a kind's.
    pub kind: Option<String>,
    /// What is wrong, in words.
    pub problem: String,
}

impl fmt::Display for DeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            Some(k) => write!(
                f,
                "declaration {:?}, kind {k:?}: {}",
                self.declaration, self.problem
            ),
            None => write!(f, "declaration {:?}: {}", self.declaration, self.problem),
        }
    }
}

impl std::error::Error for DeclarationError {}

/// The registry in force: the kinds of every declaration the host merged.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    kinds: Vec<Kind>,
    by_segment: HashMap<String, usize>,
}

/// A PascalCase name: a capital letter, then letters and digits.
fn pascal(s: &str) -> bool {
    let mut b = s.bytes();
    b.next().is_some_and(|c| c.is_ascii_uppercase()) && b.all(|c| c.is_ascii_alphanumeric())
}

/// A kebab-case segment: lower-case words of letters and digits joined by single hyphens, starting with a letter, and a part of an
/// address.
fn kebab(s: &str) -> bool {
    valid_part(s)
        && s.bytes().next().is_some_and(|c| c.is_ascii_lowercase())
        && s.split('-')
            .all(|w| !w.is_empty() && w.bytes().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9')))
}

/// A protobuf duration as a `Duration`, or None when it is negative or malformed.
pub(crate) fn duration_of(d: &PbDuration) -> Option<Duration> {
    let secs = u64::try_from(d.seconds).ok()?;
    let nanos = u32::try_from(d.nanos).ok().filter(|n| *n < 1_000_000_000)?;
    Some(Duration::new(secs, nanos))
}

fn check_kind(declared_by: &str, k: &KindDeclaration) -> Result<Kind, DeclarationError> {
    let bad = |problem: &str| DeclarationError {
        declaration: declared_by.to_owned(),
        kind: Some(k.name.clone()),
        problem: problem.to_owned(),
    };
    if !pascal(&k.name) {
        return Err(bad("the name is not PascalCase"));
    }
    if !kebab(&k.segment) {
        return Err(bad("the segment is not kebab-case"));
    }
    let class = match k.class.as_known() {
        Some(c) if c != Class::CLASS_UNSPECIFIED => c,
        _ => {
            return Err(bad(
                "the class is not one of config, secret, durable, temp or counter",
            ));
        }
    };
    let scope = match k.scope.as_known() {
        Some(s) if s != Scope::SCOPE_UNSPECIFIED => s,
        _ => return Err(bad("the scope is not one of scope, tenant or either")),
    };
    let treatment = match k.treatment.as_known() {
        Some(t) if t != Treatment::TREATMENT_UNSPECIFIED => t,
        _ => return Err(bad("the treatment is not one of plain, hashed or sealed")),
    };
    let ttl = |d: Option<&PbDuration>, what: &str| match d {
        None => Ok(Duration::ZERO),
        Some(d) => duration_of(d).ok_or_else(|| bad(&format!("{what} is not a duration"))),
    };
    let ttl_default = ttl(k.ttl_default.as_option(), "ttl_default")?;
    let ttl_max = ttl(k.ttl_max.as_option(), "ttl_max")?;
    let items = matches!(
        class,
        Class::CLASS_DURABLE | Class::CLASS_TEMP | Class::CLASS_COUNTER
    );
    if !items && (!ttl_default.is_zero() || !ttl_max.is_zero()) {
        return Err(bad("only a durable, temp or counter kind has a TTL"));
    }
    if class == Class::CLASS_TEMP && ttl_default.is_zero() && ttl_max.is_zero() {
        return Err(bad("a temp kind declares a TTL"));
    }
    if !ttl_max.is_zero() && ttl_default > ttl_max {
        return Err(bad("ttl_default is longer than ttl_max"));
    }
    // The lease form (record 0042): a temp kind that declares how long the block keeps a lease's highest version after it ends.
    let lease_hold = match k.lease_hold.as_option() {
        None => Duration::ZERO,
        Some(d) => {
            let hold = duration_of(d).ok_or_else(|| bad("lease_hold is not a duration"))?;
            let longest = if ttl_max.is_zero() {
                ttl_default
            } else {
                ttl_max
            };
            if class != Class::CLASS_TEMP {
                return Err(bad("only a temp kind is a lease kind (lease_hold)"));
            }
            if hold.is_zero() || hold < longest {
                return Err(bad(
                    "lease_hold is shorter than the longest TTL of the kind (ttl_max, or ttl_default when ttl_max is unset)",
                ));
            }
            if !k.indexes.is_empty() {
                return Err(bad("a lease kind declares no index"));
            }
            hold
        }
    };
    for (i, ix) in k.indexes.iter().enumerate() {
        if !valid_part(ix) {
            return Err(bad(&format!("index {i} is not a part of an address")));
        }
        if k.indexes[..i].contains(ix) {
            return Err(bad(&format!("index {ix:?} is declared twice")));
        }
    }
    let payload = k.payload.as_known();
    let payload = match (class, payload) {
        (Class::CLASS_CONFIG, Some(p)) if p != PayloadForm::PAYLOAD_FORM_UNSPECIFIED => p,
        (Class::CLASS_CONFIG, _) => {
            return Err(bad(
                "a config kind declares its payload form, items or opaque",
            ));
        }
        (_, Some(PayloadForm::PAYLOAD_FORM_UNSPECIFIED)) => PayloadForm::PAYLOAD_FORM_UNSPECIFIED,
        _ => return Err(bad("only a config kind declares a payload form")),
    };
    #[allow(deprecated)] // the retired field is read only to refuse it
    let schema = &k.schema;
    if !schema.is_empty() {
        return Err(bad(
            "schema is retired: a config kind declares its message (record 0032)",
        ));
    }
    let read_only = matches!(class, Class::CLASS_CONFIG | Class::CLASS_SECRET);
    if read_only && scope != Scope::SCOPE_SCOPE {
        return Err(bad("a config or secret kind has the scope scope"));
    }
    if read_only && !k.indexes.is_empty() {
        return Err(bad("only a durable or temp kind declares indexes"));
    }
    if class == Class::CLASS_SECRET && (k.watchable || k.self_scoped) {
        return Err(bad("a secret kind is neither watchable nor self-scoped"));
    }
    // A counter changes through Count, which writes no change-log row, and its items have no value to index or to seal (record 0041).
    if class == Class::CLASS_COUNTER {
        if k.watchable {
            return Err(bad("a counter kind is not watchable"));
        }
        if !k.indexes.is_empty() {
            return Err(bad("a counter kind declares no index"));
        }
        if treatment == Treatment::TREATMENT_SEALED {
            return Err(bad("a counter kind has no value to seal"));
        }
    }
    let typed = match (k.message.is_empty(), k.message_descriptors.is_empty()) {
        (true, true) => None,
        (false, false) if payload == PayloadForm::PAYLOAD_FORM_ITEMS => {
            Some(typed_of(k).map_err(bad)?)
        }
        (false, false) => return Err(bad("only an items config kind declares a message")),
        _ => {
            return Err(bad(
                "message and message_descriptors are declared together, or neither",
            ));
        }
    };
    Ok(Kind {
        name: k.name.clone(),
        segment: k.segment.clone(),
        class,
        scope,
        treatment,
        ttl_default,
        ttl_max,
        lease_hold,
        indexes: k.indexes.clone(),
        watchable: k.watchable,
        self_scoped: k.self_scoped,
        payload,
        typed,
        declared_by: declared_by.to_owned(),
        declared: k.clone(),
    })
}

impl Registry {
    /// Checks every declaration and merges them, in order.
    ///
    /// # Errors
    ///
    /// A declaration with no name, a name given twice, a kind that is not well formed, and a kind name or segment that two declarations
    /// (or one, twice) declare.
    pub fn merge(declarations: &[Declaration]) -> Result<Self, DeclarationError> {
        let mut r = Registry::default();
        let mut names: HashMap<String, String> = HashMap::new();
        let mut seen_decl: Vec<&str> = Vec::new();
        for d in declarations {
            if !valid_part(&d.name) {
                return Err(DeclarationError {
                    declaration: d.name.clone(),
                    kind: None,
                    problem: "the name of a declaration is a part of an address".to_owned(),
                });
            }
            if seen_decl.contains(&d.name.as_str()) {
                return Err(DeclarationError {
                    declaration: d.name.clone(),
                    kind: None,
                    problem: "two declarations have this name".to_owned(),
                });
            }
            seen_decl.push(&d.name);
            for k in &d.kinds {
                let kind = check_kind(&d.name, k)?;
                let collide = |first: &str, what: &str| DeclarationError {
                    declaration: d.name.clone(),
                    kind: Some(kind.name.clone()),
                    problem: format!(
                        "the {what} is declared twice: by {first:?} and by {:?}",
                        d.name
                    ),
                };
                if let Some(first) = names.get(&kind.name) {
                    return Err(collide(first, "name"));
                }
                if let Some(&i) = r.by_segment.get(&kind.segment) {
                    return Err(collide(&r.kinds[i].declared_by, "segment"));
                }
                names.insert(kind.name.clone(), d.name.clone());
                r.by_segment.insert(kind.segment.clone(), r.kinds.len());
                r.kinds.push(kind);
            }
        }
        Ok(r)
    }

    /// The kind of a segment.
    #[must_use]
    pub fn by_segment(&self, segment: &str) -> Option<&Kind> {
        self.by_segment.get(segment).map(|&i| &self.kinds[i])
    }

    /// Every kind, in the order of the declarations and of their kinds.
    #[must_use]
    pub fn kinds(&self) -> &[Kind] {
        &self.kinds
    }

    /// The answer of `Describe`.
    #[must_use]
    pub fn describe(&self) -> DescribeResponse {
        DescribeResponse {
            kinds: self
                .kinds
                .iter()
                .map(|k| DescribedKind {
                    kind: k.declared.clone().into(),
                    declared_by: k.declared_by.clone(),
                    ..DescribedKind::default()
                })
                .collect(),
            ..DescribeResponse::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(name: &str, segment: &str, class: Class) -> KindDeclaration {
        let mut k = KindDeclaration {
            name: name.into(),
            segment: segment.into(),
            class: class.into(),
            scope: Scope::SCOPE_TENANT.into(),
            treatment: Treatment::TREATMENT_PLAIN.into(),
            ..KindDeclaration::default()
        };
        if class == Class::CLASS_TEMP {
            k.ttl_default = PbDuration {
                seconds: 60,
                ..PbDuration::default()
            }
            .into();
        }
        if class == Class::CLASS_CONFIG {
            k.payload = PayloadForm::PAYLOAD_FORM_ITEMS.into();
        }
        if matches!(class, Class::CLASS_CONFIG | Class::CLASS_SECRET) {
            k.scope = Scope::SCOPE_SCOPE.into();
        }
        k
    }

    /// A change that makes a well-formed kind ill-formed.
    type Change = Box<dyn Fn(&mut KindDeclaration)>;

    fn decl(name: &str, kinds: Vec<KindDeclaration>) -> Declaration {
        Declaration {
            name: name.into(),
            kinds,
            ..Declaration::default()
        }
    }

    #[test]
    fn declarations_merge_in_order_and_keep_who_declared() {
        let r = Registry::merge(&[
            decl("one", vec![kind("Person", "person", Class::CLASS_DURABLE)]),
            decl(
                "two",
                vec![
                    kind("AuditLog", "audit-log", Class::CLASS_CONFIG),
                    kind("Lease", "lease", Class::CLASS_TEMP),
                ],
            ),
        ])
        .expect("merge");
        let names: Vec<_> = r.kinds().iter().map(|k| k.name.as_str()).collect();
        assert_eq!(names, ["Person", "AuditLog", "Lease"]);
        assert_eq!(
            r.by_segment("audit-log").map(|k| k.declared_by.as_str()),
            Some("two")
        );
        assert!(r.by_segment("nothing").is_none());
        let d = r.describe();
        assert_eq!(d.kinds.len(), 3);
        assert_eq!(d.kinds[0].declared_by, "one");
        assert_eq!(
            d.kinds[0].kind.as_option().map(|k| k.segment.as_str()),
            Some("person")
        );
    }

    #[test]
    fn each_scope_is_declared_and_described() {
        for scope in [Scope::SCOPE_SCOPE, Scope::SCOPE_TENANT, Scope::SCOPE_EITHER] {
            let mut k = kind("Wrap", "wrap", Class::CLASS_DURABLE);
            k.scope = scope.into();
            let r = Registry::merge(&[decl("one", vec![k])]).expect("merge");
            assert_eq!(r.by_segment("wrap").map(|k| k.scope), Some(scope));
            let d = r.describe();
            assert_eq!(
                d.kinds[0].kind.as_option().map(|k| k.scope),
                Some(scope.into()),
                "{scope:?} is described"
            );
        }
    }

    #[test]
    fn a_name_or_segment_declared_twice_names_both_declarations() {
        let e = Registry::merge(&[
            decl("one", vec![kind("Person", "person", Class::CLASS_DURABLE)]),
            decl("two", vec![kind("Person", "human", Class::CLASS_DURABLE)]),
        ])
        .expect_err("a name twice");
        assert!(
            e.problem.contains("\"one\"") && e.problem.contains("\"two\""),
            "{e}"
        );
        let e = Registry::merge(&[
            decl("one", vec![kind("Person", "person", Class::CLASS_DURABLE)]),
            decl("two", vec![kind("Human", "person", Class::CLASS_DURABLE)]),
        ])
        .expect_err("a segment twice");
        assert!(
            e.problem.contains("segment") && e.problem.contains("\"one\""),
            "{e}"
        );
        let e = Registry::merge(&[decl(
            "one",
            vec![
                kind("Person", "person", Class::CLASS_DURABLE),
                kind("Person", "person-2", Class::CLASS_DURABLE),
            ],
        )])
        .expect_err("twice in one declaration");
        assert_eq!(e.declaration, "one");
        let e =
            Registry::merge(&[decl("one", vec![]), decl("one", vec![])]).expect_err("two names");
        assert!(e.problem.contains("two declarations"), "{e}");
        assert!(Registry::merge(&[decl("", vec![])]).is_err());
    }

    #[test]
    fn a_kind_that_is_not_well_formed_is_refused() {
        let base = kind("Person", "person", Class::CLASS_DURABLE);
        let cases: Vec<(&str, Change)> = vec![
            ("lower-case name", Box::new(|k| k.name = "person".into())),
            ("name with a dash", Box::new(|k| k.name = "Per-son".into())),
            (
                "segment with a capital",
                Box::new(|k| k.segment = "Person".into()),
            ),
            (
                "segment with a double dash",
                Box::new(|k| k.segment = "per--son".into()),
            ),
            (
                "segment with a dot",
                Box::new(|k| k.segment = "per.son".into()),
            ),
            (
                "no class",
                Box::new(|k| k.class = Class::CLASS_UNSPECIFIED.into()),
            ),
            (
                "no scope",
                Box::new(|k| k.scope = Scope::SCOPE_UNSPECIFIED.into()),
            ),
            (
                "a scope this build does not know",
                Box::new(|k| k.scope = 4.into()),
            ),
            (
                "no treatment",
                Box::new(|k| k.treatment = Treatment::TREATMENT_UNSPECIFIED.into()),
            ),
            (
                "bad index",
                Box::new(|k| k.indexes = vec!["By Owner".into()]),
            ),
            (
                "index twice",
                Box::new(|k| k.indexes = vec!["a".into(), "a".into()]),
            ),
            (
                "payload on a durable kind",
                Box::new(|k| k.payload = PayloadForm::PAYLOAD_FORM_ITEMS.into()),
            ),
            (
                "schema on a durable kind",
                #[allow(deprecated)]
                Box::new(|k| k.schema = "{}".into()),
            ),
            (
                "a message on a durable kind",
                Box::new(|k| {
                    k.message = "x.Y".into();
                    k.message_descriptors = vec![0];
                }),
            ),
            (
                "negative ttl",
                Box::new(|k| {
                    k.ttl_max = PbDuration {
                        seconds: -1,
                        ..PbDuration::default()
                    }
                    .into();
                }),
            ),
            (
                "default above the maximum",
                Box::new(|k| {
                    k.ttl_default = PbDuration {
                        seconds: 10,
                        ..PbDuration::default()
                    }
                    .into();
                    k.ttl_max = PbDuration {
                        seconds: 5,
                        ..PbDuration::default()
                    }
                    .into();
                }),
            ),
        ];
        for (what, change) in cases {
            let mut k = base.clone();
            change(&mut k);
            assert!(
                Registry::merge(&[decl("one", vec![k])]).is_err(),
                "{what} was accepted"
            );
        }
        let mut temp = kind("Lease", "lease", Class::CLASS_TEMP);
        temp.ttl_default = None.into();
        assert!(
            Registry::merge(&[decl("one", vec![temp])]).is_err(),
            "a temp kind with no TTL"
        );
        let mut config = kind("Plan", "plan", Class::CLASS_CONFIG);
        config.payload = PayloadForm::PAYLOAD_FORM_UNSPECIFIED.into();
        assert!(
            Registry::merge(&[decl("one", vec![config])]).is_err(),
            "a config kind with no payload form"
        );
        let mut config = kind("Plan", "plan", Class::CLASS_CONFIG);
        config.ttl_max = PbDuration {
            seconds: 5,
            ..PbDuration::default()
        }
        .into();
        assert!(
            Registry::merge(&[decl("one", vec![config])]).is_err(),
            "a config kind with a TTL"
        );
        assert!(Registry::merge(&[decl("one", vec![base])]).is_ok());
    }

    #[test]
    fn a_counter_kind_is_kept_by_its_ttl_and_is_never_watched_indexed_or_sealed() {
        let durable = kind("Total", "total", Class::CLASS_COUNTER);
        let mut temp = kind("Hits", "hits", Class::CLASS_COUNTER);
        temp.ttl_default = PbDuration {
            seconds: 60,
            ..PbDuration::default()
        }
        .into();
        let mut max_only = kind("Burst", "burst", Class::CLASS_COUNTER);
        max_only.ttl_max = PbDuration {
            seconds: 60,
            ..PbDuration::default()
        }
        .into();
        let r =
            Registry::merge(&[decl("one", vec![durable.clone(), temp, max_only])]).expect("merge");
        let class = |s: &str| r.by_segment(s).map(Kind::store_class);
        assert_eq!(class("total"), Some(Class::CLASS_DURABLE));
        assert_eq!(class("hits"), Some(Class::CLASS_TEMP));
        assert_eq!(class("burst"), Some(Class::CLASS_TEMP));
        assert_eq!(
            r.by_segment("total").map(|k| k.class),
            Some(Class::CLASS_COUNTER)
        );
        let cases: Vec<(&str, Change)> = vec![
            ("a watchable counter", Box::new(|k| k.watchable = true)),
            (
                "a counter with an index",
                Box::new(|k| k.indexes = vec!["by-owner".into()]),
            ),
            (
                "a sealed counter",
                Box::new(|k| k.treatment = Treatment::TREATMENT_SEALED.into()),
            ),
            (
                "a counter with a payload form",
                Box::new(|k| k.payload = PayloadForm::PAYLOAD_FORM_ITEMS.into()),
            ),
        ];
        for (what, change) in cases {
            let mut k = durable.clone();
            change(&mut k);
            assert!(
                Registry::merge(&[decl("one", vec![k])]).is_err(),
                "{what} was accepted"
            );
        }
        let mut hashed = durable;
        hashed.treatment = Treatment::TREATMENT_HASHED.into();
        hashed.self_scoped = true;
        hashed.scope = Scope::SCOPE_EITHER.into();
        assert!(Registry::merge(&[decl("one", vec![hashed])]).is_ok());
    }

    #[test]
    fn a_lease_kind_declares_a_hold_that_is_at_least_its_longest_ttl() {
        fn secs(seconds: i64) -> PbDuration {
            PbDuration {
                seconds,
                ..PbDuration::default()
            }
        }
        let mut lease = kind("Lease", "lease", Class::CLASS_TEMP);
        lease.ttl_default = secs(30).into();
        lease.ttl_max = secs(300).into();
        lease.lease_hold = secs(300).into();
        let r = Registry::merge(&[decl("one", vec![lease.clone()])])
            .expect("a hold as long as ttl_max");
        let kind = r.by_segment("lease").expect("the kind");
        assert!(kind.is_lease());
        assert_eq!(kind.lease_hold, Duration::from_secs(300));
        // A kind with no hold is no lease kind.
        let plain = kind_decl_plain();
        let r = Registry::merge(&[decl("one", vec![plain])]).expect("a temp kind");
        assert!(!r.by_segment("ticket").expect("the kind").is_lease());
        let cases: Vec<(&str, Change)> = vec![
            (
                "a hold shorter than ttl_max",
                Box::new(|k| k.lease_hold = secs(299).into()),
            ),
            (
                "a hold of zero",
                Box::new(|k| k.lease_hold = secs(0).into()),
            ),
            (
                "a negative hold",
                Box::new(|k| k.lease_hold = secs(-1).into()),
            ),
            (
                "a lease kind with an index",
                Box::new(|k| k.indexes = vec!["by-holder".into()]),
            ),
            (
                "a durable kind with a hold",
                Box::new(|k| k.class = Class::CLASS_DURABLE.into()),
            ),
            (
                "a counter kind with a hold",
                Box::new(|k| k.class = Class::CLASS_COUNTER.into()),
            ),
            (
                "a config kind with a hold",
                Box::new(|k| {
                    k.class = Class::CLASS_CONFIG.into();
                    k.scope = Scope::SCOPE_SCOPE.into();
                    k.payload = PayloadForm::PAYLOAD_FORM_ITEMS.into();
                }),
            ),
        ];
        for (what, change) in cases {
            let mut k = lease.clone();
            change(&mut k);
            let e = Registry::merge(&[decl("one", vec![k])]).expect_err(what);
            assert!(
                e.problem.contains("lease") || e.problem.contains("TTL"),
                "{what}: {e}"
            );
        }
        // With no ttl_max, the default is the longest TTL.
        let mut default_only = lease.clone();
        default_only.ttl_max = None.into();
        default_only.lease_hold = secs(29).into();
        assert!(Registry::merge(&[decl("one", vec![default_only.clone()])]).is_err());
        default_only.lease_hold = secs(30).into();
        assert!(Registry::merge(&[decl("one", vec![default_only])]).is_ok());
    }

    fn kind_decl_plain() -> KindDeclaration {
        kind("Ticket", "ticket", Class::CLASS_TEMP)
    }

    /// The descriptor set of the kit's typed config kind (`blocks/state/testdata/kit`).
    const KIT_SET: &[u8] = include_bytes!("../testdata/kit/kit.binpb");

    #[test]
    fn a_config_or_secret_kind_that_is_not_well_formed_is_refused() {
        let config = kind("Plan", "plan", Class::CLASS_CONFIG);
        let secret = kind("Token", "token", Class::CLASS_SECRET);
        let cases: Vec<(&str, &KindDeclaration, Change)> = vec![
            (
                "a config kind of a tenant",
                &config,
                Box::new(|k| k.scope = Scope::SCOPE_TENANT.into()),
            ),
            (
                "a secret kind of either scope",
                &secret,
                Box::new(|k| k.scope = Scope::SCOPE_EITHER.into()),
            ),
            (
                "a config kind with an index",
                &config,
                Box::new(|k| k.indexes = vec!["by-owner".into()]),
            ),
            (
                "a watchable secret",
                &secret,
                Box::new(|k| k.watchable = true),
            ),
            (
                "a self-scoped secret",
                &secret,
                Box::new(|k| k.self_scoped = true),
            ),
            (
                "a JSON Schema",
                &config,
                #[allow(deprecated)]
                Box::new(|k| k.schema = "{}".into()),
            ),
            (
                "a message with no descriptors",
                &config,
                Box::new(|k| k.message = "atoom.statekit.v1.Rate".into()),
            ),
            (
                "descriptors with no message",
                &config,
                Box::new(|k| k.message_descriptors = KIT_SET.to_vec()),
            ),
            (
                "descriptors that are not a set",
                &config,
                Box::new(|k| {
                    k.message = "atoom.statekit.v1.Rate".into();
                    k.message_descriptors = b"not a set".to_vec();
                }),
            ),
            (
                "a message the set does not hold",
                &config,
                Box::new(|k| {
                    k.message = "atoom.statekit.v1.Nothing".into();
                    k.message_descriptors = KIT_SET.to_vec();
                }),
            ),
            (
                "a message on an opaque kind",
                &config,
                Box::new(|k| {
                    k.payload = PayloadForm::PAYLOAD_FORM_OPAQUE.into();
                    k.message = "atoom.statekit.v1.Rate".into();
                    k.message_descriptors = KIT_SET.to_vec();
                }),
            ),
            (
                "a rule that does not compile",
                &config,
                Box::new(|k| {
                    k.message = "atoom.statekit.v1.Broken".into();
                    k.message_descriptors = KIT_SET.to_vec();
                }),
            ),
        ];
        for (what, base, change) in cases {
            let mut k = base.clone();
            change(&mut k);
            assert!(
                Registry::merge(&[decl("one", vec![k])]).is_err(),
                "{what} was accepted"
            );
        }
        let mut typed = config.clone();
        typed.message = "atoom.statekit.v1.Rate".into();
        typed.message_descriptors = KIT_SET.to_vec();
        let r = Registry::merge(&[decl("one", vec![typed, secret.clone()])]).expect("merge");
        assert_eq!(
            r.by_segment("plan").and_then(Kind::message),
            Some("atoom.statekit.v1.Rate")
        );
        assert_eq!(r.by_segment("token").and_then(Kind::message), None);
    }
}
