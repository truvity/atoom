//! The files of the thin main `block-state` (record 0028, "The Rust crate and the Go client"; docs/state-block.md, "The thin main"): a
//! host that is not Rust reaches the block through it, and gives it as files what a Rust host gives in code.
//!
//! - [`parse_declaration`]: a [`Declaration`] in the Protobuf JSON mapping, as a product ships it with its release. A key the
//!   message does not have is refused, so that a misspelt field is never read as its default.
//! - [`RulesFile`]: the callers, each a name for a uid that the socket guard reports, and the rules, each a caller, a kind and the
//!   verbs it allows, optionally narrowed to the caller's own ids (record 0031). It is the rules hook of the thin main
//!   ([`RulesFile::rules`]) and its identification of a caller ([`RulesFile::caller`]); there is no default allow.
//! - [`LogEvents`]: the events hook of the thin main, which writes each event to its log.
//!
//! An error names the file's part at fault and the rule, never a value of the file.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use futures::future::BoxFuture;
use serde::Deserialize;

use crate::address::valid_part;
use crate::atoom::state::v1alpha1::{Class, Declaration};
use crate::hooks::{Allow, Call, Event, Events, Refusal, Rules, Verb};
use crate::registry::Registry;

/// The rule a refusal of the thin main's rules names: no rule of the file allows the call.
pub const RULE: &str = "rules_file";

/// A file that is refused: what is at fault and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileError(String);

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FileError {}

fn fail<T>(what: impl Into<String>) -> Result<T, FileError> {
    Err(FileError(what.into()))
}

fn not_json(e: &serde_json::Error) -> FileError {
    FileError(format!(
        "not the JSON this file holds (line {}, column {})",
        e.line(),
        e.column()
    ))
}

/// The keys of a `Declaration` and of a `KindDeclaration` in the Protobuf JSON mapping: the JSON name and the field's own name.
const DECLARATION_KEYS: &[&str] = &["name", "kinds"];
const KIND_KEYS: &[&str] = &[
    "name",
    "segment",
    "class",
    "scope",
    "treatment",
    "ttlDefault",
    "ttl_default",
    "ttlMax",
    "ttl_max",
    "indexes",
    "watchable",
    "selfScoped",
    "self_scoped",
    "payload",
    "schema",
    "messageDescriptors",
    "message_descriptors",
    "message",
    "leaseHold",
    "lease_hold",
];

fn known_keys(v: &serde_json::Value, keys: &[&str], at: &str) -> Result<(), FileError> {
    let Some(m) = v.as_object() else {
        return fail(format!("{at}: not a JSON object"));
    };
    match m.keys().find(|k| !keys.contains(&k.as_str())) {
        Some(_) => fail(format!("{at}: a key the message does not have")),
        None => Ok(()),
    }
}

/// Reads a declaration of kinds from its Protobuf JSON form (`{"name": "audit", "kinds": [{"name": "AuditLog", "segment":
/// "audit-log", "class": "CLASS_CONFIG", ...}]}`; a duration is `"3600s"`, bytes are base64). The registry checks the kinds when the
/// block starts.
///
/// # Errors
///
/// A file that is not the JSON of a declaration, or that holds a key the message does not have.
pub fn parse_declaration(text: &[u8]) -> Result<Declaration, FileError> {
    let v: serde_json::Value = serde_json::from_slice(text).map_err(|e| not_json(&e))?;
    known_keys(&v, DECLARATION_KEYS, "the declaration")?;
    if let Some(kinds) = v.get("kinds") {
        let Some(kinds) = kinds.as_array() else {
            return fail("kinds: not a JSON array");
        };
        for (i, k) in kinds.iter().enumerate() {
            known_keys(k, KIND_KEYS, &format!("kinds[{i}]"))?;
        }
    }
    serde_json::from_value(v).map_err(|_| FileError("a field of the wrong type or value".into()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesText {
    callers: Vec<CallerEntry>,
    rules: Vec<RuleEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallerEntry {
    name: String,
    uid: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleEntry {
    caller: String,
    #[serde(default)]
    kind: Option<String>,
    verbs: Vec<String>,
    #[serde(default)]
    own_ids: bool,
}

fn verb_of(word: &str) -> Option<Verb> {
    Some(match word {
        "get" => Verb::Get,
        "list" => Verb::List,
        "create" => Verb::Create,
        "update" => Verb::Update,
        "delete" => Verb::Delete,
        "apply" => Verb::Apply,
        "watch" => Verb::Watch,
        "describe" => Verb::Describe,
        "count" => Verb::Count,
        _ => return None,
    })
}

/// The rules of the thin main, read from its rules file: who the callers are, and what each may do.
///
/// ```json
/// {
///   "callers": [{"name": "audit-writer", "uid": 1001}, {"name": "reader", "uid": 1002}],
///   "rules": [
///     {"caller": "audit-writer", "kind": "AuditLog", "verbs": ["get", "list", "watch"]},
///     {"caller": "reader", "kind": "Tunables", "verbs": ["get"], "own_ids": true},
///     {"caller": "reader", "verbs": ["describe"]}
///   ]
/// }
/// ```
///
/// - A caller is a name, a part of an address (its own ids are those under `<name>/`), for the uid the socket guard reports. A name
///   and a uid are each given once. A call from a uid the file does not name is refused (`permission_denied`, reason `rule`), even
///   when the guard admitted it.
/// - A rule names a caller of the file, a kind by its name (`AuditLog`) and the verbs it allows: `get`,
///   `list`, `watch`, `create`, `update`, `delete`, `apply`, `count`; `describe` is a rule with no kind. `own_ids` narrows the rule to
///   the caller's own ids ([`Allow::OwnIds`], record 0031). On a self-scoped kind every rule is narrowed so for a call that names an id
///   (`get`, `create`, `update`, `delete`, `apply`, `count`), `own_ids` or not: the kind's ids start with an owner's name, and the file
///   checks whose. A caller, kind and verb is allowed by one rule at most. A counter kind takes
///   `get`, `list`, `delete` and `count`, and only a counter kind takes `count` (record 0041); [`RulesFile::check`] holds the file to
///   it.
/// - Everything else is refused, `permission_denied` with the rule [`RULE`]. The rules do not read a write's `authorization`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulesFile {
    callers: BTreeMap<u32, String>,
    allows: BTreeMap<(String, Option<String>, &'static str), Allow>,
}

impl RulesFile {
    /// Reads and checks a rules file. Whether its kinds are declared is [`RulesFile::check`].
    ///
    /// # Errors
    ///
    /// A file that is not that JSON, or breaks one of its rules.
    pub fn parse(text: &[u8]) -> Result<Self, FileError> {
        let f: RulesText = serde_json::from_slice(text).map_err(|e| not_json(&e))?;
        let mut callers = BTreeMap::new();
        let mut names = BTreeSet::new();
        for (i, c) in f.callers.into_iter().enumerate() {
            if !valid_part(&c.name) {
                return fail(format!("callers[{i}].name: not a part of an address"));
            }
            if !names.insert(c.name.clone()) {
                return fail(format!("callers[{i}].name: given twice"));
            }
            if callers.insert(c.uid, c.name).is_some() {
                return fail(format!("callers[{i}].uid: given twice"));
            }
        }
        let mut allows = BTreeMap::new();
        for (i, r) in f.rules.into_iter().enumerate() {
            if !names.contains(&r.caller) {
                return fail(format!("rules[{i}].caller: not a caller of the file"));
            }
            if r.kind.as_deref() == Some("") {
                return fail(format!("rules[{i}].kind: empty"));
            }
            if r.verbs.is_empty() {
                return fail(format!("rules[{i}].verbs: no verb"));
            }
            for (j, w) in r.verbs.iter().enumerate() {
                let Some(verb) = verb_of(w) else {
                    return fail(format!(
                        "rules[{i}].verbs[{j}]: not get, list, watch, create, update, delete, apply, count or describe"
                    ));
                };
                if (verb == Verb::Describe) != r.kind.is_none() {
                    return fail(format!(
                        "rules[{i}].verbs[{j}]: describe is a rule with no kind, and every other verb a rule with a kind"
                    ));
                }
                if verb == Verb::Describe && r.own_ids {
                    return fail(format!("rules[{i}].own_ids: describe names no id"));
                }
                let allow = if r.own_ids { Allow::OwnIds } else { Allow::Any };
                if allows
                    .insert((r.caller.clone(), r.kind.clone(), verb.as_str()), allow)
                    .is_some()
                {
                    return fail(format!(
                        "rules[{i}].verbs[{j}]: the caller, kind and verb is allowed by another rule"
                    ));
                }
            }
        }
        Ok(Self { callers, allows })
    }

    /// Checks the file against the registry in force: every kind a rule names is declared, `count` is a rule of a counter kind only,
    /// and a counter kind is allowed nothing but `get`, `list`, `delete` and `count` (record 0041).
    ///
    /// # Errors
    ///
    /// The first rule whose kind is not declared, or whose verb the kind does not take.
    pub fn check(&self, registry: &Registry) -> Result<(), FileError> {
        for (caller, kind, verb) in self.allows.keys() {
            let Some(kind) = kind else { continue };
            let Some(k) = registry.kinds().iter().find(|k| &k.name == kind) else {
                return fail(format!(
                    "the rule of {caller} to {verb} names a kind that is not declared"
                ));
            };
            let takes = if k.class == Class::CLASS_COUNTER {
                matches!(*verb, "get" | "list" | "delete" | "count")
            } else {
                *verb != "count"
            };
            if !takes {
                return fail(format!(
                    "the rule of {caller} to {verb} names a kind that does not take it: a counter kind takes get, list, delete and count, and only a counter kind count"
                ));
            }
        }
        Ok(())
    }

    /// The name of the caller of a uid, or None for a uid the file does not name.
    #[must_use]
    pub fn caller(&self, uid: u32) -> Option<&str> {
        self.callers.get(&uid).map(String::as_str)
    }

    /// The uids the file names, in order.
    pub fn uids(&self) -> impl Iterator<Item = u32> + '_ {
        self.callers.keys().copied()
    }

    /// What the file allows a caller to do: the allow of its rule, or None.
    #[must_use]
    pub fn allows(&self, caller: &str, kind: Option<&str>, verb: Verb) -> Option<Allow> {
        self.allows
            .get(&(caller.to_owned(), kind.map(str::to_owned), verb.as_str()))
            .copied()
    }

    /// The file as the block's rules hook.
    #[must_use]
    pub fn rules(self: &Arc<Self>) -> impl Rules {
        FileRules(self.clone())
    }
}

struct FileRules(Arc<RulesFile>);

impl Rules for FileRules {
    fn check<'a>(&'a self, call: Call<'a>) -> BoxFuture<'a, Result<Allow, Refusal>> {
        // A self-scoped kind's ids start with an owner's name, and the rules hook checks whose (record 0031): a call that names an id
        // of such a kind is allowed to the caller's own ids only, whatever the rule says. A listing and a watch name no id; the block
        // narrows them by the kind's flag.
        let self_scoped = call.id.is_some() && call.kind.is_some_and(|k| k.self_scoped);
        let r = self
            .0
            .allows(call.caller, call.kind.map(|k| k.name.as_str()), call.verb)
            .map(|allow| if self_scoped { Allow::OwnIds } else { allow })
            .ok_or_else(|| Refusal::denied(RULE));
        Box::pin(async move { r })
    }
}

/// The events hook of the thin main: each event is a line of its log (`tracing`, on stderr), the refusals at `info` and a refused reload
/// at `warn`. It names kinds, rules and digests, never a value.
#[derive(Clone, Copy, Debug, Default)]
pub struct LogEvents;

impl Events for LogEvents {
    fn emit(&self, event: Event) -> BoxFuture<'_, ()> {
        match event {
            Event::Started {
                scope,
                declarations,
                durable,
                temp,
            } => tracing::info!(
                scope,
                declarations = declarations.join(","),
                durable = durable.unwrap_or_default(),
                temp = temp.unwrap_or_default(),
                "the state block started"
            ),
            Event::Refused {
                caller,
                verb,
                kind,
                code,
                reason,
            } => tracing::info!(
                caller,
                verb = verb.map_or("", Verb::as_str),
                kind = kind.unwrap_or_default(),
                code = code.as_str(),
                reason,
                "refused"
            ),
            Event::Loaded { documents } => {
                for d in documents {
                    tracing::info!(
                        kind = d.kind,
                        seq = d.seq,
                        sha384 = d.sha384,
                        "config loaded"
                    );
                }
            }
            Event::ConfigRefused { kind, reason } => tracing::warn!(
                kind = kind.unwrap_or_default(),
                reason,
                "a reload of the config was refused; the config in force stays"
            ),
        }
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::atoom::state::v1alpha1::{Class, KindDeclaration, PayloadForm, Scope, Treatment};

    fn registry() -> Registry {
        Registry::merge(&[crate::conformance::declaration()]).expect("the kit's declaration")
    }

    #[test]
    fn a_declaration_round_trips_through_its_json() {
        let d = crate::conformance::declaration();
        let text = serde_json::to_vec(&d).unwrap();
        assert!(parse_declaration(&text).unwrap() == d);
    }

    #[test]
    fn every_field_of_a_kind_is_a_known_key() {
        // A kind with every field set: each key of its JSON form must be known, so that a new field of the message is not refused.
        let k = KindDeclaration {
            name: "Note".into(),
            segment: "note".into(),
            class: Class::CLASS_CONFIG.into(),
            scope: Scope::SCOPE_SCOPE.into(),
            treatment: Treatment::TREATMENT_PLAIN.into(),
            ttl_default: buffa_types::google::protobuf::Duration {
                seconds: 1,
                ..Default::default()
            }
            .into(),
            ttl_max: buffa_types::google::protobuf::Duration {
                seconds: 2,
                ..Default::default()
            }
            .into(),
            indexes: vec!["i".into()],
            watchable: true,
            self_scoped: true,
            payload: PayloadForm::PAYLOAD_FORM_ITEMS.into(),
            schema: "s".into(),
            message_descriptors: vec![1],
            message: "m".into(),
            lease_hold: buffa_types::google::protobuf::Duration {
                seconds: 3,
                ..Default::default()
            }
            .into(),
            ..KindDeclaration::default()
        };
        let v = serde_json::to_value(&k).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 15, "{keys:?}");
        for key in keys {
            assert!(KIND_KEYS.contains(&key.as_str()), "{key}");
        }
    }

    #[test]
    fn a_declaration_with_an_unknown_key_is_refused() {
        for text in [
            r#"{"name": "a", "kinds": [], "extra": 1}"#,
            r#"{"name": "a", "kinds": [{"name": "Note", "segment": "note", "selfScope": true}]}"#,
            r#"{"name": "a", "kinds": {}}"#,
            r#"{"name": "a", "kinds": [{"name": "Note", "class": "CLASS_NOPE"}]}"#,
            "[]",
            "not json",
        ] {
            assert!(parse_declaration(text.as_bytes()).is_err(), "{text}");
        }
        let d = parse_declaration(
            br#"{"name": "a", "kinds": [{"name": "Note", "segment": "note", "class": "CLASS_TEMP", "self_scoped": true, "ttlDefault": "60s"}]}"#,
        )
        .unwrap();
        assert!(d.kinds[0].self_scoped);
        assert_eq!(
            d.kinds[0].ttl_default.as_option().map(|t| t.seconds),
            Some(60)
        );
    }

    const RULES: &str = r#"{
        "callers": [{"name": "writer", "uid": 1001}, {"name": "reader", "uid": 1002}],
        "rules": [
            {"caller": "writer", "kind": "Note", "verbs": ["get", "create", "update", "delete", "list", "watch"]},
            {"caller": "reader", "kind": "Note", "verbs": ["get"], "own_ids": true},
            {"caller": "reader", "verbs": ["describe"]}
        ]
    }"#;

    #[test]
    fn the_rules_name_callers_by_uid_and_allow_by_caller_kind_and_verb() {
        let f = RulesFile::parse(RULES.as_bytes()).unwrap();
        f.check(&registry()).unwrap();
        assert_eq!(f.caller(1001), Some("writer"));
        assert_eq!(f.caller(1002), Some("reader"));
        assert_eq!(f.caller(0), None);
        assert_eq!(f.uids().collect::<Vec<_>>(), vec![1001, 1002]);
        assert_eq!(
            f.allows("writer", Some("Note"), Verb::Create),
            Some(Allow::Any)
        );
        assert_eq!(f.allows("writer", Some("Note"), Verb::Apply), None);
        assert_eq!(f.allows("writer", Some("Setting"), Verb::Get), None);
        assert_eq!(f.allows("writer", None, Verb::Describe), None);
        assert_eq!(
            f.allows("reader", Some("Note"), Verb::Get),
            Some(Allow::OwnIds)
        );
        assert_eq!(f.allows("reader", None, Verb::Describe), Some(Allow::Any));
        assert_eq!(f.allows("nobody", Some("Note"), Verb::Get), None);
    }

    #[tokio::test]
    async fn the_hook_refuses_what_no_rule_allows() {
        let f = Arc::new(RulesFile::parse(RULES.as_bytes()).unwrap());
        let rules = f.rules();
        let reg = registry();
        let note = reg.by_segment("note").unwrap();
        let call = |caller, verb, kind| Call {
            caller,
            verb,
            kind,
            tenant: "t",
            id: Some("x"),
            authorization: b"anything",
        };
        assert_eq!(
            rules.check(call("writer", Verb::Get, Some(note))).await,
            Ok(Allow::Any)
        );
        assert_eq!(
            rules.check(call("reader", Verb::Get, Some(note))).await,
            Ok(Allow::OwnIds)
        );
        let denied = rules
            .check(call("reader", Verb::Create, Some(note)))
            .await
            .unwrap_err();
        assert_eq!(
            (denied.code(), denied.reason()),
            (connectrpc::error::ErrorCode::PermissionDenied, RULE)
        );
        assert!(
            rules
                .check(call("writer", Verb::Describe, None))
                .await
                .is_err()
        );
    }

    /// A self-scoped kind's ids start with an owner's name, and the rules file checks whose: a rule of it without `own_ids` still
    /// allows a call that names an id to the caller's own ids only, so that alice cannot write or read `bob/lock`. A kind that is not
    /// self-scoped keeps the allow of its rule.
    #[tokio::test]
    async fn a_rule_of_a_self_scoped_kind_allows_the_callers_own_ids_only() {
        let f = Arc::new(
            RulesFile::parse(
                br#"{
                    "callers": [{"name": "alice", "uid": 1}, {"name": "bob", "uid": 2}],
                    "rules": [
                        {"caller": "alice", "kind": "Claim", "verbs": ["get", "list", "watch", "create", "update", "delete", "apply"]},
                        {"caller": "alice", "kind": "Note", "verbs": ["get", "create"]}
                    ]
                }"#,
            )
            .unwrap(),
        );
        let reg = registry();
        f.check(&reg).unwrap();
        let rules = f.rules();
        let claim = reg.by_segment("claim").unwrap();
        assert!(claim.self_scoped, "the kit's Claim is self-scoped");
        let call = |verb, kind, id| Call {
            caller: "alice",
            verb,
            kind: Some(kind),
            tenant: "",
            id,
            authorization: b"",
        };
        for verb in [
            Verb::Get,
            Verb::Create,
            Verb::Update,
            Verb::Delete,
            Verb::Apply,
        ] {
            assert_eq!(
                rules.check(call(verb, claim, Some("bob/lock"))).await,
                Ok(Allow::OwnIds),
                "{verb:?} of a self-scoped kind"
            );
        }
        // A listing and a watch name no id: the block narrows them by the kind's flag.
        assert_eq!(
            rules.check(call(Verb::List, claim, None)).await,
            Ok(Allow::Any)
        );
        let note = reg.by_segment("note").unwrap();
        assert_eq!(
            rules.check(call(Verb::Create, note, Some("bob/x"))).await,
            Ok(Allow::Any),
            "a kind that is not self-scoped"
        );
    }

    #[test]
    fn a_rules_file_that_breaks_a_rule_is_refused() {
        let caller = r#""callers": [{"name": "w", "uid": 1}]"#;
        for bad in [
            format!(r#"{{{caller}, "rules": [], "extra": 1}}"#),
            r#"{"callers": [{"name": "W", "uid": 1}], "rules": []}"#.to_owned(),
            r#"{"callers": [{"name": "w", "uid": 1}, {"name": "w", "uid": 2}], "rules": []}"#
                .to_owned(),
            r#"{"callers": [{"name": "w", "uid": 1}, {"name": "v", "uid": 1}], "rules": []}"#
                .to_owned(),
            format!(
                r#"{{{caller}, "rules": [{{"caller": "x", "kind": "Note", "verbs": ["get"]}}]}}"#
            ),
            format!(r#"{{{caller}, "rules": [{{"caller": "w", "kind": "Note", "verbs": []}}]}}"#),
            format!(
                r#"{{{caller}, "rules": [{{"caller": "w", "kind": "Note", "verbs": ["read"]}}]}}"#
            ),
            format!(
                r#"{{{caller}, "rules": [{{"caller": "w", "kind": "Note", "verbs": ["describe"]}}]}}"#
            ),
            format!(r#"{{{caller}, "rules": [{{"caller": "w", "verbs": ["get"]}}]}}"#),
            format!(
                r#"{{{caller}, "rules": [{{"caller": "w", "verbs": ["describe"], "own_ids": true}}]}}"#
            ),
            format!(r#"{{{caller}, "rules": [{{"caller": "w", "kind": "", "verbs": ["get"]}}]}}"#),
            format!(
                r#"{{{caller}, "rules": [{{"caller": "w", "kind": "Note", "verbs": ["get"]}}, {{"caller": "w", "kind": "Note", "verbs": ["list", "get"], "own_ids": true}}]}}"#
            ),
            format!(
                r#"{{{caller}, "rules": [{{"caller": "w", "kind": "Note", "verbs": ["get"], "rule": 1}}]}}"#
            ),
        ] {
            assert!(RulesFile::parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn count_is_a_rule_of_a_counter_kind_which_takes_nothing_but_reads_deletes_and_counts() {
        let rule = |kind: &str, verb: &str| {
            RulesFile::parse(
                format!(
                    r#"{{"callers": [{{"name": "w", "uid": 1}}], "rules": [{{"caller": "w", "kind": "{kind}", "verbs": ["{verb}"]}}]}}"#
                )
                .as_bytes(),
            )
            .unwrap()
        };
        let reg = registry();
        for verb in ["get", "list", "delete", "count"] {
            rule("Hits", verb).check(&reg).unwrap();
        }
        for verb in ["create", "update", "apply", "watch"] {
            assert!(
                rule("Hits", verb).check(&reg).is_err(),
                "{verb} on a counter"
            );
        }
        assert!(
            rule("Note", "count").check(&reg).is_err(),
            "count on a durable kind"
        );
        let f = rule("Hits", "count");
        assert_eq!(f.allows("w", Some("Hits"), Verb::Count), Some(Allow::Any));
    }

    #[test]
    fn a_rule_of_a_kind_that_is_not_declared_fails_the_check() {
        let f = RulesFile::parse(
            br#"{"callers": [{"name": "w", "uid": 1}], "rules": [{"caller": "w", "kind": "Nope", "verbs": ["get"]}]}"#,
        )
        .unwrap();
        assert!(f.check(&registry()).is_err());
    }
}
