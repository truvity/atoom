//! The entities of a decision are checked against the schema of the set (record 0019, "Deciding"), as the Go twin's `Decide`
//! checks them: entities that do not fit never produce an allow. Entities that skipped the check do not compile as the entities of
//! a decision (the `compile_fail` example of `CheckedEntities`).

use atoom_policy::cedar_policy::Context;
use atoom_policy::{Bundle, CheckedEntities, Decision, Misfit, Set, uid};
use serde_json::{Value, json};

const SCHEMA: &str = r#"entity User { level: Long }; entity Route; action "GET" appliesTo { principal: [User], resource: [Route] };"#;

/// A permit for all, and a forbid for a low level: a forbid that errors counts as neither, so only the check keeps it in force.
fn set() -> Set {
    let doc = json!({"schema": SCHEMA, "policies": {
        "all": "permit (principal, action, resource);",
        "low": "forbid (principal, action, resource) when { principal.level < 3 };",
    }});
    Set::compile(&Bundle::parse(&serde_json::to_vec(&doc).unwrap()).unwrap()).unwrap()
}

fn alice(level: Value) -> Value {
    json!([{"uid": {"type": "User", "id": "alice"}, "attrs": {"level": level}, "parents": []}])
}

fn decide(s: &Set, e: &CheckedEntities) -> Result<Decision, Misfit> {
    s.decide(
        uid("User", "alice").unwrap(),
        uid("Action", "GET").unwrap(),
        uid("Route", "home").unwrap(),
        Context::empty(),
        e,
    )
}

#[test]
fn mistyped_entities_are_a_misfit_not_an_allow() {
    let s = set();
    // The level as the string "1", not a Long: the check refuses it, so the forbid cannot error its way out.
    assert_eq!(
        s.entities_from_json(alice(json!("1"))).unwrap_err().rule,
        "the entities"
    );
    let e = s.entities_from_json(alice(json!(1))).unwrap();
    let d = decide(&s, &e).unwrap();
    assert!(!d.allow, "a low level allowed: {d:?}");
    assert_eq!(d.reasons, ["low"]);
    let e = s.entities_from_json(alice(json!(5))).unwrap();
    assert!(decide(&s, &e).unwrap().allow, "a high level denied");
}

#[test]
fn entities_checked_by_another_set_are_a_misfit() {
    let (a, b) = (set(), set());
    let e = a.entities_from_json(alice(json!(5))).unwrap();
    assert!(decide(&a, &e).unwrap().allow);
    assert_eq!(
        decide(&b, &e).unwrap_err().rule,
        "the entities of another set"
    );
}
