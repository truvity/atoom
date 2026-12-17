//! The vectors of the strict reader: the same file the Go module (json_test.go) runs, and the nesting bound, whose deep texts are built
//! here.

use atoom_strictjson::{Json, MAX_DEPTH, exactly, get, parse};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

#[test]
fn strict_json_vectors() {
    let path = format!("{}/testdata/strict-json.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_slice(&std::fs::read(&path).expect("read the vectors"))
        .expect("parse the vectors");
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 20, "only {} cases", cases.len());
    let mut failures = Vec::new();
    for c in cases {
        let name = c["name"].as_str().expect("name");
        let text = match c.get("text_base64") {
            Some(b) => STANDARD
                .decode(b.as_str().expect("base64"))
                .expect("base64"),
            None => c["text"].as_str().expect("text").as_bytes().to_vec(),
        };
        let want = c["read"].as_bool().expect("read");
        if parse(&text).is_some() != want {
            failures.push(format!("{name}: read {}, want {want}", !want));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `n` objects, each the only member `a` of the one around it, the innermost holding `inner`.
fn nested(n: usize, inner: &str) -> Vec<u8> {
    format!(
        "{}{{{inner}}}{}",
        r#"{"a":"#.repeat(n - 1),
        "}".repeat(n - 1)
    )
    .into_bytes()
}

#[test]
fn depth() {
    // The top object is at depth 0: 65 objects put the innermost at depth 64, the bound.
    assert!(parse(&nested(MAX_DEPTH + 1, "")).is_some());
    assert!(parse(&nested(MAX_DEPTH + 2, "")).is_none());
    // A scalar counts as a level too.
    assert!(parse(&nested(MAX_DEPTH, r#""a":1"#)).is_some());
    assert!(parse(&nested(MAX_DEPTH + 1, r#""a":1"#)).is_none());
    let arrays = format!(
        r#"{{"a":{}{}}}"#,
        "[".repeat(MAX_DEPTH + 1),
        "]".repeat(MAX_DEPTH + 1)
    );
    assert!(parse(arrays.as_bytes()).is_none());
}

#[test]
fn members() {
    let j = parse(br#"{"s":"x","n":12,"o":{}}"#).expect("an object");
    let Json::Obj(m) = &j else {
        panic!("not an object")
    };
    let keys: Vec<_> = m.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["s", "n", "o"], "the members in order");
    assert!(matches!(get(m, "s"), Some(Json::Str(s)) if s == "x"));
    assert!(matches!(get(m, "n"), Some(Json::Num(n)) if n.as_u64() == Some(12)));
    assert!(matches!(get(m, "o"), Some(Json::Obj(o)) if o.is_empty()));
    assert!(get(m, "missing").is_none());
    assert!(matches!(
        exactly(&j, &["o", "s", "n"]).as_deref(),
        Some([Json::Obj(_), Json::Str(_), Json::Num(_)])
    ));
    assert!(exactly(&j, &["s", "n"]).is_none());
    assert!(exactly(&j, &["s", "n", "x"]).is_none());
}
