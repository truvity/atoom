//! The vectors of the signed document (record 0019; record 0032): the same file the Go module (vectors_test.go) and the policy crate
//! run.

use std::collections::BTreeMap;

use atoom_signed::{Publisher, Refused, hex, sequence, verify};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

fn read(file: &str) -> Value {
    let path = format!("{}/testdata/{file}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(&path).expect("read the vectors"))
        .expect("parse the vectors")
}

fn s(v: &Value) -> &str {
    v.as_str().expect("a string")
}

fn digest48(h: &str) -> [u8; 48] {
    let mut out = [0u8; 48];
    assert_eq!(h.len(), 96, "not a SHA-384: {h}");
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

#[test]
fn signed_document_vectors() {
    let v = read("signed-document.json");
    let kind = s(&v["kind"]);
    let mut sets: BTreeMap<String, Vec<Publisher>> = BTreeMap::new();
    for (name, ps) in v["publisher_sets"].as_object().expect("sets") {
        for p in ps.as_array().expect("a set") {
            let der = STANDARD.decode(s(&p["spki_der"])).expect("base64");
            let co: Vec<String> = p["co_signs"]
                .as_array()
                .expect("co_signs")
                .iter()
                .map(|x| s(x).to_owned())
                .collect();
            sets.entry(name.clone())
                .or_default()
                .push(Publisher::from_spki(s(&p["kid"]), &der, co).expect("a P-384 key"));
        }
    }
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 60, "only {} cases", cases.len());
    let mut failures = Vec::new();
    for c in cases {
        let name = s(&c["name"]);
        let doc = match c.get("document_base64") {
            Some(b) => STANDARD.decode(s(b)).expect("base64"),
            None => s(&c["document"]).as_bytes().to_vec(),
        };
        let got = verify(&doc, kind, &sets[s(&c["publishers"])]);
        match (&c.get("read"), got) {
            (Some(r), Ok(got)) => {
                if got.seq != r["seq"].as_u64().expect("seq")
                    || got.digest_hex() != s(&r["sha384"])
                    || got.payload != s(&r["payload"]).as_bytes()
                {
                    failures.push(format!("{name}: read {got:?}"));
                }
            }
            (Some(_), Err(e)) => failures.push(format!("{name}: refused: {e}")),
            (None, Ok(_)) => failures.push(format!("{name}: read, want a refusal")),
            (None, Err(Refused { step, rule })) => {
                let want = c["refused_step"].as_u64().expect("refused_step");
                if u64::from(step) != want {
                    failures.push(format!(
                        "{name}: refused at step {step} ({rule}), want {want}"
                    ));
                }
            }
        }
    }
    for c in v["sequence"].as_array().expect("sequence") {
        let doc = atoom_signed::Verified {
            seq: c["document"]["seq"].as_u64().expect("seq"),
            payload: Vec::new(),
            digest: digest48(s(&c["document"]["sha384"])),
            kids: Vec::new(),
        };
        let held = c["in_force"]
            .as_object()
            .map(|h| (h["seq"].as_u64().expect("seq"), digest48(s(&h["sha384"]))));
        let got = sequence(held.as_ref().map(|(q, d)| (*q, d)), &doc);
        if got.to_string() != s(&c["verdict"]) {
            failures.push(format!("sequence {}: {got}", s(&c["name"])));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(hex(&[0, 255]), "00ff");
}
