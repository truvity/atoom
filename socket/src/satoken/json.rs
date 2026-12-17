//! Strict JSON for the token's header and claims: one object, a duplicate member refused at any depth, nothing after it, a nesting no
//! deeper than [`MAX_DEPTH`]. It is the reader of the `atoom-strictjson` crate, kept apart (record 0027, roads not taken: no shared
//! JWS parser yet).

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// The deepest nesting that is read: the top object is at depth 0.
const MAX_DEPTH: usize = 64;

/// A JSON value. Objects keep their members in order.
#[derive(Debug)]
pub(crate) enum Json {
    Null,
    Bool,
    Num(serde_json::Number),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Json;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Json, E> {
                Ok(Json::Null)
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Json, E> {
                Ok(Json::Bool)
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Json, E> {
                Ok(Json::Num(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Json, E> {
                Ok(Json::Num(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Json, E> {
                serde_json::Number::from_f64(v)
                    .map(Json::Num)
                    .ok_or_else(|| E::custom("number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Json, E> {
                Ok(Json::Str(v.to_owned()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Json, E> {
                Ok(Json::Str(v))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
                let mut v = Vec::new();
                while let Some(x) = a.next_element()? {
                    v.push(x);
                }
                Ok(Json::Arr(v))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
                let mut seen = HashSet::new();
                let mut v = Vec::new();
                while let Some((k, x)) = a.next_entry::<String, Json>()? {
                    if !seen.insert(k.clone()) {
                        return Err(de::Error::custom("duplicate key"));
                    }
                    v.push((k, x));
                }
                Ok(Json::Obj(v))
            }
        }
        d.deserialize_any(V)
    }
}

fn depth_ok(j: &Json, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match j {
        Json::Arr(a) => a.iter().all(|x| depth_ok(x, depth + 1)),
        Json::Obj(m) => m.iter().all(|(_, x)| depth_ok(x, depth + 1)),
        _ => true,
    }
}

/// The members of one JSON object with nothing after it, or `None`.
pub(crate) fn object(bytes: &[u8]) -> Option<Vec<(String, Json)>> {
    let j: Json = serde_json::from_slice(bytes).ok()?;
    if !depth_ok(&j, 0) {
        return None;
    }
    match j {
        Json::Obj(m) => Some(m),
        _ => None,
    }
}

/// The member `key` of an object.
pub(crate) fn get<'a>(m: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    m.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// A member that is a string: `Ok(None)` when it is absent, `Err(())` when it is there and not a string.
pub(crate) fn string<'a>(m: &'a [(String, Json)], key: &str) -> Result<Option<&'a str>, ()> {
    match get(m, key) {
        None => Ok(None),
        Some(Json::Str(s)) => Ok(Some(s)),
        Some(_) => Err(()),
    }
}
