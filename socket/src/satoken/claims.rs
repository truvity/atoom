//! The header and the claims of a token, checked in the order of record 0027.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::json::{self, Json};
use super::{Error, Identity};

pub(crate) const ALG_RS256: &str = "RS256";
pub(crate) const ALG_ES256: &str = "ES256";

/// Checks the header and returns its algorithm and kid.
pub(crate) fn header(b: &[u8]) -> Result<(&'static str, String), Error> {
    let h = json::object(b).ok_or(Error::Malformed)?;
    for forbidden in ["crit", "jku", "jwk", "x5u", "x5c"] {
        if json::get(&h, forbidden).is_some() {
            return Err(Error::Malformed);
        }
    }
    let alg = match json::string(&h, "alg") {
        Ok(Some(ALG_RS256)) => ALG_RS256,
        Ok(Some(ALG_ES256)) => ALG_ES256,
        _ => return Err(Error::Malformed),
    };
    let kid = match json::string(&h, "kid") {
        Ok(Some(k)) if !k.is_empty() => k.to_owned(),
        _ => return Err(Error::Malformed),
    };
    match json::string(&h, "typ") {
        Ok(None | Some("JWT")) => {}
        _ => return Err(Error::Malformed),
    }
    Ok((alg, kid))
}

/// What the claims are checked against.
pub(crate) struct Expect<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) audience: &'a str,
    pub(crate) now: SystemTime,
    pub(crate) skew: Duration,
    pub(crate) max_lifetime: Duration,
}

/// A NumericDate member: `Ok(None)` when it is absent, `Err(())` when it is not a number of seconds from 0 to 1e11.
fn numeric_date(m: &[(String, Json)], key: &str) -> Result<Option<SystemTime>, ()> {
    match json::get(m, key) {
        None => Ok(None),
        Some(Json::Num(n)) => {
            let f = n.as_f64().ok_or(())?;
            if !(0.0..=1e11).contains(&f) {
                return Err(());
            }
            Ok(Some(UNIX_EPOCH + Duration::from_secs_f64(f)))
        }
        Some(_) => Err(()),
    }
}

/// Whether `aud`, a string or an array of strings, holds `want`.
fn has_audience(aud: Option<&Json>, want: &str) -> bool {
    match aud {
        Some(Json::Str(one)) => one == want,
        Some(Json::Arr(many)) => {
            // An array that is not all strings is no audience at all, as the Go verifier reads it.
            let mut found = false;
            for a in many {
                match a {
                    Json::Str(s) => found |= s == want,
                    _ => return false,
                }
            }
            found
        }
        _ => false,
    }
}

/// Checks the claims in the order of record 0027 and returns the identity.
pub(crate) fn claims(b: &[u8], e: &Expect<'_>) -> Result<Identity, Error> {
    let c = json::object(b).ok_or(Error::Malformed)?;
    match json::string(&c, "iss") {
        Ok(Some(iss)) if iss == e.issuer => {}
        _ => return Err(Error::Issuer),
    }
    if !has_audience(json::get(&c, "aud"), e.audience) {
        return Err(Error::Audience);
    }
    // An ID token is not an access token: a nonce or an at_hash, of any value, refuses it, as the Go verifier does.
    if json::get(&c, "nonce").is_some() || json::get(&c, "at_hash").is_some() {
        return Err(Error::Claims);
    }
    let (Ok(Some(exp)), Ok(Some(iat))) = (numeric_date(&c, "exp"), numeric_date(&c, "iat")) else {
        return Err(Error::Claims);
    };
    if e.now >= exp + e.skew {
        return Err(Error::Expired);
    }
    if iat > e.now + e.skew {
        return Err(Error::NotYetValid);
    }
    if exp.duration_since(iat).unwrap_or(Duration::ZERO) > e.max_lifetime {
        return Err(Error::Lifetime);
    }
    if exp <= iat {
        return Err(Error::Claims);
    }
    match numeric_date(&c, "nbf") {
        Err(()) => return Err(Error::Claims),
        Ok(Some(nbf)) if nbf > e.now + e.skew => return Err(Error::NotYetValid),
        Ok(_) => {}
    }
    let mut id = Identity {
        issuer: e.issuer.to_owned(),
        expiry: exp,
        ..Identity::default()
    };
    kubernetes(&c, &mut id)?;
    match json::string(&c, "sub") {
        Ok(Some(sub))
            if sub
                == format!(
                    "system:serviceaccount:{}:{}",
                    id.namespace, id.service_account
                ) => {}
        _ => return Err(Error::Claims),
    }
    match json::get(&c, "jti") {
        None | Some(Json::Null) => {}
        Some(Json::Str(jti)) if jti.is_empty() => {}
        Some(Json::Str(jti)) => id.token_id = Some(jti.clone()),
        Some(_) => return Err(Error::Claims),
    }
    Ok(id)
}

/// Reads `kubernetes.io`: the namespace, the ServiceAccount and the pod are required, the node is carried when present.
fn kubernetes(c: &[(String, Json)], id: &mut Identity) -> Result<(), Error> {
    let Some(Json::Obj(k)) = json::get(c, "kubernetes.io") else {
        return Err(Error::Claims);
    };
    match json::string(k, "namespace") {
        Ok(Some(ns)) if !ns.is_empty() => id.namespace = ns.to_owned(),
        _ => return Err(Error::Claims),
    }
    let reference = |key: &str, required: bool| -> Result<Option<(String, String)>, Error> {
        let Some(raw) = json::get(k, key) else {
            return if required {
                Err(Error::Claims)
            } else {
                Ok(None)
            };
        };
        let Json::Obj(o) = raw else {
            return Err(Error::Claims);
        };
        match (json::string(o, "name"), json::string(o, "uid")) {
            (Ok(Some(name)), Ok(Some(uid))) if !name.is_empty() && !uid.is_empty() => {
                Ok(Some((name.to_owned(), uid.to_owned())))
            }
            _ => Err(Error::Claims),
        }
    };
    let (sa, sa_uid) = reference("serviceaccount", true)?.ok_or(Error::Claims)?;
    let (pod, pod_uid) = reference("pod", true)?.ok_or(Error::Claims)?;
    id.service_account = sa;
    id.service_account_uid = sa_uid;
    id.pod = pod;
    id.pod_uid = pod_uid;
    if let Some((node, node_uid)) = reference("node", false)? {
        id.node = Some(node);
        id.node_uid = Some(node_uid);
    }
    Ok(())
}
