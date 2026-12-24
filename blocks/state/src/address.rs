//! The address of an item and the key a store driver sees (docs/state-block.md, "Addresses"). Moved from sluis store@ (`address.rs`).
//!
//! The wire carries a tenant (empty for none), a kind segment and an id; the scope is the instance's. The key at a driver is
//! `<scope>/<tenant | ->/<kind>/<id>` in ASCII, byte for byte what sluis's store@ writes, so that no item moves.

/// The longest part of an address.
pub const PART_MAX: usize = 128;
/// The longest whole address, as the key at the driver.
pub const ADDRESS_MAX: usize = 300;

/// A part is 1 to 128 characters of lower-case letters, digits, `-`, `_` and `.`, and never `.` or `..`.
#[must_use]
pub fn valid_part(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= PART_MAX
        && p != "."
        && p != ".."
        && p.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
}

/// A part of an id: a part of an address that may also hold `:` between two other characters, one at a time (record 0060). A tenant, a
/// scope, a kind and a caller's name never hold one.
#[must_use]
pub fn valid_id_part(p: &str) -> bool {
    p.len() <= PART_MAX && p.split(':').all(valid_part)
}

/// The index of the first invalid part of an id, or None when the id is valid: one or more parts separated by `/`.
#[must_use]
pub fn invalid_id_part(id: &str) -> Option<usize> {
    id.split('/').position(|p| !valid_id_part(p))
}

/// The key at the driver. The caller has validated every part; `tenant` is empty for none.
#[must_use]
pub fn key(scope: &str, tenant: &str, segment: &str, id: &str) -> Vec<u8> {
    let t = if tenant.is_empty() { "-" } else { tenant };
    format!("{scope}/{t}/{segment}/{id}").into_bytes()
}

/// The key prefix that lists the items of a kind in a tenant, ending in `/` (and in `<id_prefix>` when one is given).
#[must_use]
pub fn prefix(scope: &str, tenant: &str, segment: &str, id_prefix: &str) -> Vec<u8> {
    let mut k = key(scope, tenant, segment, "");
    k.extend_from_slice(id_prefix.as_bytes());
    k
}

/// Whether the whole address is within 300 bytes.
#[must_use]
pub fn within_limit(scope: &str, tenant: &str, segment: &str, id: &str) -> bool {
    key(scope, tenant, segment, id).len() <= ADDRESS_MAX
}

/// Checks a whole address as text, `<scope>/<tenant | ->/<kind>/<id>`: the vectors of the address encoding. Returns the name of the part
/// at fault.
///
/// # Errors
///
/// The name of the part at fault: `address`, `scope`, `tenant`, `kind` or `id`.
pub fn validate_text(address: &str) -> Result<(), &'static str> {
    if address.len() > ADDRESS_MAX {
        return Err("address");
    }
    let mut it = address.splitn(4, '/');
    for name in ["scope", "tenant", "kind"] {
        if !it.next().is_some_and(valid_part) {
            return Err(name);
        }
    }
    match it.next() {
        Some(id) if invalid_id_part(id).is_none() => Ok(()),
        _ => Err("id"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The vectors of sluis's store API page, which store@ tested ("Address encoding"): the scope is sluis's boundary.
    #[test]
    fn the_vectors_of_the_address_encoding() {
        for ok in [
            "prod/acme/session-chain/q7x2m5nt4kz3c6vdp9ba8hwrfe",
            "prod/acme/data-key-wrap/data/1/board-a",
            "prod/-/lease/adapter-github/sync",
            "prod/-/client/aws:reports:admin",
            "prod/-/window/address/cluster:main/1",
        ] {
            assert_eq!(validate_text(ok), Ok(()), "{ok}");
        }
        assert_eq!(validate_text("prod/Acme/person/x"), Err("tenant"));
        assert_eq!(validate_text("Prod/acme/person/x"), Err("scope"));
        assert_eq!(validate_text("prod/acme/Person/x"), Err("kind"));
        assert_eq!(validate_text("prod/acme/person/../x"), Err("id"));
        assert_eq!(validate_text("prod/acme/person//x"), Err("id"));
        assert_eq!(validate_text("prod/acme/person/x/"), Err("id"));
        assert_eq!(validate_text("prod/acme/person/a b"), Err("id"));
        assert_eq!(validate_text("prod/acme/person"), Err("id"));
        assert_eq!(validate_text("prod/a:b/person/x"), Err("tenant"));
        assert_eq!(validate_text("a:b/acme/person/x"), Err("scope"));
        assert_eq!(validate_text("prod/acme/a:b/x"), Err("kind"));
        let long = "a".repeat(129);
        assert_eq!(
            validate_text(&format!("prod/acme/person/{long}")),
            Err("id")
        );
        // 301 bytes, each part valid
        let id = format!("{}/{}", "a".repeat(128), "b".repeat(128));
        assert_eq!(validate_text(&format!("prod/acme/person/{id}")), Ok(()));
        assert_eq!(
            validate_text(&format!("prod/acme/person/{id}/{}", "c".repeat(40))),
            Err("address")
        );
    }

    #[test]
    fn the_key_carries_a_dash_for_no_tenant() {
        assert_eq!(key("dev", "", "lease", "a/b"), b"dev/-/lease/a/b");
        assert_eq!(key("dev", "acme", "person", "x"), b"dev/acme/person/x");
        assert_eq!(prefix("dev", "", "lease", "a/"), b"dev/-/lease/a/");
        assert_eq!(prefix("dev", "acme", "person", ""), b"dev/acme/person/");
    }

    #[test]
    fn the_whole_address_is_bounded() {
        let id = format!("{}/{}", "a".repeat(128), "b".repeat(128));
        assert!(within_limit("dev", "acme", "person", &id));
        assert!(!within_limit(
            "dev",
            "acme",
            "person",
            &format!("{id}/{}", "c".repeat(40))
        ));
    }

    #[test]
    fn a_part_is_lower_case_and_never_a_dot_path() {
        assert!(valid_part("a.b-c_1"));
        for bad in ["", ".", "..", "A", "a/b", "a b", &"x".repeat(129)] {
            assert!(!valid_part(bad), "{bad:?}");
        }
        assert_eq!(invalid_id_part("a/b/c"), None);
        assert_eq!(invalid_id_part("a/B/c"), Some(1));
        assert_eq!(invalid_id_part(""), Some(0));
    }

    #[test]
    fn a_colon_is_for_the_parts_of_an_id_only() {
        assert!(!valid_part("a:b"));
        for ok in ["a:b", "a:b:c", "a.b:c_1", "1:2"] {
            assert!(valid_id_part(ok), "{ok:?}");
        }
        for bad in [":", ":a", "a:", "a::b", "a:.", "..:a", "a:B", "a: b"] {
            assert!(!valid_id_part(bad), "{bad:?}");
        }
        // The colons count for the length of the part.
        let half = "a".repeat(64);
        assert!(valid_id_part(&format!("{}:{half}", "a".repeat(63))));
        assert!(!valid_id_part(&format!("{half}:{half}")));
        assert_eq!(invalid_id_part("a/b:c/d"), None);
        assert_eq!(invalid_id_part("a/b::c"), Some(1));
    }
}
