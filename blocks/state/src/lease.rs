//! The lease form of a temp kind (record 0042): a version, the fencing token of a lease, that only grows.
//!
//! The store port gives an item version 1 when it is created, and again when a key that is gone is made again; it continues the version
//! only over an item that is past its expiry and that no sweep has freed (docs/store-port.md, "Time to live"). So the block keeps the
//! item of a lease that has ended: the engine's expiry of a lease item is its own expiry plus the kind's `lease_hold`, and the lease's
//! end is kept in the value, in a frame the block puts before the kind's bytes. The block treats an item past that end as absent, and a
//! create over it is a put over a live item at its version, which the driver continues. The expired item is its own tombstone: after
//! `lease_hold` the engine frees it, and the version starts again, which is the bound the declarer chose.
//!
//! The frame is `00 4c 48 01`, the end as 8 bytes of seconds and 4 of nanoseconds since the epoch, big endian, then the kind's bytes.
//! A value that does not start with the four bytes is an item from before the kind was a lease kind: its end is the engine's expiry.
//! The first byte, `00`, is no valid start of a Protobuf message (field number 0), which is what a kind's value is.

use std::borrow::Cow;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atoom_store::atoom::store::v1alpha1::DriverItem;

use crate::service::{from_timestamp, to_timestamp};

/// The mark that starts a framed value.
const MAGIC: [u8; 4] = [0x00, b'L', b'H', 0x01];
/// The length of the frame: the mark, the seconds and the nanoseconds of the lease's end.
const FRAME: usize = 4 + 8 + 4;

/// The value of a lease item: the frame, then the kind's bytes.
pub(crate) fn frame(ends: SystemTime, payload: &[u8]) -> Vec<u8> {
    let d = ends.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut v = Vec::with_capacity(FRAME + payload.len());
    v.extend_from_slice(&MAGIC);
    v.extend_from_slice(&d.as_secs().to_be_bytes());
    v.extend_from_slice(&d.subsec_nanos().to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// The end of a lease item and the kind's bytes of its value: from the frame, or, for an item with none, the engine's expiry and the
/// value as it is.
fn open(item: &DriverItem) -> (Option<SystemTime>, &[u8]) {
    if let Some(rest) = item.value.strip_prefix(&MAGIC[..])
        && let Some((head, payload)) = rest.split_at_checked(12)
        && let (Ok(secs), Ok(nanos)) = (
            <[u8; 8]>::try_from(&head[..8]),
            <[u8; 4]>::try_from(&head[8..]),
        )
        && let nanos = u32::from_be_bytes(nanos)
        && nanos < 1_000_000_000
    {
        let ends = UNIX_EPOCH.checked_add(Duration::new(u64::from_be_bytes(secs), nanos));
        return (ends, payload);
    }
    (
        item.expires_at.as_option().and_then(from_timestamp),
        &item.value,
    )
}

/// The item as a reader sees it, or None when it is not there: past the engine's expiry, or, for a lease kind, past the lease's end.
/// `lease` is whether the kind is a lease kind. A lease item is shown with the kind's bytes and the lease's end as its expiry.
pub(crate) fn seen(lease: bool, item: &DriverItem, now: SystemTime) -> Option<Cow<'_, DriverItem>> {
    let engine_over = item
        .expires_at
        .as_option()
        .and_then(from_timestamp)
        .is_some_and(|e| e <= now);
    if engine_over {
        return None;
    }
    if !lease {
        return Some(Cow::Borrowed(item));
    }
    let (ends, _) = open(item);
    if ends.is_none_or(|e| e <= now) {
        return None;
    }
    Some(Cow::Owned(shown(item)))
}

/// A lease item as it is shown: the kind's bytes, and the lease's end as the expiry. No check of the end.
pub(crate) fn shown(item: &DriverItem) -> DriverItem {
    let (ends, payload) = open(item);
    let mut out = item.clone();
    out.value = payload.to_vec();
    out.expires_at = ends.map(to_timestamp).into();
    out
}

/// What a lease address holds, read before a write that needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    /// No item, or one past the engine's expiry: the address is free, and the driver treats it as absent.
    Free,
    /// A lease that has not ended, at this version.
    Live(u64),
    /// A lease that has ended and whose item the block still keeps, at this version.
    Ended(u64),
}

/// The state of the address of an item the driver returned, or None for no item.
pub(crate) fn state(item: Option<&DriverItem>, now: SystemTime) -> State {
    match item {
        None => State::Free,
        Some(i) => match seen(true, i, now) {
            Some(_) => State::Live(i.version),
            None if i
                .expires_at
                .as_option()
                .and_then(from_timestamp)
                .is_some_and(|e| e <= now) =>
            {
                State::Free
            }
            None => State::Ended(i.version),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn item(value: Vec<u8>, engine_ends: u64) -> DriverItem {
        DriverItem {
            version: 7,
            value,
            expires_at: to_timestamp(at(engine_ends)).into(),
            ..DriverItem::default()
        }
    }

    #[test]
    fn a_frame_round_trips_the_end_and_the_bytes() {
        let ends = at(1_000) + Duration::from_nanos(123);
        let it = item(frame(ends, b"holder"), 1_100);
        let (got, bytes) = open(&it);
        assert_eq!((got, bytes), (Some(ends), &b"holder"[..]));
        let shown = shown(&it);
        assert_eq!(shown.value, b"holder");
        assert_eq!(
            shown.expires_at.as_option().and_then(from_timestamp),
            Some(ends)
        );
        // An empty message is framed too.
        let empty = item(frame(ends, b""), 1_100);
        let (got, bytes) = open(&empty);
        assert_eq!((got, bytes), (Some(ends), &b""[..]));
    }

    #[test]
    fn an_item_with_no_frame_ends_at_the_engines_expiry() {
        let legacy = item(b"\x0a\x03abc".to_vec(), 1_000);
        let (ends, bytes) = open(&legacy);
        assert_eq!((ends, bytes), (Some(at(1_000)), &b"\x0a\x03abc"[..]));
        let empty = item(Vec::new(), 1_000);
        assert_eq!(open(&empty).0, Some(at(1_000)));
        // A short or odd frame is not a frame.
        let torn = item(MAGIC.to_vec(), 1_000);
        assert_eq!(open(&torn), (Some(at(1_000)), &MAGIC[..]));
    }

    #[test]
    fn a_lease_ends_before_its_item_is_gone() {
        // The lease ends at 1000 s; the engine keeps the item until 1100 s.
        let it = item(frame(at(1_000), b"a"), 1_100);
        assert_eq!(state(Some(&it), at(999)), State::Live(7));
        assert!(seen(true, &it, at(999)).is_some());
        assert_eq!(state(Some(&it), at(1_000)), State::Ended(7));
        assert!(seen(true, &it, at(1_050)).is_none());
        assert_eq!(state(Some(&it), at(1_100)), State::Free);
        assert_eq!(state(None, at(0)), State::Free);
    }

    #[test]
    fn a_kind_that_is_not_a_lease_is_seen_as_the_engine_sees_it() {
        let it = item(frame(at(1_000), b"a"), 1_100);
        // No frame is opened: the value is the kind's.
        let s = seen(false, &it, at(1_050)).expect("not past the engine's expiry");
        assert_eq!(s.value, it.value);
        assert!(seen(false, &it, at(1_100)).is_none());
    }
}
