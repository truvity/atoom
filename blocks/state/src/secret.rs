//! The secret source (record 0028, "What moves"; record 0032, "A secret's source name is derived"): a secret of a kind is read through
//! the source port by a name derived from the kind and the id, `<segment>--<id>`, on first use, and held in memory for the life of the
//! instance. A secret is never logged, reported or hashed, and nothing here has a `Debug` that prints one. Moved from sluis store@
//! (`secret.rs`), with the name derived instead of mapped.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atoom_socket::{Client, Transport};
use atoom_source::atoom::source::v1alpha1::{ReadRequest, SourceServiceClient};
use connectrpc::error::ErrorCode;

/// The longest name the source drivers take (`source/file`, `source/ssm`, `source/appconfig`).
const NAME_MAX: usize = 63;
/// How long one call to the secret source may take.
const CALL: Duration = Duration::from_secs(10);

/// Whether `s` is one kebab-case part: lower-case words of letters and digits joined by single hyphens, starting with a letter.
fn kebab(s: &str) -> bool {
    s.bytes().next().is_some_and(|c| c.is_ascii_lowercase())
        && s.split('-')
            .all(|w| !w.is_empty() && w.bytes().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9')))
}

/// The source name of the secret `id` of the kind of `segment` (record 0032): `<segment>--<id>`. None when the id is not one kebab-case
/// part or the name is longer than a source driver takes. A segment and an id never hold two hyphens in a row, so the name is
/// unambiguous.
#[must_use]
pub fn secret_name(segment: &str, id: &str) -> Option<String> {
    let name = format!("{segment}--{id}");
    (kebab(segment) && kebab(id) && name.len() <= NAME_MAX).then_some(name)
}

/// Why a read gave no secret. It names no value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecretError {
    /// The source has no secret of this name.
    Absent,
    /// The source did not answer, or refused: the block fails closed.
    Down,
}

/// The secret binding: a source driver and what it has given.
pub(crate) struct Secrets {
    source: SourceServiceClient<Transport>,
    cache: Mutex<HashMap<String, Arc<Vec<u8>>>>,
}

impl Secrets {
    pub(crate) fn new(client: &Client) -> Self {
        Self {
            source: SourceServiceClient::new(client.transport(), client.config()),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The secret of `name`, from memory or, the first time, from the source.
    pub(crate) async fn read(&self, name: &str) -> Result<Arc<Vec<u8>>, SecretError> {
        if let Some(s) = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
        {
            return Ok(Arc::clone(s));
        }
        let read = self.source.read(ReadRequest {
            name: name.to_owned(),
            ..ReadRequest::default()
        });
        let got = match tokio::time::timeout(CALL, read).await {
            Ok(Ok(r)) => r.into_owned(),
            Ok(Err(e)) if e.code == ErrorCode::NotFound => return Err(SecretError::Absent),
            Ok(Err(e)) => {
                // The code only: nothing here names a value.
                tracing::warn!(code = e.code.as_str(), "the secret source refused a read");
                return Err(SecretError::Down);
            }
            Err(_) => {
                tracing::warn!("the secret source did not answer in time");
                return Err(SecretError::Down);
            }
        };
        if got.unchanged {
            // Nothing was held to be unchanged: a source that says so is outside its contract.
            return Err(SecretError::Down);
        }
        let secret = Arc::new(got.data);
        // Two first uses at once both read; the later insert replaces an equal value.
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), Arc::clone(&secret));
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_of_a_secret_is_derived() {
        assert_eq!(
            secret_name("upstream-key", "acme").as_deref(),
            Some("upstream-key--acme")
        );
        assert_eq!(
            secret_name("token", "a1-b2").as_deref(),
            Some("token--a1-b2")
        );
        for id in [
            "", "Acme", "a/b", "a--b", "-a", "a-", "1a", "a.b", "a_b", "a:b",
        ] {
            assert_eq!(secret_name("token", id), None, "{id:?}");
        }
        assert_eq!(secret_name("token", &"a".repeat(57)), None);
        assert_eq!(
            secret_name("token", &"a".repeat(56)).map(|n| n.len()),
            Some(63)
        );
    }
}
