//! The binding of a storage class to a driver of the store port (record 0028, "What moves"; record 0012): the calls the block makes, and
//! the durability a binding must declare. Moved from sluis store@ (`engine.rs`).

use atoom_socket::{Client, Transport};
use atoom_store::atoom::store::v1alpha1::{
    CapabilitiesRequest, DriverItem, Durability, ItemGetRequest, ItemServiceClient,
    TransactRequest, TransactResponse,
};
use connectrpc::error::ErrorCode;

/// A driver of the store port that holds one storage class (durable or temp), as the host binds it.
#[derive(Clone)]
pub struct Binding {
    client: Client,
    lossy: bool,
}

impl Binding {
    /// A driver of the store port, reached through `client` (a socket the host dialed, or a driver in its own process).
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self {
            client,
            lossy: false,
        }
    }

    /// Accepts a `lossy` driver for the durable class, which the block otherwise refuses (records 0012 and 0017). It is for tests that
    /// bind `store/memory` to durable kinds, and says so on purpose; a temp binding takes a `lossy` driver without it.
    #[must_use]
    pub fn allow_lossy_for_durable(mut self) -> Self {
        self.lossy = true;
        self
    }

    pub(crate) fn lossy_allowed(&self) -> bool {
        self.lossy
    }
}

/// Why a call to the driver gave no answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StoreError {
    /// A condition of a `Transact` failed; the index of the first one that did, when the driver says it (`conditions[N]` in the
    /// `Refusal` field path).
    Aborted(Option<usize>),
    /// The driver is down, slow or answered something outside its contract: the block fails closed.
    Unavailable,
}

/// What a driver said of itself at the start.
pub(crate) struct Declared {
    /// The engine behind the driver, as it names itself; empty for a driver that does not serve `Capabilities`.
    pub(crate) store: String,
    pub(crate) durability: Durability,
}

/// The store of one class.
#[derive(Clone)]
pub(crate) struct Store {
    client: ItemServiceClient<Transport>,
    class: &'static str,
}

/// The index in a `conditions[N]` field path.
fn condition_index(path: &str) -> Option<usize> {
    path.strip_prefix("conditions[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

impl Store {
    pub(crate) fn new(binding: &Binding, class: &'static str) -> Self {
        Self {
            client: ItemServiceClient::new(binding.client.transport(), binding.client.config()),
            class,
        }
    }

    fn down(&self, e: &connectrpc::ConnectError) -> StoreError {
        // The code and the reason only: an error never carries a value.
        tracing::warn!(
            class = self.class,
            code = e.code.as_str(),
            reason = ?atoom_common::refusal::reason(e),
            "store driver call failed"
        );
        StoreError::Unavailable
    }

    /// What the driver declares. A driver that does not serve `Capabilities` declares nothing (record 0012).
    pub(crate) async fn declared(&self) -> Result<Declared, StoreError> {
        match self
            .client
            .capabilities(CapabilitiesRequest::default())
            .await
        {
            Ok(r) => {
                let c = r.into_owned();
                Ok(Declared {
                    store: c.store,
                    durability: c
                        .durability
                        .as_known()
                        .unwrap_or(Durability::DURABILITY_UNSPECIFIED),
                })
            }
            Err(e) if e.code == ErrorCode::Unimplemented => Ok(Declared {
                store: String::new(),
                durability: Durability::DURABILITY_UNSPECIFIED,
            }),
            Err(e) => Err(self.down(&e)),
        }
    }

    /// The item at a key, or None when it is absent or expired (the driver hides an expired item).
    pub(crate) async fn get(
        &self,
        key: Vec<u8>,
        linearizable: bool,
    ) -> Result<Option<DriverItem>, StoreError> {
        let req = ItemGetRequest {
            key,
            linearizable,
            ..ItemGetRequest::default()
        };
        match self.client.get(req).await {
            Ok(r) => Ok(Some(
                r.into_owned()
                    .item
                    .into_option()
                    .ok_or(StoreError::Unavailable)?,
            )),
            Err(e) if e.code == ErrorCode::NotFound => Ok(None),
            Err(e) => Err(self.down(&e)),
        }
    }

    /// Conditions, puts and deletes, all or none. The reply holds the puts as written.
    pub(crate) async fn transact(
        &self,
        request: TransactRequest,
    ) -> Result<TransactResponse, StoreError> {
        match self.client.transact(request).await {
            Ok(r) => Ok(r.into_owned()),
            Err(e) if e.code == ErrorCode::Aborted => {
                // The driver names the first failed condition in the field path of the detail.
                Err(StoreError::Aborted(
                    atoom_common::refusal::detail(&e)
                        .map(|r| r.field_path)
                        .as_deref()
                        .and_then(condition_index),
                ))
            }
            Err(e) => Err(self.down(&e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_condition_index_is_read_from_the_field_path() {
        assert_eq!(condition_index("conditions[3]"), Some(3));
        assert_eq!(condition_index("conditions[x]"), None);
        assert_eq!(condition_index("puts[0]"), None);
    }
}
