//! The binding of a storage class to a driver of the store port (record 0028, "What moves"; record 0012): the calls the block makes, and
//! the durability a binding must declare. Moved from sluis store@ (`engine.rs`).

use std::future::Future;

use atoom_socket::{Client, Transport};
use atoom_store::atoom::store::v1alpha1::{
    AddRequest, AddResponse, CapabilitiesRequest, DriverItem, Durability, ItemGetRequest,
    ItemServiceClient, QueryRequest, QueryResponse, TailLogRequest, TailLogResponse,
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
    /// The change log no longer holds the sequence asked for, or has not reached it, or it is another log (another epoch): a change
    /// could be missed.
    SequenceExpired,
}

/// Why an `Add` gave no counter.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AddError {
    /// The sum would pass the ceiling: nothing was written.
    Ceiling,
    /// The driver does not serve `Add` (record 0041): it answered `unimplemented`.
    Unimplemented,
    /// The call names an idempotency key, and the driver does not declare that it serves it (`Capabilities.counter_idempotent`,
    /// record 0044): the call is not sent, so a driver from before the field never adds without the key's protection.
    KeyUnsupported,
    /// The driver is down, slow or answered something outside its contract.
    Unavailable,
}

/// The rows of the change log as a task reads them from the driver: bounded, so a slow consumer stops the read and the driver's stream
/// waits (flow control is the only buffer). The channel closing without an error is a driver that ended its stream.
pub(crate) type LogRows = tokio::sync::mpsc::Receiver<Result<TailLogResponse, StoreError>>;

/// Rows a tail task may hold before it waits for the consumer.
const LOG_BUFFER: usize = 64;

/// The reads a watch stream makes of the store of its kind while it is open: the seam of the unit tests of the stream (`watch.rs`),
/// which run a stub. A clone shares the store: a stream outlives the call that opened it.
pub(crate) trait Engine: Clone + Send + Sync + 'static {
    /// The item at a key, or None when it is absent or expired.
    fn get(
        &self,
        key: Vec<u8>,
        linearizable: bool,
    ) -> impl Future<Output = Result<Option<DriverItem>, StoreError>> + Send;

    /// One page of items by key prefix or by index entry, with the head of the change log and its epoch.
    fn query(
        &self,
        request: QueryRequest,
    ) -> impl Future<Output = Result<QueryResponse, StoreError>> + Send;
}

/// What a driver said of itself at the start.
pub(crate) struct Declared {
    /// The engine behind the driver, as it names itself; empty for a driver that does not serve `Capabilities`.
    pub(crate) store: String,
    pub(crate) durability: Durability,
    /// Whether the driver keeps the change log (`Capabilities.tail_log`): it serves `TailLog` and accepts a put or a delete with `log`
    /// set. A driver that does not serve `Capabilities` is taken to keep it, as the store port says of every optional call.
    pub(crate) tail_log: bool,
    /// Whether the driver serves `Add`, each as one conditional write. A driver that does not serve `Capabilities` predates the
    /// counter call, and is taken to serve none (record 0041).
    pub(crate) counter: bool,
    /// Whether the driver serves the idempotency key of `Add` (record 0044). A driver that does not serve `Capabilities` serves none.
    pub(crate) counter_idempotent: bool,
}

/// The store of one class.
#[derive(Clone)]
pub(crate) struct Store {
    client: ItemServiceClient<Transport>,
    class: &'static str,
    /// What the driver declared at the start (record 0044); false until the block has asked.
    counter_idempotent: bool,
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
            counter_idempotent: false,
        }
    }

    /// Takes what the driver declared: whether it serves the idempotency key of `Add`.
    pub(crate) fn declare(&mut self, d: &Declared) {
        self.counter_idempotent = d.counter_idempotent;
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
                    tail_log: c.tail_log,
                    counter: c.counter,
                    counter_idempotent: c.counter_idempotent,
                })
            }
            Err(e) if e.code == ErrorCode::Unimplemented => Ok(Declared {
                store: String::new(),
                durability: Durability::DURABILITY_UNSPECIFIED,
                tail_log: true,
                counter: false,
                counter_idempotent: false,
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

    /// Adds to the counter of a key, in one conditional write of the driver.
    pub(crate) async fn add(&self, request: AddRequest) -> Result<AddResponse, AddError> {
        // A driver that does not declare the key must not see one: it could ignore the field and count a repeat twice.
        if !request.idempotency_key.is_empty() && !self.counter_idempotent {
            tracing::warn!(
                class = self.class,
                "the store driver does not serve the idempotency key of Add"
            );
            return Err(AddError::KeyUnsupported);
        }
        match self.client.add(request).await {
            Ok(r) => Ok(r.into_owned()),
            Err(e)
                if e.code == ErrorCode::ResourceExhausted
                    && atoom_common::refusal::reason(&e).as_deref() == Some("ceiling") =>
            {
                Err(AddError::Ceiling)
            }
            Err(e)
                if e.code == ErrorCode::Unimplemented
                    && atoom_common::refusal::reason(&e).as_deref() == Some("idempotency_key") =>
            {
                Err(AddError::KeyUnsupported)
            }
            Err(e) if e.code == ErrorCode::Unimplemented => {
                tracing::warn!(class = self.class, "the store driver does not serve Add");
                Err(AddError::Unimplemented)
            }
            Err(e) => {
                self.down(&e);
                Err(AddError::Unavailable)
            }
        }
    }

    /// One page of items by key prefix or by index entry.
    pub(crate) async fn query(&self, request: QueryRequest) -> Result<QueryResponse, StoreError> {
        match self.client.query(request).await {
            Ok(r) => Ok(r.into_owned()),
            Err(e) => Err(self.down(&e)),
        }
    }

    /// The reason of a refusal that says the sequence is gone.
    fn tail_error(&self, e: &connectrpc::ConnectError) -> StoreError {
        if e.code == ErrorCode::FailedPrecondition
            && atoom_common::refusal::reason(e).as_deref() == Some("sequence_expired")
        {
            return StoreError::SequenceExpired;
        }
        self.down(e)
    }

    /// The change log after `from_sequence` (0: from now) of the log with `log_epoch`. The rows end with an error when the driver
    /// fails; a sequence the log does not hold, or an epoch it does not have (the log was made again), is
    /// [`StoreError::SequenceExpired`], as the answer to the call or as the end of the rows.
    pub(crate) async fn tail_log(
        &self,
        from_sequence: u64,
        log_epoch: u64,
    ) -> Result<LogRows, StoreError> {
        let mut stream = self
            .client
            .tail_log(TailLogRequest {
                from_sequence,
                log_epoch,
                ..TailLogRequest::default()
            })
            .await
            .map_err(|e| self.tail_error(&e))?;
        let (tx, rx) = tokio::sync::mpsc::channel(LOG_BUFFER);
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                // The consumer going away (the watch ended) ends the task at once, even while the driver has no row to give: the
                // stream is dropped with the task, and the driver stops serving the tail. Waiting for the next row instead would keep
                // a quiet log's tail open until a row came, which might be never.
                let next = tokio::select! {
                    m = stream.message() => match m {
                        Ok(Some(m)) => Ok(m.to_owned_message()),
                        Ok(None) => return,
                        Err(e) => Err(this.tail_error(&e)),
                    },
                    () = tx.closed() => return,
                };
                let failed = next.is_err();
                // The consumer is gone while the row waited for room: stop reading, and the driver's stream is dropped.
                if tx.send(next).await.is_err() || failed {
                    return;
                }
            }
        });
        Ok(rx)
    }
}

impl Engine for Store {
    async fn get(
        &self,
        key: Vec<u8>,
        linearizable: bool,
    ) -> Result<Option<DriverItem>, StoreError> {
        Store::get(self, key, linearizable).await
    }

    async fn query(&self, request: QueryRequest) -> Result<QueryResponse, StoreError> {
        Store::query(self, request).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use atoom_store::atoom::store::v1alpha1::{
        AddRequest, AddResponse, CapabilitiesRequest, CapabilitiesResponse, ItemGetRequest,
        ItemGetResponse, ItemService, ItemServiceExt, QueryRequest, QueryResponse, TailLogRequest,
        TailLogResponse, TransactRequest, TransactResponse,
    };
    use connectrpc::{
        ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult,
        ServiceStream,
    };

    use super::*;

    #[test]
    fn the_condition_index_is_read_from_the_field_path() {
        assert_eq!(condition_index("conditions[3]"), Some(3));
        assert_eq!(condition_index("conditions[x]"), None);
        assert_eq!(condition_index("puts[0]"), None);
    }

    /// Set when the stub's tail stream is dropped: the driver's end of the `TailLog` call is gone.
    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A driver whose `TailLog` opens and never yields a row, as the log of a store nobody writes to.
    struct SilentTail(Arc<AtomicBool>);

    fn stub() -> ConnectError {
        ConnectError::new(ErrorCode::Unimplemented, "stub")
    }

    #[allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; the concrete type is fine
    impl ItemService for SilentTail {
        async fn capabilities(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, CapabilitiesRequest>,
        ) -> ServiceResult<CapabilitiesResponse> {
            Err(stub())
        }

        async fn get(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, ItemGetRequest>,
        ) -> ServiceResult<ItemGetResponse> {
            Err(stub())
        }

        async fn query(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, QueryRequest>,
        ) -> ServiceResult<QueryResponse> {
            Err(stub())
        }

        async fn transact(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, TransactRequest>,
        ) -> ServiceResult<TransactResponse> {
            Err(stub())
        }

        async fn add(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, AddRequest>,
        ) -> ServiceResult<AddResponse> {
            Err(stub())
        }

        async fn tail_log(
            &self,
            _ctx: RequestContext,
            _request: ServiceRequest<'_, TailLogRequest>,
        ) -> ServiceResult<ServiceStream<TailLogResponse>> {
            let guard = Dropped(Arc::clone(&self.0));
            Response::stream_ok(Box::pin(futures::stream::unfold(
                guard,
                |guard| async move {
                    std::future::pending::<()>().await;
                    Some((Ok(TailLogResponse::default()), guard))
                },
            )))
        }
    }

    /// A watch that ends drops its rows: the tail task stops at once and drops the driver's stream, even when the log never yields
    /// another row. It used to wait in the stream for a row that might never come, so the driver kept serving the tail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_tail_drops_the_drivers_stream() {
        let dropped = Arc::new(AtomicBool::new(false));
        let router = Arc::new(SilentTail(Arc::clone(&dropped))).register(Router::new());
        let store = Store::new(&Binding::new(atoom_socket::in_process(router)), "temp");
        let rows = store.tail_log(0, 0).await.expect("the tail opens");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !dropped.load(Ordering::SeqCst),
            "the stream is open while its rows are"
        );
        drop(rows);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !dropped.load(Ordering::SeqCst) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the driver's tail stream outlived the watch that read it"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
