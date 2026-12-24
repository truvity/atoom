//! The `SourceService` over [`Dir`]. Every [`Error`] becomes a Connect code with a `Refusal`
//! reason, and an error names a field, never a value.

#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine

use std::time::SystemTime;

use atoom_common::refusal;
use atoom_source::atoom::source::v1alpha1::{
    CapabilitiesRequest, CapabilitiesResponse, ReadRequest, ReadResponse, SourceService,
    SourceServiceExt, SourceWatchRequest, SourceWatchResponse, Watch,
};
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream,
};

use crate::{Dir, Error, Sighting, WATCH_EVERY};

/// The config source of one directory.
#[derive(Clone)]
pub struct Service(pub Dir);

impl Service {
    /// The ConnectRPC handler of this source: register it on a server of your own, or serve it on a socket with `atoom-socket` (the
    /// thin main `source-file` does).
    #[must_use]
    pub fn router(self) -> Router {
        std::sync::Arc::new(self).register(Router::new())
    }
}

/// The Connect error of an [`Error`]; the field at fault is the request's `name`.
fn refuse(e: &Error) -> ConnectError {
    match e {
        Error::Name => refusal::new(ErrorCode::InvalidArgument, "schema", "name"),
        Error::Absent => refusal::new(ErrorCode::NotFound, "absent", "name"),
        Error::Bound => refusal::new(ErrorCode::FailedPrecondition, "bound", "name"),
        Error::Io(io) => {
            tracing::error!(kind = ?io.kind(), "config directory failed");
            refusal::new(ErrorCode::Unavailable, "engine", "")
        }
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, ConnectError> {
    match tokio::task::spawn_blocking(f).await {
        Ok(r) => r.map_err(|e| refuse(&e)),
        Err(_) => Err(refusal::new(ErrorCode::Internal, "engine", "")),
    }
}

impl SourceService for Service {
    async fn capabilities(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, CapabilitiesRequest>,
    ) -> ServiceResult<CapabilitiesResponse> {
        Response::ok(CapabilitiesResponse {
            watch: Watch::NOTIFY.into(),
            ..CapabilitiesResponse::default()
        })
    }

    async fn read(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ReadRequest>,
    ) -> ServiceResult<ReadResponse> {
        let (name, held) = (request.name.to_owned(), request.if_none_match.to_owned());
        let dir = self.0.clone();
        let doc = blocking(move || dir.read(&name)).await?;
        if !held.is_empty() && held == doc.version {
            return Response::ok(ReadResponse {
                unchanged: true,
                version: doc.version,
                ..ReadResponse::default()
            });
        }
        Response::ok(ReadResponse {
            data: doc.data,
            version: doc.version,
            ..ReadResponse::default()
        })
    }

    async fn watch(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, SourceWatchRequest>,
    ) -> ServiceResult<ServiceStream<SourceWatchResponse>> {
        let name = request.name.to_owned();
        if !crate::valid_name(&name) {
            return Err(refuse(&Error::Name));
        }
        let dir = self.0.clone();
        // What the watcher was last told. The first look sets it without telling: a watcher asks
        // for the version it holds with `Read`, and `Watch` says what changed after it began.
        let first = {
            let (d, n) = (dir.clone(), name.clone());
            blocking(move || d.look(&n, &Sighting::default(), SystemTime::now())).await?
        };
        Response::stream_ok(futures::stream::unfold(
            (dir, name, first.0),
            |(dir, name, mut seen)| async move {
                loop {
                    tokio::time::sleep(WATCH_EVERY).await;
                    let (d, n, last) = (dir.clone(), name.clone(), seen.clone());
                    let now = match blocking(move || d.look(&n, &last, SystemTime::now())).await {
                        Ok((now, _)) => now,
                        // A failing look ends the stream with its error; the watcher dials again.
                        Err(e) => return Some((Err(e), (dir, name, seen))),
                    };
                    let changed = now.version != seen.version;
                    seen = now;
                    if changed {
                        // An absent document is told as the empty label.
                        let item = SourceWatchResponse {
                            name: name.clone(),
                            version: seen.version.clone().unwrap_or_default(),
                            ..SourceWatchResponse::default()
                        };
                        return Some((Ok(item), (dir, name, seen)));
                    }
                }
            },
        ))
    }
}
