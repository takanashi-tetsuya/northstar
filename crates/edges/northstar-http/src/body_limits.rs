//! Read only the small REST body under a deadline, before any extractor can
//! authenticate or mutate state. Never put a timeout around handler execution.
use axum::{
    body::{Body, Bytes, HttpBody},
    extract::{ConnectInfo, MatchedPath, Request, State},
    http::{header, HeaderValue, Method, Version},
    middleware::Next,
    response::{IntoResponse, Response},
};
use bytes::BytesMut;
use futures::StreamExt;
use std::{net::SocketAddr, sync::Arc};

use crate::contexts::{http_body_admission::HttpBodyAdmission, HttpTransportPolicy};
use crate::error::AppError;

/// Reads REST bodies of the public listener under the public pool.
pub(super) async fn read_public_rest_body(
    State(policy): State<HttpTransportPolicy>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let admission = Arc::clone(policy.body_admission());
    read_rest_body(&policy, &admission, peer, request, next).await
}

/// Reads REST bodies of the administration listener under its own pool, after
/// the gateway credential was verified.
pub(super) async fn read_admin_rest_body(
    State(policy): State<HttpTransportPolicy>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let admission = Arc::clone(policy.admin_body_admission());
    read_rest_body(&policy, &admission, peer, request, next).await
}

async fn read_rest_body(
    policy: &HttpTransportPolicy,
    admission: &Arc<HttpBodyAdmission>,
    peer: SocketAddr,
    request: Request,
    next: Next,
) -> Response {
    let upload = request.method() == Method::PUT
        && request
            .extensions()
            .get::<MatchedPath>()
            .is_some_and(|path| path.as_str() == "/api/v1/upload/{id}");
    if !super::is_api_path(request.uri().path()) || upload {
        // Upload PUT and BOSH own streaming limits, admission and deadlines.
        return next.run(request).await;
    }
    if request.body().is_end_stream() {
        // No body was declared (no or zero Content-Length and not chunked, or
        // an HTTP/2 request that ended with its headers): nothing to read.
        return next.run(request).await;
    }
    let version = request.version();
    let ip = super::client_ip_with_trusted_proxies(
        peer.ip(),
        request.headers(),
        policy.trusted_proxies(),
    );
    let Some(permit) = admission.try_acquire(ip) else {
        return reject(
            version,
            AppError::TooManyRequests {
                message: "too many concurrent REST request bodies".into(),
                retry_after: 1,
            },
        );
    };
    let (parts, body) = request.into_parts();
    let bytes = read_paced(body, admission, super::API_BODY_LIMIT_BYTES).await;
    // Release on success, read failure, timeout or cancellation, before the
    // handler executes. Dropping the timed-out future also drops its body.
    drop(permit);
    match bytes {
        Ok(bytes) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Err(BodyReadError::Invalid) => reject(version, AppError::PayloadTooLarge),
        Err(BodyReadError::Timeout) => reject(version, AppError::RequestTimeout),
    }
}

enum BodyReadError {
    Invalid,
    Timeout,
}

/// Reads at most `limit` bytes before the absolute deadline, and fails as soon
/// as the body falls below the minimum transfer rate after its grace period.
async fn read_paced(
    body: Body,
    admission: &HttpBodyAdmission,
    limit: usize,
) -> Result<Bytes, BodyReadError> {
    if usize::try_from(body.size_hint().lower()).unwrap_or(usize::MAX) > limit {
        return Err(BodyReadError::Invalid);
    }
    let started = tokio::time::Instant::now();
    let mut stream = body.into_data_stream();
    let mut buffer = BytesMut::new();
    loop {
        let wait_until = started + admission.paced_allowance(buffer.len());
        match tokio::time::timeout_at(wait_until, stream.next()).await {
            Err(_) => return Err(BodyReadError::Timeout),
            Ok(None) => return Ok(buffer.freeze()),
            Ok(Some(Err(_))) => return Err(BodyReadError::Invalid),
            Ok(Some(Ok(chunk))) => {
                if buffer.len().saturating_add(chunk.len()) > limit {
                    return Err(BodyReadError::Invalid);
                }
                buffer.extend_from_slice(&chunk);
            }
        }
    }
}

fn reject(version: Version, error: AppError) -> Response {
    let mut response = error.into_response();
    if matches!(version, Version::HTTP_10 | Version::HTTP_11) {
        // Do not retain or drain an incomplete HTTP/1 body for keep-alive.
        // Connection-specific headers are forbidden on HTTP/2 and HTTP/3.
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

#[cfg(test)]
mod tests;
