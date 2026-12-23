//! Canonical web origins and loopback origin hosts.

use super::*;

/// Return the canonical serialized origin accepted from a browser `Origin`
/// header or an explicit WebSocket allowlist entry. Only secure origins are
/// accepted outside loopback development hosts.
pub fn canonical_web_origin(value: &str) -> Option<String> {
    if value.is_empty() || value.len() > 2_048 || value.trim() != value || value.contains(',') {
        return None;
    }
    let uri = value.parse::<axum::http::Uri>().ok()?;
    if uri
        .path_and_query()
        .is_some_and(|path| path.as_str() != "/")
    {
        return None;
    }
    canonical_origin_uri(&uri)
}

/// Derive an origin from PUBLIC_URL. A deployment may publish HTTP paths, but
/// browser Origin never contains one, so only scheme/authority participate.
pub fn canonical_public_web_origin(value: &str) -> Option<String> {
    let uri = value.parse::<axum::http::Uri>().ok()?;
    canonical_origin_uri(&uri)
}

/// How a browser request's `Origin` stands against the deployment's web
/// origins: the origin of `PUBLIC_URL` and the exact origins in
/// `WEBSOCKET_ALLOWED_ORIGINS`. A development `PUBLIC_URL` on plain HTTP
/// loopback also admits the other names of the same loopback port. The
/// WebSocket upgrade and BOSH both apply it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebOriginAdmission {
    /// No `Origin` header: a native client, not a cross-origin browser request.
    Absent,
    /// One `Origin` header naming an admitted origin, as the browser sent it.
    Admitted(axum::http::HeaderValue),
    /// Several `Origin` headers, an origin that does not parse, or one that
    /// is not admitted.
    Rejected,
}

/// Judge a request's `Origin` headers against the origin of `public_url` and
/// the configured exact origins.
pub fn admit_web_origin(
    headers: &axum::http::HeaderMap,
    public_url: &str,
    configured_origins: &[String],
) -> WebOriginAdmission {
    let mut origins = headers.get_all(axum::http::header::ORIGIN).iter();
    let origin = match (origins.next(), origins.next()) {
        (None, None) => return WebOriginAdmission::Absent,
        (Some(origin), None) => origin,
        _ => return WebOriginAdmission::Rejected,
    };
    let admitted = origin
        .to_str()
        .ok()
        .and_then(canonical_web_origin)
        .is_some_and(|origin| {
            canonical_public_web_origin(public_url)
                .is_some_and(|public| public == origin || same_loopback_service(&public, &origin))
                || configured_origins
                    .iter()
                    .any(|configured| configured == &origin)
        });
    if admitted {
        WebOriginAdmission::Admitted(origin.clone())
    } else {
        WebOriginAdmission::Rejected
    }
}

/// Whether two canonical origins name the same plain-HTTP port on this
/// machine. A person who opens `http://localhost:8080` on a server whose
/// `PUBLIC_URL` says `http://127.0.0.1:8080` has reached the same listener.
fn same_loopback_service(left: &str, right: &str) -> bool {
    let port = |origin: &str| {
        let authority = origin.strip_prefix("http://")?;
        ["localhost", "127.0.0.1", "[::1]"]
            .iter()
            .find_map(|host| authority.strip_prefix(host))
            .filter(|rest| rest.is_empty() || rest.starts_with(':'))
            .map(str::to_owned)
    };
    port(left).is_some_and(|left| port(right) == Some(left))
}

pub(super) fn canonical_origin_uri(uri: &axum::http::Uri) -> Option<String> {
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let host = authority
        .host()
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(authority.host());
    if host.is_empty() {
        return None;
    }
    if scheme != "https" && !(scheme == "http" && web_origin_host_is_loopback(host)) {
        return None;
    }

    let host = host.to_ascii_lowercase();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let port = authority
        .port()
        .map(|port| port.as_str().parse::<u16>())
        .transpose()
        .ok()?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    match port {
        Some(port) if port != default_port => Some(format!("{scheme}://{host}:{port}")),
        _ => Some(format!("{scheme}://{host}")),
    }
}

pub(super) fn web_origin_host_is_loopback(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == "localhost"
        || host
            .strip_suffix(".localhost")
            .is_some_and(|prefix| !prefix.is_empty())
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}
