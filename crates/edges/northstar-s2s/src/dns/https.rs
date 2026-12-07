//! The HTTP/1.x framing of a XEP-0487 host-meta fetch: the bounded response
//! parser (Content-Length or chunked bodies) and HTTPS-only redirects.

use anyhow::{Context, Result};
use northstar_federation_application::endpoint::{
    HOST_META_MAX_BODY_BYTES, HOST_META_MAX_HEADER_BYTES,
};
use std::net::IpAddr;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct HttpsLocation {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

pub fn parse_https_redirect(current: &HttpsLocation, value: &str) -> Result<HttpsLocation> {
    if value.len() > 4_096 || value.bytes().any(|byte| byte.is_ascii_control()) {
        anyhow::bail!("XEP-0487 redirect Location is invalid or too long");
    }
    if value.starts_with('/') {
        return Ok(HttpsLocation {
            host: current.host.clone(),
            port: current.port,
            path_and_query: value.to_owned(),
        });
    }
    let remainder = value
        .strip_prefix("https://")
        .context("XEP-0487 redirects must retain HTTPS")?;
    let (authority, path_and_query) =
        remainder
            .split_once('/')
            .map_or((remainder, "/"), |(authority, path)| {
                (
                    authority,
                    value.get(value.len() - path.len() - 1..).unwrap_or("/"),
                )
            });
    if authority.is_empty() || authority.contains(['@', '[', ']']) {
        anyhow::bail!("XEP-0487 redirect authority is invalid");
    }
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .context("XEP-0487 redirect port is invalid")?;
        (host, port)
    } else {
        (authority, 443)
    };
    let host = northstar_xmpp_types::jid::domain_to_ascii(host)
        .context("XEP-0487 redirect host is not a valid domain")?;
    if host.parse::<IpAddr>().is_ok() || path_and_query.len() > 4_096 {
        anyhow::bail!("XEP-0487 redirect host or path is not policy-compliant");
    }
    Ok(HttpsLocation {
        host,
        port,
        path_and_query: path_and_query.to_owned(),
    })
}

pub fn parse_http_response(response: &[u8]) -> Result<HttpResponse> {
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
        .context("XEP-0487 HTTPS response has no complete header block")?;
    if header_end > HOST_META_MAX_HEADER_BYTES {
        anyhow::bail!("XEP-0487 HTTPS response headers exceed their size limit");
    }
    let header = std::str::from_utf8(&response[..header_end])
        .context("XEP-0487 HTTPS response headers are not UTF-8")?;
    if header
        .chars()
        .any(|character| character.is_control() && !matches!(character, '\r' | '\n' | '\t'))
    {
        anyhow::bail!("XEP-0487 HTTPS response headers contain control characters");
    }
    let mut lines = header[..header.len() - 4].split("\r\n");
    let status_line = lines.next().context("XEP-0487 HTTP status is absent")?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or_default();
    let status = status_parts
        .next()
        .and_then(|status| status.parse::<u16>().ok())
        .filter(|status| (100..=599).contains(status))
        .context("XEP-0487 HTTP status is malformed")?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        anyhow::bail!("XEP-0487 endpoint did not return HTTP/1.x");
    }

    let mut content_type = None;
    let mut location = None;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        if line.starts_with([' ', '\t']) {
            anyhow::bail!("XEP-0487 HTTP response uses obsolete folded headers");
        }
        let (name, value) = line
            .split_once(':')
            .context("XEP-0487 HTTP response contains a malformed header")?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            anyhow::bail!("XEP-0487 HTTP response contains an invalid header name");
        }
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-type" => set_unique_header(&mut content_type, value, "Content-Type")?,
            "location" => set_unique_header(&mut location, value, "Location")?,
            "content-length" => {
                let parsed = value
                    .parse::<usize>()
                    .ok()
                    .filter(|length| *length <= HOST_META_MAX_BODY_BYTES)
                    .context("XEP-0487 Content-Length is invalid or too large")?;
                if content_length
                    .replace(parsed)
                    .is_some_and(|old| old != parsed)
                {
                    anyhow::bail!("XEP-0487 response has conflicting Content-Length headers");
                }
            }
            "transfer-encoding" => {
                if !value.eq_ignore_ascii_case("chunked") || chunked {
                    anyhow::bail!("XEP-0487 response uses an unsupported Transfer-Encoding");
                }
                chunked = true;
            }
            _ => {}
        }
    }
    if chunked && content_length.is_some() {
        anyhow::bail!("XEP-0487 response ambiguously combines framing headers");
    }
    let encoded_body = &response[header_end..];
    let body = if chunked {
        decode_chunked_body(encoded_body)?
    } else if let Some(content_length) = content_length {
        if encoded_body.len() != content_length {
            anyhow::bail!("XEP-0487 response body length does not match Content-Length");
        }
        encoded_body.to_vec()
    } else {
        if encoded_body.len() > HOST_META_MAX_BODY_BYTES {
            anyhow::bail!("XEP-0487 response body exceeds its size limit");
        }
        encoded_body.to_vec()
    };
    Ok(HttpResponse {
        status,
        content_type,
        location,
        body,
    })
}

pub fn set_unique_header(target: &mut Option<String>, value: &str, name: &str) -> Result<()> {
    if target.replace(value.to_owned()).is_some() {
        anyhow::bail!("XEP-0487 response has duplicate {name} headers");
    }
    Ok(())
}

pub fn decode_chunked_body(mut encoded: &[u8]) -> Result<Vec<u8>> {
    let mut decoded = Vec::new();
    loop {
        let line_end = encoded
            .windows(2)
            .position(|window| window == b"\r\n")
            .context("XEP-0487 chunk size line is incomplete")?;
        if line_end > 128 {
            anyhow::bail!("XEP-0487 chunk size line is too long");
        }
        let size_text = std::str::from_utf8(&encoded[..line_end])
            .context("XEP-0487 chunk size is not ASCII")?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or_default(), 16)
            .context("XEP-0487 chunk size is invalid")?;
        encoded = &encoded[line_end + 2..];
        if size == 0 {
            // A zero chunk is followed by an optional bounded trailer block.
            if encoded == b"\r\n"
                || (encoded.ends_with(b"\r\n\r\n") && encoded.len() <= HOST_META_MAX_HEADER_BYTES)
            {
                return Ok(decoded);
            }
            anyhow::bail!("XEP-0487 chunk trailers are malformed or too large");
        }
        if size > HOST_META_MAX_BODY_BYTES.saturating_sub(decoded.len())
            || encoded.len() < size + 2
            || &encoded[size..size + 2] != b"\r\n"
        {
            anyhow::bail!("XEP-0487 chunk data is truncated or too large");
        }
        decoded.extend_from_slice(&encoded[..size]);
        encoded = &encoded[size + 2..];
    }
}

#[cfg(test)]
mod tests;
