use super::*;
use northstar_federation_application::endpoint::HOST_META_PATH;

#[test]
fn host_meta_http_parser_enforces_framing_and_decodes_chunks() {
    let response = parse_http_response(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/jrd+json\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n",
    )
    .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"test");
    assert_eq!(
        response.content_type.as_deref(),
        Some("application/jrd+json")
    );

    for invalid in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\na".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            .as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nbody".as_slice(),
        b"HTTP/1.1 200 OK\r\n folded: value\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\ntoo-long".as_slice(),
    ] {
        assert!(parse_http_response(invalid).is_err());
    }
}

#[test]
fn host_meta_redirects_remain_https_bounded_and_loop_trackable() {
    let current = HttpsLocation {
        host: "example.org".to_owned(),
        port: 443,
        path_and_query: HOST_META_PATH.to_owned(),
    };
    assert_eq!(
        parse_https_redirect(&current, "/metadata.json").unwrap(),
        HttpsLocation {
            host: "example.org".to_owned(),
            port: 443,
            path_and_query: "/metadata.json".to_owned(),
        }
    );
    assert_eq!(
        parse_https_redirect(&current, "https://Meta.Example:8443/host.json?q=1").unwrap(),
        HttpsLocation {
            host: "meta.example".to_owned(),
            port: 8443,
            path_and_query: "/host.json?q=1".to_owned(),
        }
    );
    for invalid in [
        "http://example.org/metadata",
        "https://user@example.org/metadata",
        "https://127.0.0.1/metadata",
        "https://example.org:0/metadata",
    ] {
        assert!(parse_https_redirect(&current, invalid).is_err());
    }
}
