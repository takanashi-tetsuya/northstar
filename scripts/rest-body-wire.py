#!/usr/bin/env python3
"""Bounded unauthenticated slow-body regression against the owned lab server."""
import argparse
import json
import socket
import ssl
import sys
import time

from lib.http_response_diagnostics import summarize_http_response

TLS_PORT = None
TLS_CONTEXT = None


def open_socket(port, timeout):
    stream = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    if port == TLS_PORT:
        return TLS_CONTEXT.wrap_socket(stream, server_hostname="localhost")
    return stream


def connect(port, method, path, body=b"{", length=128):
    stream = open_socket(port, 23)
    stream.sendall(f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n".encode() + body)
    return stream


# Through TLS Caddy, Go's server may read the unfinished declared body after
# relaying a complete Connection: close reply, until the 20-second body deadline
# or, after a lost race, with no deadline. For these requests, read the complete
# response, close our TLS side as RFC 9112 section 9.6 asks, and require the
# proxy's close within the same socket timeout. The direct application path
# still requires the application's own EOF.
def read_closed(stream, expected, *, diagnostic_case=None, diagnostic_request="POST /api/v1/login", unfinished_body=False):
    with stream:
        data = bytearray()
        phase = "response"
        try:
            if unfinished_body and isinstance(stream, ssl.SSLSocket):
                while part := stream.recv(65536):
                    data.extend(part)
                    if summarize_http_response((data,))["receive_phase"] == "awaiting_recv_eof":
                        break
                summary = summarize_http_response((data,))
                assert summary["http_response_complete"] and summary["connection_close"], summary
                phase = "close"
                try:
                    raw = stream.unwrap()
                    tail = raw.recv(1)
                    assert tail == b"", tail
                except (BrokenPipeError, ConnectionResetError):
                    pass  # The proxy had closed before our close_notify arrived.
            else:
                while part := stream.recv(65536):
                    data.extend(part)
        except OSError:
            if diagnostic_case is not None:
                try:
                    preview = bytes(data[:512])
                    status_line = preview.split(b"\r\n", 1)[0][:80]
                    print(
                        f"synthetic slow-body admission: case={diagnostic_case} "
                        f"request={diagnostic_request} expected_status={expected} "
                        f"held_incomplete_bodies=8 declared_body_bytes=128 sent_body_bytes=1 "
                        f"transport={'tls' if isinstance(stream, ssl.SSLSocket) else 'tcp'} phase={phase} "
                        f"response_diagnostic={json.dumps(summarize_http_response((data,)), separators=(',', ':'))} "
                        f"partial_status_line_80={status_line!r} partial_reply_prefix_512={preview!r}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:
                    pass  # Preserve the original receive failure if diagnostics fail.
            raise
    assert data.startswith(f"HTTP/1.1 {expected} ".encode()), data[:300]
    assert b"x-request-id:" in data.lower(), data[:300]
    return bytes(data)


def ordinary_json(port):
    # Valid fragmented JSON, rejected by the Credentials schema rather than
    # by the body guard. No account, authentication attempt or DB write.
    with open_socket(port, 3) as stream:
        stream.sendall(b"POST /api/v1/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{")
        time.sleep(0.03)
        stream.sendall(b"}")
        read_closed(stream, 400)


def main():
    global TLS_PORT, TLS_CONTEXT
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--admin-port", type=int, required=True)
    parser.add_argument("--tls", action="store_true", help="use the private fixture TLS certificate on the public port")
    parser.add_argument("--ca-cert", help="trusted certificate for the private TLS fixture")
    args = parser.parse_args()
    assert 0 < args.port < 65536 and 0 < args.admin_port < 65536
    TLS_PORT = args.port if args.tls else None
    if args.tls:
        assert args.ca_cert, "TLS fixture requires its explicit trust root"
        TLS_CONTEXT = ssl.create_default_context(cafile=args.ca_cert)
    ordinary_json(args.port)
    routes = [("POST", "/api/v1/login")] * 4 + [("POST", "/api/v1/passkeys/login/start")] * 2 + [("DELETE", "/api/v1/session")] * 2
    pending = []
    started = time.monotonic()
    try:
        for method, path in routes:
            pending.append(connect(args.port, method, path))
        # Let the fixture TCP relay deliver all eight complete header blocks.
        time.sleep(0.3)
        # The ninth public body is refused at once. The administration
        # listener has its own budget, so its unfinished body is admitted and
        # ends like the held ones, after the minimum-rate grace.
        denied = connect(args.port, "POST", "/api/v1/login")
        denied.settimeout(3)
        reply = read_closed(denied, 429, diagnostic_case="public_tls" if args.tls else "public", unfinished_body=True)
        assert b"retry-after: 1" in reply.lower(), reply
        admitted = connect(args.admin_port, "POST", "/api/v1/login")
        admitted.settimeout(5)
        reply = read_closed(admitted, 408, diagnostic_case="admin", unfinished_body=True)
        assert b'"code":"request_timeout"' in reply, reply
        for index, stream in enumerate(pending, start=1):
            method, path = routes[index - 1]
            diagnostic_case = f"{'public_tls' if args.tls else 'public'}_held_{index}_of_8"
            reply = read_closed(stream, 408, diagnostic_case=diagnostic_case, diagnostic_request=f"{method} {path}", unfinished_body=True)
            assert b'"code":"request_timeout"' in reply, reply
            assert b"connection: close" in reply.lower(), reply
        # One byte of 128 falls below 1 KiB/s once the 2-second grace ends,
        # long before the 15-second absolute deadline.
        elapsed = time.monotonic() - started
        assert 1.8 <= elapsed < 9, elapsed
    finally:
        for stream in pending:
            stream.close()
    ordinary_json(args.port)
    # Cancellation also releases the production permit without waiting for
    # the 2s grace; the subsequent fragmented request has a 3s socket bound.
    cancelled = [connect(args.port, "POST", "/api/v1/login") for _ in range(8)]
    time.sleep(0.1)
    for stream in cancelled:
        stream.close()
    time.sleep(0.3)
    ordinary_json(args.port)
    print(json.dumps({"status": "passed", "incomplete_bodies": 8, "elapsed_seconds": round(elapsed, 2), "separate_admin_budget": "passed", "fragmented_json_and_reclaimed_capacity": "passed", "scope": "real application; private loopback fixture only"}))


if __name__ == "__main__":
    main()
