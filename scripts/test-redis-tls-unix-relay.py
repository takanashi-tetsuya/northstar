#!/usr/bin/env python3
"""A child-owned TLS/mTLS TCP frontend for a private Redis Unix socket.

The cluster fixture deliberately keeps Redis itself off TCP.  This helper is
the narrow transport boundary used when the fixture must still exercise a
``rediss://`` client, certificate validation, and required client
authentication.  It binds ``127.0.0.1:0`` itself, publishes a nonce- and
PID-bound readiness record, and forwards complete byte streams to the exact
private Unix-domain socket supplied by its parent.

It is test infrastructure, not a production Redis proxy.  Its lifetime is
strictly owned by the fixture which started it.

With ``--drop-control <dir>`` it is also the fixture's lossy link (roadmap H,
part 3): the owner arms a rule by renaming ``<name>.rule`` into that private
directory, and the relay then discards the next Redis Pub/Sub message on the
rule's channel whose payload holds every marker.  Redis has already counted
the subscriber, so the publisher sees an ordinary delivery and the receiving
node never sees the envelope: the loss the cluster refill paths repair.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


STOP = threading.Event()
OBSERVATION_LOCK = threading.Lock()
DROP_RULE_LIMIT = 16
DROP_MARKER_LIMIT = 4
DROP_COUNT_LIMIT = 8


class RespIncomplete(Exception):
    """The buffer ends inside a RESP value; wait for more bytes."""


def resp_value_end(buffer: bytes | bytearray, start: int) -> int:
    """Return the offset just after the RESP2/RESP3 value at ``start``."""

    if start >= len(buffer):
        raise RespIncomplete
    kind = buffer[start]
    line_end = buffer.find(b"\r\n", start + 1)
    if line_end < 0:
        raise RespIncomplete
    after = line_end + 2
    if kind in b"+-:_,#(":
        return after
    try:
        length = int(buffer[start + 1:line_end])
    except ValueError as error:
        raise ValueError("malformed RESP length") from error
    if kind in b"$!=":
        if length < 0:
            return after
        end = after + length + 2
        if len(buffer) < end:
            raise RespIncomplete
        if buffer[end - 2:end] != b"\r\n":
            raise ValueError("malformed RESP bulk terminator")
        return end
    if kind in b"*>~%|":
        position = after
        for _ in range(max(length, 0) * (2 if kind in b"%|" else 1)):
            position = resp_value_end(buffer, position)
        return position
    raise ValueError("unknown RESP type")


def pubsub_message(frame: bytes) -> tuple[bytes, bytes] | None:
    """The channel and payload of a Pub/Sub ``message`` or ``pmessage`` push."""

    if frame[:1] not in (b"*", b">"):
        return None
    line_end = frame.find(b"\r\n")
    items = []
    position = line_end + 2
    for _ in range(max(int(frame[1:line_end]), 0)):
        if frame[position:position + 1] != b"$":
            return None
        header_end = frame.find(b"\r\n", position)
        length = int(frame[position + 1:header_end])
        if length < 0:
            return None
        start = header_end + 2
        items.append(frame[start:start + length])
        position = start + length + 2
    if len(items) == 3 and items[0] == b"message":
        return items[1], items[2]
    if len(items) == 4 and items[0] == b"pmessage":
        return items[2], items[3]
    return None


def write_control_record(path: Path, record: dict) -> None:
    """Publish one acknowledgement atomically for the fixture owner."""

    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(record, separators=(",", ":")) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def parse_drop_rule(name: str, raw: bytes) -> dict:
    if not 1 <= len(name) <= 64 or any(
        character not in "abcdefghijklmnopqrstuvwxyz0123456789-" for character in name
    ):
        raise ValueError("drop rule name must be 1-64 lowercase alphanumeric/hyphen characters")
    rule = json.loads(raw)
    if not isinstance(rule, dict) or set(rule) - {"channel", "markers", "count"}:
        raise ValueError("drop rule must be an object with channel, markers and count")
    channel, markers, count = rule.get("channel"), rule.get("markers"), rule.get("count", 1)
    if not isinstance(channel, str) or not 1 <= len(channel) <= 256 or not channel.isprintable():
        raise ValueError("drop rule channel must be 1-256 printable characters")
    if (
        not isinstance(markers, list)
        or not 1 <= len(markers) <= DROP_MARKER_LIMIT
        or not all(isinstance(marker, str) and 1 <= len(marker) <= 128 for marker in markers)
    ):
        raise ValueError(f"drop rule needs 1-{DROP_MARKER_LIMIT} markers of 1-128 characters")
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= DROP_COUNT_LIMIT:
        raise ValueError(f"drop rule count must be 1-{DROP_COUNT_LIMIT}")
    return {
        "channel": channel.encode(),
        "markers": [marker.encode() for marker in markers],
        "count": count,
        "dropped": 0,
    }


class DropRules:
    """Loss rules armed by the fixture owner through a private directory.

    ``<name>.rule`` (JSON: ``channel``, ``markers`` and optional ``count``,
    default 1) is acknowledged with ``<name>.armed`` or ``<name>.rejected``.
    The relay discards the first ``count`` Pub/Sub messages on ``channel``
    whose payload contains every marker and then writes ``<name>.dropped``.
    """

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.lock = threading.Lock()
        self.rules: dict[str, dict] = {}
        self.seen: set[str] = set()

    def scan(self) -> None:
        for path in sorted(self.directory.glob("*.rule")):
            name = path.name[: -len(".rule")]
            if name in self.seen:
                continue
            self.seen.add(name)
            try:
                rule = parse_drop_rule(name, path.read_bytes())
                with self.lock:
                    if len(self.rules) >= DROP_RULE_LIMIT:
                        raise ValueError(f"at most {DROP_RULE_LIMIT} drop rules may be armed")
                    self.rules[name] = rule
            except (OSError, ValueError) as error:
                if name.replace("-", "").isalnum() and len(name) <= 64:
                    write_control_record(
                        self.directory / f"{name}.rejected", {"name": name, "reason": str(error)}
                    )
                continue
            write_control_record(self.directory / f"{name}.armed", {"name": name})

    def run(self) -> None:
        while not STOP.is_set():
            try:
                self.scan()
            except OSError:
                pass
            time.sleep(0.02)

    def consume(self, frame: bytes) -> bool:
        """Whether ``frame`` is a message an armed rule discards."""

        with self.lock:
            if not self.rules:
                return False
        message = pubsub_message(frame)
        if message is None:
            return False
        channel, payload = message
        finished = None
        with self.lock:
            for name, rule in self.rules.items():
                if rule["channel"] == channel and all(
                    marker in payload for marker in rule["markers"]
                ):
                    rule["dropped"] += 1
                    if rule["dropped"] >= rule["count"]:
                        del self.rules[name]
                        finished = (name, rule["dropped"])
                    break
            else:
                return False
        if finished is not None:
            name, dropped = finished
            write_control_record(
                self.directory / f"{name}.dropped",
                {"name": name, "channel": channel.decode(errors="replace"), "dropped": dropped},
            )
        with OBSERVATION_LOCK:
            print(json.dumps({"event": "redis_pubsub_message_dropped"}), flush=True)
        return True


def publish_readiness(path: Path, nonce: str, purpose: str, port: int) -> None:
    """Atomically publish the same contract used by Northstar test listeners."""

    if not path.parent.is_dir():
        raise RuntimeError(f"readiness parent directory does not exist: {path.parent}")
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(
                {
                    "version": 1,
                    "instance_nonce": nonce,
                    "pid": os.getpid(),
                    "listeners": {purpose: f"127.0.0.1:{port}"},
                },
                output,
                separators=(",", ":"),
            )
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        # `link` is create-only: unlike `replace`, it cannot overwrite a
        # record planted between any parent-side cleanup and this child's
        # publication.  The fixture's verifier consequently sees either this
        # exact PID/nonce record or a hard failure, never a substituted file.
        os.link(temporary, path)
        os.unlink(temporary)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def copy_stream(source: socket.socket, destination: socket.socket) -> None:
    """Forward one half of a stream and preserve ordered EOF propagation."""

    try:
        while not STOP.is_set():
            payload = source.recv(65536)
            if not payload:
                break
            destination.sendall(payload)
    except (ssl.SSLError, OSError):
        pass
    finally:
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def copy_resp_stream(source: socket.socket, destination: socket.socket, rules: DropRules) -> None:
    """Forward Redis replies value by value so an armed rule can drop one."""

    pending = bytearray()
    passthrough = False
    try:
        while not STOP.is_set():
            payload = source.recv(65536)
            if not payload:
                break
            if passthrough:
                destination.sendall(payload)
                continue
            pending.extend(payload)
            output = bytearray()
            position = 0
            try:
                while position < len(pending):
                    end = resp_value_end(pending, position)
                    frame = bytes(pending[position:end])
                    if not rules.consume(frame):
                        output.extend(frame)
                    position = end
            except RespIncomplete:
                pass
            except ValueError:
                # Never guess value boundaries in a stream that is not RESP:
                # stop filtering this connection and forward it unchanged.
                passthrough = True
                output.extend(pending[position:])
                position = len(pending)
                with OBSERVATION_LOCK:
                    print(json.dumps({"event": "redis_drop_filter_passthrough"}), flush=True)
            del pending[:position]
            if output:
                destination.sendall(output)
    except (ssl.SSLError, OSError):
        pass
    finally:
        try:
            if pending:
                destination.sendall(pending)
        except (ssl.SSLError, OSError):
            pass
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def serve_connection(
    raw_client: socket.socket,
    context: ssl.SSLContext,
    unix_socket: str,
    rules: DropRules | None = None,
) -> None:
    """Authenticate a TLS peer before opening its disposable Unix-socket path."""

    with raw_client:
        try:
            with context.wrap_socket(raw_client, server_side=True) as client:
                upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    upstream.connect(unix_socket)
                    with upstream:
                        client_to_upstream = threading.Thread(
                            target=copy_stream,
                            args=(client, upstream),
                            daemon=True,
                        )
                        upstream_to_client = threading.Thread(
                            target=copy_stream if rules is None else copy_resp_stream,
                            args=(upstream, client) if rules is None else (upstream, client, rules),
                            daemon=True,
                        )
                        client_to_upstream.start()
                        upstream_to_client.start()
                        client_to_upstream.join()
                        upstream_to_client.join()
                finally:
                    upstream.close()
        except ssl.SSLError as error:
            # Missing or untrusted client certificates are expected negative
            # cases. Emit only fixed OpenSSL reason identifiers, never the
            # exception text, peer data, certificates, or application bytes.
            reason = getattr(error, "reason", "OTHER_TLS_ERROR")
            if reason not in {
                "SSLV3_ALERT_BAD_CERTIFICATE", "TLS_ALERT_BAD_CERTIFICATE",
                "TLSV1_ALERT_UNKNOWN_CA",
                "CERTIFICATE_VERIFY_FAILED", "PEER_DID_NOT_RETURN_A_CERTIFICATE",
            }:
                reason = "OTHER_TLS_ERROR"
            verify_code = getattr(error, "verify_code", None)
            with OBSERVATION_LOCK:
                print(json.dumps({
                    "event": "redis_tls_handshake_rejected",
                    "reason": reason,
                    "verify_code": verify_code if isinstance(verify_code, int) else None,
                }, separators=(",", ":")), flush=True)
            return
        except OSError:
            return


def make_context(certificate: str, private_key: str, ca_certificate: str, client_auth: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, private_key)
    context.load_verify_locations(cafile=ca_certificate)
    context.verify_mode = (
        ssl.CERT_REQUIRED if client_auth == "required" else ssl.CERT_OPTIONAL
    )
    return context


def validate_arguments(arguments: argparse.Namespace) -> None:
    if not 16 <= len(arguments.nonce) <= 128 or any(
        character not in "0123456789abcdef" for character in arguments.nonce
    ):
        raise ValueError("relay readiness nonce must be 16-128 lowercase hexadecimal characters")
    if not arguments.purpose.replace("-", "").isalnum() or not arguments.purpose.islower():
        raise ValueError("relay purpose must be canonical lowercase alphanumeric/hyphen")
    if not Path(arguments.unix_socket).is_socket():
        raise ValueError("Redis relay target is not an existing Unix-domain socket")
    if arguments.drop_control is not None:
        control = Path(arguments.drop_control)
        if not control.is_dir() or control.is_symlink() or control.stat().st_mode & 0o077:
            raise ValueError("Redis relay drop control must be a private directory")
    for label, value in (
        ("certificate", arguments.certificate),
        ("private key", arguments.private_key),
        ("CA certificate", arguments.ca_certificate),
    ):
        if not Path(value).is_file():
            raise ValueError(f"Redis relay {label} is not a regular file")


def run(arguments: argparse.Namespace) -> int:
    validate_arguments(arguments)
    context = make_context(
        arguments.certificate,
        arguments.private_key,
        arguments.ca_certificate,
        arguments.client_auth,
    )
    rules = None
    if arguments.drop_control is not None:
        rules = DropRules(Path(arguments.drop_control))
        threading.Thread(target=rules.run, daemon=True).start()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(128)
    listener.settimeout(0.25)
    port = listener.getsockname()[1]
    publish_readiness(Path(arguments.readiness_file), arguments.nonce, arguments.purpose, port)
    print(
        f"redis-tls-unix-relay-ready purpose={arguments.purpose} listener=127.0.0.1:{port}",
        flush=True,
    )
    try:
        while not STOP.is_set():
            try:
                client, _address = listener.accept()
            except TimeoutError:
                continue
            thread = threading.Thread(
                target=serve_connection,
                args=(client, context, arguments.unix_socket, rules),
                daemon=True,
            )
            thread.start()
    finally:
        listener.close()
    return 0


def openssl(*arguments: str) -> None:
    subprocess.run(
        ["openssl", *arguments],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def resp_push(*items: bytes, kind: bytes = b"*") -> bytes:
    frame = kind + str(len(items)).encode() + b"\r\n"
    for item in items:
        frame += b"$" + str(len(item)).encode() + b"\r\n" + item + b"\r\n"
    return frame


def wait_for_path(path: Path, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() >= deadline:
            raise RuntimeError(f"relay did not publish {path.name} within {timeout} seconds")
        time.sleep(0.01)


def arm_drop_rule(control: Path, name: str, rule: dict) -> None:
    temporary = control / f".{name}.rule.tmp"
    temporary.write_text(json.dumps(rule), encoding="utf-8")
    os.replace(temporary, control / f"{name}.rule")


def self_test_drop_rules(
    command: list[str], directory: Path, trusted: ssl.SSLContext
) -> None:
    """A lossy relay discards exactly the armed message and nothing else."""

    if resp_value_end(b"*2\r\n$3\r\nfoo\r\n*1\r\n:1\r\n", 0) != 21:
        raise RuntimeError("nested RESP array length was misparsed")
    for partial in (b"*3\r\n$7\r\nmess", b"$5\r\nab", b"+O"):
        try:
            resp_value_end(partial, 0)
        except RespIncomplete:
            pass
        else:
            raise RuntimeError("partial RESP value was reported complete")
    control = directory / "drop-control"
    control.mkdir(mode=0o700)
    readiness_file = directory / "drop.ready.json"
    relay = subprocess.Popen(
        [
            *command[:2],
            "--readiness-file", str(readiness_file),
            *command[4:6],
            "--purpose", "redis-relay-drop-self-test",
            *command[8:],
            "--drop-control", str(control),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_for_path(readiness_file, 5)
        record = json.loads(readiness_file.read_text(encoding="utf-8"))
        if record.get("pid") != relay.pid:
            raise RuntimeError("drop relay readiness PID did not match child")
        port = int(record["listeners"]["redis-relay-drop-self-test"].rpartition(":")[2])
        arm_drop_rule(control, "bad-rule", {"channel": "node:b", "markers": []})
        wait_for_path(control / "bad-rule.rejected", 5)
        arm_drop_rule(
            control,
            "lose-once",
            {"channel": "northstar:test:node:b", "markers": ["LOSE-ME", "second"]},
        )
        wait_for_path(control / "lose-once.armed", 5)
        kept_first = resp_push(b"message", b"northstar:test:node:b", b'{"stanza":"keep"}')
        lost = resp_push(b"message", b"northstar:test:node:b", b'{"stanza":"LOSE-ME second"}')
        other_channel = resp_push(b"message", b"northstar:test:node:a", b'{"stanza":"LOSE-ME second"}')
        after_rule = resp_push(b"message", b"northstar:test:node:b", b'{"stanza":"LOSE-ME second again"}')
        nested = b"*2\r\n$3\r\nfoo\r\n*1\r\n:1\r\n"
        resp3 = resp_push(b"message", b"northstar:test:node:a", b"resp3", kind=b">")
        stream = kept_first + lost + other_channel + b"+OK\r\n" + after_rule + nested + resp3
        expected = kept_first + other_channel + b"+OK\r\n" + after_rule + nested + resp3
        with socket.create_connection(("127.0.0.1", port), timeout=3) as raw_client:
            with trusted.wrap_socket(raw_client, server_hostname="localhost") as client:
                # Small writes make the relay reassemble values split across reads.
                for offset in range(0, len(stream), 7):
                    client.sendall(stream[offset:offset + 7])
                received = bytearray()
                while len(received) < len(expected):
                    part = client.recv(len(expected) - len(received))
                    if not part:
                        raise RuntimeError("drop relay closed before the kept values arrived")
                    received.extend(part)
                if bytes(received) != expected:
                    raise RuntimeError("drop relay changed a value other than the armed message")
        wait_for_path(control / "lose-once.dropped", 5)
        dropped = json.loads((control / "lose-once.dropped").read_text(encoding="utf-8"))
        if dropped != {"name": "lose-once", "channel": "northstar:test:node:b", "dropped": 1}:
            raise RuntimeError(f"drop relay reported the wrong loss: {dropped}")
    finally:
        if relay.poll() is None:
            relay.terminate()
            try:
                relay.wait(timeout=5)
            except subprocess.TimeoutExpired:
                relay.kill()
                relay.wait(timeout=5)


def self_test() -> None:
    """Cover readiness, mTLS admission, byte forwarding, and scoped shutdown."""

    with tempfile.TemporaryDirectory(prefix="northstar-redis-tls-relay-test-") as raw_directory:
        directory = Path(raw_directory)
        unix_socket = directory / "redis.sock"
        ca_key = directory / "ca.key"
        ca_certificate = directory / "ca.crt"
        server_key = directory / "server.key"
        server_csr = directory / "server.csr"
        server_certificate = directory / "server.crt"
        client_key = directory / "client.key"
        client_csr = directory / "client.csr"
        client_certificate = directory / "client.crt"
        readiness_file = directory / "ready.json"
        stop_echo = threading.Event()
        echo_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        echo_listener.bind(str(unix_socket))
        echo_listener.listen(8)
        echo_listener.settimeout(0.1)

        def echo_server() -> None:
            while not stop_echo.is_set():
                try:
                    connection, _ = echo_listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    # The fixture owner closes the listener to wake a blocked
                    # accept during orderly teardown.  That is not a relay
                    # failure; any other error remains visible to the test.
                    if stop_echo.is_set():
                        break
                    raise
                with connection:
                    while True:
                        payload = connection.recv(65536)
                        if not payload:
                            break
                        connection.sendall(payload)

        echo_thread = threading.Thread(target=echo_server, daemon=True)
        echo_thread.start()
        openssl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=Northstar Relay Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", str(ca_key), "-out", str(ca_certificate),
        )
        openssl(
            "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost",
            "-keyout", str(server_key), "-out", str(server_csr),
        )
        openssl(
            "x509", "-req", "-days", "1", "-in", str(server_csr),
            "-CA", str(ca_certificate), "-CAkey", str(ca_key), "-CAcreateserial",
            "-copy_extensions", "copy", "-out", str(server_certificate),
        )
        openssl(
            "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=relay-client",
            "-keyout", str(client_key), "-out", str(client_csr),
        )
        openssl(
            "x509", "-req", "-days", "1", "-in", str(client_csr),
            "-CA", str(ca_certificate), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(client_certificate),
        )
        command = [
            sys.executable,
            __file__,
            "--readiness-file", str(readiness_file),
            "--nonce", "0123456789abcdef",
            "--purpose", "redis-relay-self-test",
            "--unix-socket", str(unix_socket),
            "--certificate", str(server_certificate),
            "--private-key", str(server_key),
            "--ca-certificate", str(ca_certificate),
            "--client-auth", "required",
        ]
        relay = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 5
            while not readiness_file.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            if not readiness_file.exists():
                if relay.poll() is None:
                    relay.terminate()
                    try:
                        _stdout, stderr = relay.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        relay.kill()
                        _stdout, stderr = relay.communicate(timeout=5)
                else:
                    _stdout, stderr = relay.communicate(timeout=1)
                raise RuntimeError(
                    "relay did not publish readiness within its bounded startup window: "
                    f"{stderr[-4096:]}"
                )
            record = json.loads(readiness_file.read_text(encoding="utf-8"))
            if record.get("pid") != relay.pid:
                raise RuntimeError("relay readiness PID did not match child")
            address = record.get("listeners", {}).get("redis-relay-self-test", "")
            host, separator, raw_port = address.rpartition(":")
            if host != "127.0.0.1" or not separator or not raw_port.isdigit():
                raise RuntimeError("relay readiness address was invalid")
            port = int(raw_port)
            trusted = ssl.create_default_context(cafile=str(ca_certificate))
            trusted.load_cert_chain(str(client_certificate), str(client_key))
            with socket.create_connection((host, port), timeout=3) as raw_client:
                with trusted.wrap_socket(raw_client, server_hostname="localhost") as client:
                    payload = os.urandom(131_072)
                    client.sendall(payload)
                    received = bytearray()
                    while len(received) < len(payload):
                        part = client.recv(len(payload) - len(received))
                        if not part:
                            raise RuntimeError("relay closed before the echoed payload arrived")
                        received.extend(part)
                    if bytes(received) != payload:
                        raise RuntimeError("relay changed or reordered a TLS stream")
            untrusted = ssl.create_default_context(cafile=str(ca_certificate))
            try:
                with socket.create_connection((host, port), timeout=3) as raw_client:
                    with untrusted.wrap_socket(raw_client, server_hostname="localhost") as client:
                        client.sendall(b"must-be-rejected")
                        client.recv(1)
            except (ssl.SSLError, OSError):
                pass
            else:
                raise RuntimeError("required mTLS relay accepted a client without a certificate")

            collision = directory / "collision.ready.json"
            collision.write_text("sentinel\n", encoding="utf-8")
            try:
                publish_readiness(collision, "0123456789abcdef", "redis-relay-collision", port)
            except FileExistsError:
                pass
            else:
                raise RuntimeError("create-only readiness publication overwrote an existing record")
            if collision.read_text(encoding="utf-8") != "sentinel\n":
                raise RuntimeError("create-only readiness publication changed an existing record")
            self_test_drop_rules(command, directory, trusted)
        finally:
            if relay.poll() is None:
                relay.terminate()
                try:
                    relay.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    relay.kill()
                    relay.wait(timeout=5)
            stop_echo.set()
            echo_listener.close()
            echo_thread.join(1)


def main(argv: list[str]) -> int:
    if argv == ["--self-test"]:
        self_test()
        print("test Redis TLS Unix relay self-test PASS")
        return 0
    parser = argparse.ArgumentParser()
    parser.add_argument("--readiness-file", required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--purpose", required=True)
    parser.add_argument("--unix-socket", required=True)
    parser.add_argument("--certificate", required=True)
    parser.add_argument("--private-key", required=True)
    parser.add_argument("--ca-certificate", required=True)
    parser.add_argument("--client-auth", choices=("required", "optional"), required=True)
    parser.add_argument("--drop-control")
    arguments = parser.parse_args(argv)

    def stop(_signal: int, _frame: object) -> None:
        STOP.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    return run(arguments)


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, RuntimeError, ValueError) as error:
        print(f"test Redis TLS Unix relay failed: {error}", file=sys.stderr)
        raise SystemExit(1)
