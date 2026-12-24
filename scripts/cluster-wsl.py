#!/usr/bin/env python3
"""Two-node Redis routing test for Northstar's experimental cluster layer."""

from __future__ import annotations

import importlib.util
import base64
import hashlib
import os
import pathlib
import re
import signal
import socket
import json
import math
import select
import subprocess
import sys
import time
import tempfile
import urllib.error
import urllib.request
import uuid
from collections import deque
from contextlib import contextmanager
from html import escape
import xml.etree.ElementTree as ET
from xml.parsers import expat


ROOT = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("northstar_integration", ROOT / "integration-wsl.py")
fixture = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(fixture)

DOMAIN = "cluster.localhost"
PASSWORD = "cluster-password-123"
ALICE = "alice_cluster"
BOB = "bob_cluster"
CAROL = "carol_cluster"
HTTP_A = int(os.environ.get("NORTHSTAR_CLUSTER_HTTP_A", "18581"))
HTTP_B = int(os.environ.get("NORTHSTAR_CLUSTER_HTTP_B", "18582"))
XMPP_A = int(os.environ.get("NORTHSTAR_CLUSTER_XMPP_A", "16522"))
XMPP_B = int(os.environ.get("NORTHSTAR_CLUSTER_XMPP_B", "16523"))
METRICS_A = int(os.environ.get("NORTHSTAR_CLUSTER_METRICS_A", "0"))
METRICS_B = int(os.environ.get("NORTHSTAR_CLUSTER_METRICS_B", "0"))
REDIS_PORT = int(os.environ.get("NORTHSTAR_CLUSTER_REDIS_PORT", "0"))
REDIS_PASSWORD = os.environ.get("NORTHSTAR_CLUSTER_REDIS_PASSWORD", "")
REDIS_PID = int(os.environ.get("NORTHSTAR_CLUSTER_REDIS_PID", "0"))
REDIS_CA = os.environ.get("NORTHSTAR_CLUSTER_REDIS_CA", "")
REDIS_CERT = os.environ.get("NORTHSTAR_CLUSTER_REDIS_CERT", "")
REDIS_KEY = os.environ.get("NORTHSTAR_CLUSTER_REDIS_KEY", "")
LOG_B = os.environ.get("NORTHSTAR_CLUSTER_LOG_B", "")
SCHEMA = os.environ.get("NORTHSTAR_CLUSTER_SCHEMA", "")
PID_B = int(os.environ.get("NORTHSTAR_CLUSTER_PID_B", "0"))
NODE_B_PRIVATE_KEY_DER = os.environ.get("NORTHSTAR_CLUSTER_NODE_B_PRIVATE_KEY_DER", "")


def repository_cluster_protocol_version() -> str:
    """Read the exact cluster wire version the fixture's binary must expose.

    The test deliberately mutates Redis heartbeats to exercise old/new-peer
    rejection.  Keeping an independent literal here previously allowed the
    fixture to drift from the Rust contract and turn a compatibility check
    into a false observation.  The live heartbeat is checked against this
    source contract before any mutation, so a stale binary also fails closed.
    """

    source = ROOT.parent / "crates" / "edges" / "northstar-cluster" / "src" / "lib.rs"
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as error:
        raise RuntimeError(f"cannot read cluster protocol contract: {source}") from error
    match = re.search(
        r'^const NODE_PROTOCOL_VERSION: &str = "([0-9]+)";$',
        text,
        flags=re.MULTILINE,
    )
    if match is None or int(match.group(1)) < 1:
        raise RuntimeError("cluster protocol contract is missing or invalid")
    return match.group(1)


CLUSTER_PROTOCOL_VERSION = repository_cluster_protocol_version()


def repository_exact_message_delivery_version() -> str:
    """Read the exact message delivery contract version (S50, C5-21).

    Message payloads that name an exact route or an initial spool reservation
    use this version instead of the node protocol version, so the ACK probe
    reads it from the Rust contract rather than keeping its own literal.
    """

    source = ROOT.parent / "crates" / "edges" / "northstar-cluster" / "src" / "delivery_contract.rs"
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as error:
        raise RuntimeError(f"cannot read cluster delivery contract: {source}") from error
    match = re.search(
        r'^pub\(super\) const EXACT_MESSAGE_DELIVERY_VERSION: &str = "([0-9]+)";$',
        text,
        flags=re.MULTILINE,
    )
    if match is None or int(match.group(1)) <= int(CLUSTER_PROTOCOL_VERSION):
        raise RuntimeError("exact message delivery contract is missing or invalid")
    return match.group(1)


EXACT_MESSAGE_DELIVERY_VERSION = repository_exact_message_delivery_version()

SM_NAMESPACE = "urn:xmpp:sm:3"
SASL2_NAMESPACE = "urn:xmpp:sasl:2"
STREAM_NAMESPACE = "http://etherx.jabber.org/streams"


def split_protocol_elements(frame: str) -> list[str]:
    """Keep original XML spelling while preserving every coframed element.

    SASL2 sends success and features without restarting the stream. A resumed
    response may also share a WebSocket frame with replayed stanzas. Parsing
    each top-level element avoids dropping either sibling or rewriting the
    quote/namespace spelling used by the existing fixture's assertions.
    """

    if len(frame.encode("utf-8")) > 2 * 1024 * 1024:
        raise RuntimeError("cluster protocol frame exceeds the fixture byte limit")
    raw = (f"<fixture xmlns:stream='{STREAM_NAMESPACE}'>" + frame + "</fixture>").encode()
    parser = expat.ParserCreate()
    depth = 0
    start = 0
    self_closing = False
    elements = []

    def reject_declaration(*_arguments):
        raise ValueError("XML declarations are not protocol elements")

    def on_start(_name, _attributes):
        nonlocal depth, start, self_closing
        if depth == 1:
            start = parser.CurrentByteIndex
            opening = re.match(br"<(?:[^>\"']|\"[^\"]*\"|'[^']*')*>" , raw[start:])
            if opening is None:
                raise ValueError("missing element opening tag")
            self_closing = opening.group().endswith(b"/>")
        depth += 1

    def on_end(_name):
        nonlocal depth
        depth -= 1
        if depth == 1:
            end = parser.CurrentByteIndex
            if not self_closing:
                end = raw.index(b">", end) + 1
            elements.append(raw[start:end].decode("utf-8"))
            if len(elements) > 256:
                raise ValueError("too many protocol elements")

    def on_text(value):
        if depth == 1 and value.strip():
            raise ValueError("text outside protocol elements")

    parser.StartElementHandler = on_start
    parser.EndElementHandler = on_end
    parser.CharacterDataHandler = on_text
    parser.StartDoctypeDeclHandler = reject_declaration
    parser.EntityDeclHandler = reject_declaration
    parser.ProcessingInstructionHandler = reject_declaration
    try:
        parser.Parse(raw, True)
        if not elements:
            raise ValueError("no protocol elements")
    except (expat.ExpatError, ValueError, UnicodeError):
        # Never attach the received frame: SM IDs are bearer credentials.
        raise RuntimeError("invalid cluster protocol XML frame") from None
    return elements


def protocol_element(frame: str) -> ET.Element:
    try:
        root = ET.fromstring(f"<fixture xmlns:stream='{STREAM_NAMESPACE}'>{frame}</fixture>")
        if len(root) != 1:
            raise ValueError("expected one protocol element")
        return root[0]
    except (ET.ParseError, ValueError):
        raise RuntimeError("invalid cluster protocol XML element") from None


class DeviceXmppWebSocket(fixture.XmppWebSocket):
    """Local SASL2 adapter retaining the fixture's exact RFC 6120 resource.

    A stable authenticated user-agent makes SM resumable under the production
    same-device default. No Bind2, inline SM, or replacement presence is sent.
    All protocol reads retain the constructor's existing ten-second budget.
    """

    def __init__(self, username, password, resource, *, device_id, resume=None):
        try:
            parsed_device = uuid.UUID(device_id)
            if parsed_device.int == 0 or str(parsed_device) != device_id:
                raise ValueError("noncanonical device ID")
        except (ValueError, AttributeError, TypeError):
            raise RuntimeError("cluster device ID must be a canonical non-nil UUID") from None
        self.device_id = device_id
        self._protocol_frames = deque()
        super().__init__(username, password, resource, resume=resume, device_id=device_id)

    def receive(self, timeout=10):
        if not self._protocol_frames:
            self._protocol_frames.extend(split_protocol_elements(super().receive(timeout)))
        return self._protocol_frames.popleft()

    def receive_until(self, marker, timeout=10):
        # The shared fixture includes raw received frames in error messages.
        # This client can queue SM bearer IDs, including unexpected duplicates,
        # so preserve success semantics while reporting only a safe count.
        fixture.check(timeout > 0, "cluster receive timeout must be positive")
        deadline = time.monotonic() + timeout
        frames = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"cluster protocol marker timed out; frames_received={len(frames)}")
            try:
                frame = self.receive(remaining)
            except TimeoutError:
                raise TimeoutError(f"cluster protocol marker timed out; frames_received={len(frames)}") from None
            except (EOFError, ConnectionError, OSError):
                raise EOFError(f"cluster protocol marker connection closed; frames_received={len(frames)}") from None
            frames.append(frame)
            if marker in frame:
                return frame, frames

    def _wait_element(self, tag, phase):
        deadline = time.monotonic() + 10
        if self._construction_deadline is not None:
            deadline = min(deadline, self._construction_deadline)
        while time.monotonic() < deadline:
            try:
                element = protocol_element(self.receive(deadline - time.monotonic()))
            except (OSError, EOFError, RuntimeError, ValueError):
                raise RuntimeError(f"cluster {phase} did not return valid protocol XML") from None
            if element.tag == tag:
                return element
            if element.tag in {
                f"{{{SASL2_NAMESPACE}}}failure",
                f"{{{SM_NAMESPACE}}}failed",
                f"{{{STREAM_NAMESPACE}}}error",
            }:
                raise RuntimeError(f"cluster {phase} was rejected")
        raise RuntimeError(f"cluster {phase} exceeded its original protocol deadline")

    def login(self, resume=None, expect_bind_conflict=False, initial_presence=True):
        fixture.check(not expect_bind_conflict, "device client has no expected bind-conflict mode")
        self.send(
            f"<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='{DOMAIN}' "
            f"from='{escape(self.username, quote=True)}@{DOMAIN}' version='1.0'/>"
        )
        features = self._wait_element(f"{{{STREAM_NAMESPACE}}}features", "SASL2 advertisement")
        fixture.check(
            features.find(f"{{{SASL2_NAMESPACE}}}authentication") is not None,
            "cluster WebSocket did not advertise SASL2",
        )
        encoded = base64.b64encode(f"\0{self.username}\0{self.password}".encode()).decode()
        self.send(
            f"<authenticate xmlns='{SASL2_NAMESPACE}' mechanism='PLAIN'>"
            f"<initial-response>{encoded}</initial-response>"
            f"<user-agent id='{self.device_id}'>"
            "<software>Northstar cluster fixture</software></user-agent></authenticate>"
        )
        self._wait_element(f"{{{SASL2_NAMESPACE}}}success", "SASL2 authentication")
        features = self._wait_element(f"{{{STREAM_NAMESPACE}}}features", "post-SASL2 features")
        fixture.check(
            features.find(f"{{{SM_NAMESPACE}}}sm") is not None,
            "cluster WebSocket did not advertise SM after SASL2",
        )
        if resume is not None:
            previous_id, handled = resume
            fixture.check(type(handled) is int and 0 <= handled <= 0xFFFFFFFF, "invalid SM handled count")
            self.send(
                f"<resume xmlns='{SM_NAMESPACE}' previd='{escape(previous_id, quote=True)}' h='{handled}'/>"
            )
            resumed = self._wait_element(f"{{{SM_NAMESPACE}}}resumed", "same-device SM resume")
            matches = resumed.get("previd") == previous_id
            print(f"cluster SM resume: namespace_matches=True previous_id_matches={matches}")
            fixture.check(matches, "cluster same-device SM resume returned a different identifier")
            return
        bind_id = f"bind-{self.resource}"
        self.send(
            f"<iq xmlns='jabber:client' type='set' id='{escape(bind_id, quote=True)}'>"
            "<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>"
            f"<resource>{escape(self.resource)}</resource></bind></iq>"
        )
        reply = self._wait_element("{jabber:client}iq", "exact-resource binding")
        jid = reply.find("{urn:ietf:params:xml:ns:xmpp-bind}bind/{urn:ietf:params:xml:ns:xmpp-bind}jid")
        fixture.check(
            reply.get("id") == bind_id and reply.get("type") == "result"
            and jid is not None and jid.text == f"{self.username}@{DOMAIN}/{self.resource}",
            "cluster SASL2 client did not bind the exact requested full JID",
        )
        if initial_presence:
            self.send("<presence xmlns='jabber:client'/>")

    def enable_resumption(self):
        self.send(f"<enable xmlns='{SM_NAMESPACE}' resume='true'/>")
        enabled = self._wait_element(f"{{{SM_NAMESPACE}}}enabled", "SM enable")
        resume_id = enabled.get("id")
        resume_value = enabled.get("resume")
        diagnostic_resume = resume_value if resume_value in {"true", "false", "1", "0"} else "missing-or-invalid"
        print(
            "cluster SM enable: namespace_matches=True "
            f"id_present={bool(resume_id)} resume={diagnostic_resume}"
        )
        fixture.check(
            bool(resume_id) and resume_value in {"true", "1"},
            "cluster MUC stream did not enable resumable SM for its authenticated device",
        )
        return resume_id


def redis_cli(*arguments: str, input_bytes: bytes | None = None, timeout: float | None = None) -> str:
    environment = dict(os.environ)
    environment["REDISCLI_AUTH"] = REDIS_PASSWORD
    result = subprocess.run(
        [
            "redis-cli",
            "--raw",
            "--tls",
            "--cacert",
            REDIS_CA,
            "--cert",
            REDIS_CERT,
            "--key",
            REDIS_KEY,
            "--user",
            "northstar",
            "-h",
            "localhost",
            "-p",
            str(REDIS_PORT),
            *arguments,
        ],
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        env=environment,
        timeout=timeout,
    )
    return result.stdout.decode("utf-8", "strict").strip()


def redis_subscriber(channel: str) -> subprocess.Popen[bytes]:
    environment = dict(os.environ)
    environment["REDISCLI_AUTH"] = REDIS_PASSWORD
    process = subprocess.Popen(
        [
            "redis-cli",
            "--raw",
            "--tls",
            "--cacert",
            REDIS_CA,
            "--cert",
            REDIS_CERT,
            "--key",
            REDIS_KEY,
            "--user",
            "northstar",
            "-h",
            "localhost",
            "-p",
            str(REDIS_PORT),
            "subscribe",
            channel,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
    )
    assert process.stdout is not None
    fixture.check(process.stdout.readline().strip() == b"subscribe", "Redis subscription did not start")
    fixture.check(process.stdout.readline().decode().strip() == channel, "Redis subscribed to the wrong channel")
    fixture.check(process.stdout.readline().strip() == b"1", "Redis subscription count is wrong")
    return process


def offline_marker_count(marker: str) -> int:
    fixture.check(
        re.fullmatch(r"[a-z_][a-z0-9_]*", SCHEMA) is not None,
        "cluster PostgreSQL schema is missing or invalid",
    )
    fixture.check(
        re.fullmatch(r"[a-z0-9-]+", marker) is not None,
        "offline marker is unsafe for the PostgreSQL fixture",
    )
    environment = dict(os.environ)
    environment["PGPASSWORD"] = "xmpp-test-password"
    environment["PGOPTIONS"] = f"-c search_path={SCHEMA}"
    result = subprocess.run(
        [
            "psql",
            "--no-psqlrc",
            "--quiet",
            "--tuples-only",
            "--no-align",
            "--host",
            "127.0.0.1",
            "--username",
            "xmpp_test",
            "--dbname",
            "xmpp_test",
            "--set",
            "ON_ERROR_STOP=1",
            "--command",
            "SELECT COUNT(*) FROM offline_messages "
            f"WHERE stanza LIKE '%{marker}%';",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        env=environment,
        text=True,
    )
    return int(result.stdout.strip())


def metric_value(port: int, name: str, timeout: float = 3) -> int:
    fixture.check(port > 0, "cluster metrics listener is not configured")
    fixture.check(timeout > 0, "cluster metrics observation deadline elapsed")
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=timeout) as response:
        body = response.read().decode("utf-8", "strict")
    match = re.search(rf"^{re.escape(name)} ([0-9]+)$", body, re.MULTILINE)
    fixture.check(match is not None, f"cluster metric is missing: {name}")
    return int(match.group(1))


def cluster_log_fields_since(
    log_path: pathlib.Path, offset: int, expected_fields: dict[str, str]
) -> bool:
    """Observe this injection's bounded node-B log suffix, never an old event."""
    fixture.check(type(offset) is int and offset >= 0, "invalid cluster log observation offset")
    try:
        with log_path.open("rb") as log:
            log.seek(0, os.SEEK_END)
            fixture.check(log.tell() >= offset, "cluster rejection log was truncated during observation")
            log.seek(offset)
            suffix = log.read(256 * 1024 + 1)
    except OSError:
        raise RuntimeError("could not read the node-B rejection observation") from None
    fixture.check(len(suffix) <= 256 * 1024, "cluster rejection observation exceeded its byte bound")
    # Leave an incomplete final line unconsumed. A later poll reads the same
    # suffix and may only accept it once the logger has completed the JSON row.
    complete, _separator, _partial = suffix.rpartition(b"\n")
    for line in complete.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(event, dict) or not isinstance(event.get("fields"), dict):
            continue
        fields = event["fields"]
        if (
            event.get("target") == "northstar_server::cluster"
            and all(fields.get(key) == value for key, value in expected_fields.items())
        ):
            return True
    return False


def authentication_rejection_since(log_path: pathlib.Path, offset: int) -> bool:
    return cluster_log_fields_since(log_path, offset, {
        "message": "rejected unauthenticated cluster protocol envelope",
        "error": "cluster envelope is oversized",
    })


def wait_for_authentication_rejection(
    log_path: pathlib.Path, offset: int, deadline: float
) -> bool:
    while time.monotonic() < deadline:
        if authentication_rejection_since(log_path, offset):
            return time.monotonic() <= deadline
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.05, remaining))
    return False


def version_skew_probe_stanza(full_jid: str, stanza_id: str) -> str:
    # Version incompatibility is tested as a volatile route failure. Ordinary
    # chat is durably accepted before routing and intentionally may go offline.
    return (
        f"<message xmlns='jabber:client' to='{escape(full_jid, quote=True)}' "
        f"type='chat' id='{escape(stanza_id, quote=True)}'>"
        "<body>incompatible peer contract must fail</body>"
        "<no-store xmlns='urn:xmpp:hints'/></message>"
    )


@contextmanager
def paused_node_for_ack(pid: int):
    """Isolate one ACK request without suspending real watchdogs across recovery."""
    fixture.check(type(pid) is int and pid > 1, "invalid ACK fixture process")
    fixture.check(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), "ACK fixture already has an active alarm")
    previous_handler = signal.getsignal(signal.SIGALRM)
    deadline = time.monotonic() + 3

    def expired(_signum, _frame):
        raise TimeoutError("cluster ACK pause exceeded its three-second budget")

    signal.signal(signal.SIGALRM, expired)
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            expired(None, None)
        signal.setitimer(signal.ITIMER_REAL, remaining)
        os.kill(pid, signal.SIGSTOP)
        while True:
            status = pathlib.Path(f"/proc/{pid}/status").read_text()
            if re.search(r"^State:\s+T\b", status, re.MULTILINE):
                break
            if time.monotonic() >= deadline:
                expired(None, None)
            time.sleep(0.001)
        if time.monotonic() >= deadline:
            expired(None, None)
        yield
        if time.monotonic() > deadline:
            expired(None, None)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        try:
            os.kill(pid, signal.SIGCONT)
        finally:
            signal.signal(signal.SIGALRM, previous_handler)


def validate_ack_probe_request(
    envelope: dict,
    target: str,
    connection: str,
    stanza_id: str,
    previous: dict | None = None,
) -> dict:
    payload = envelope.get("payload")
    fixture.check(isinstance(payload, dict), "ACK probe did not observe a delivery payload")
    # A full-JID message carries the exact route captured before routing, so
    # it uses the exact message delivery contract (S50), not the node version.
    fixture.check(
        payload.get("protocol_version") == EXACT_MESSAGE_DELIVERY_VERSION
        and payload.get("delivery") == {"reliability": "volatile"}
        and payload.get("target") == target
        and payload.get("expected_connections") == {target: connection},
        "ACK probe observed the wrong delivery contract or exact target",
    )
    try:
        stanza = ET.fromstring(payload.get("stanza", ""))
    except (ET.ParseError, TypeError):
        raise AssertionError("ACK probe observed an invalid stanza") from None
    fixture.check(
        stanza.tag == "{jabber:client}message"
        and stanza.get("id") == stanza_id
        and stanza.get("to") == target,
        "ACK probe observed a different message",
    )
    for field in ("request_id", "ack_nonce"):
        fixture.check(isinstance(payload.get(field), str) and bool(payload[field]), "ACK probe lacks a correlation identity")
        if previous is not None:
            fixture.check(payload[field] != previous[field], "ACK probe reused a previous correlation identity")
    return payload


def wait_for_cluster_recovery(ports: tuple[int, ...], deadline: float) -> bool:
    """Require both live authorities in one poll, within the original recovery budget."""
    fixture.check(bool(ports) and all(port > 0 for port in ports), "cluster recovery listeners are not configured")
    while time.monotonic() < deadline:
        ready = True
        for port in ports:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/readyz", timeout=min(2, remaining)
                ) as response:
                    ready = ready and response.status == 200
            except (OSError, urllib.error.URLError):
                ready = False
            if time.monotonic() > deadline:
                return False
        if ready:
            return True
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.25, remaining))
    return False


def wait_for_cluster_fail_closed(ports: tuple[int, ...], deadline: float) -> tuple[int | None, ...]:
    """Observe every node's fail-closed state within one bounded Redis pause."""
    fixture.check(bool(ports) and all(port > 0 for port in ports), "cluster metrics listeners are not configured")
    states: tuple[int | None, ...] = (None,) * len(ports)
    while time.monotonic() < deadline:
        observed = []
        for port in ports:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return states
            observed.append(
                metric_value(port, "xmpp_cluster_operational_state", timeout=min(1, remaining))
            )
        if time.monotonic() >= deadline:
            return states
        states = tuple(observed)
        if all(state == 3 for state in states):
            return states
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.1, remaining))
    return states


def subscriber_envelope(process: subprocess.Popen[bytes], timeout: float = 5) -> dict:
    assert process.stdout is not None
    ready, _, _ = select.select([process.stdout], [], [], timeout)
    fixture.check(bool(ready), "timed out observing a Redis cluster request")
    fixture.check(process.stdout.readline().strip() == b"message", "Redis event was not a message")
    process.stdout.readline()
    envelope = json.loads(process.stdout.readline())
    fixture.check(isinstance(envelope, dict), "Redis cluster envelope is not an object")
    fixture.check(isinstance(envelope.get("payload"), dict), "cluster envelope omitted its payload")
    return envelope


def subscriber_payload(process: subprocess.Popen[bytes], timeout: float = 5) -> dict:
    return subscriber_envelope(process, timeout)["payload"]


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def signed_ack_envelope(request: dict, payload: dict) -> str:
    fixture.check(bool(NODE_B_PRIVATE_KEY_DER), "node B signing fixture is missing")
    fixture.check(request.get("destination_node") == "node-b", "request is not addressed to node B")
    now = int(time.time())
    # serde_json::Value uses its deterministic map order in the Rust signer.
    # Re-materialize the nested payload in that same order before serializing
    # the fixed-order UnsignedEnvelope fields below.
    payload = json.loads(json.dumps(payload, separators=(",", ":"), sort_keys=True))
    payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    envelope = {
        "version": request["version"],
        "namespace": request["namespace"],
        "source_node": request["destination_node"],
        "destination_node": request["source_node"],
        "destination_connection_uuid": request["connection_uuid"],
        "destination_connection_epoch": request["connection_epoch"],
        "destination_key_id": request["key_id"],
        "destination_key_epoch": request["key_epoch"],
        "channel": f"northstar:{DOMAIN}:node:{request['source_node']}",
        "kind": "ack",
        "event_id": payload["request_id"],
        "request_id": payload["request_id"],
        "issued_at": now,
        "expires_at": now + 10,
        "payload_sha256": b64url(hashlib.sha256(payload_bytes).digest()),
        "key_id": request["destination_key_id"],
        "key_epoch": request["destination_key_epoch"],
        "connection_uuid": request["destination_connection_uuid"],
        "connection_epoch": request["destination_connection_epoch"],
        "payload": payload,
    }
    unsigned = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    # Ed25519 is an OpenSSL one-shot operation: its input size must be
    # available before signing. A stdin pipe cannot provide that size.
    with tempfile.NamedTemporaryFile(prefix="northstar-cluster-signing-") as message:
        message.write(unsigned)
        message.flush()
        signature = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                NODE_B_PRIVATE_KEY_DER,
                "-keyform",
                "DER",
                "-in",
                message.name,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            timeout=10,
        ).stdout
    envelope["signature"] = b64url(signature)
    return json.dumps(envelope, separators=(",", ":"), ensure_ascii=False)


def database_scalar(command: str, timeout: float | None = None) -> str:
    fixture.check(
        re.fullmatch(r"[a-z_][a-z0-9_]*", SCHEMA) is not None,
        "cluster PostgreSQL schema is missing or invalid",
    )
    environment = dict(os.environ)
    environment["PGPASSWORD"] = "xmpp-test-password"
    environment["PGOPTIONS"] = f"-c search_path={SCHEMA}"
    result = subprocess.run(
        [
            "psql",
            "--no-psqlrc",
            "--quiet",
            "--tuples-only",
            "--no-align",
            "--host",
            "127.0.0.1",
            "--username",
            "xmpp_test",
            "--dbname",
            "xmpp_test",
            "--set",
            "ON_ERROR_STOP=1",
            "--command",
            command,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        env=environment,
        text=True,
        timeout=timeout,
    )
    return result.stdout.strip()


def read_takeover_authority(full_jid: str) -> dict:
    """Capture the exact killed resource's durable owners on the fixture endpoint."""
    jid_literal = full_jid.replace("'", "''")
    result = json.loads(database_scalar(
        "WITH observed AS MATERIALIZED (SELECT clock_timestamp() AS now_at) "
        "SELECT json_build_object("
        "'database',current_database(),'schema',current_schema(),"
        "'host',host(inet_server_addr()),'port',inet_server_port(),"
        "'namespace',route.namespace,'full_jid',route.full_jid,"
        "'node',route.owner_node_id,'instance',route.owner_instance_uuid,"
        "'epoch',route.owner_instance_epoch,'connection',route.connection_uuid,"
        "'database_observed_at',EXTRACT(EPOCH FROM observed.now_at),"
        "'live_expires_at',EXTRACT(EPOCH FROM lease.lease_until),"
        "'process_expires_at',EXTRACT(EPOCH FROM instance.lease_until),"
        "'live_remaining',EXTRACT(EPOCH FROM (lease.lease_until-observed.now_at)),"
        "'process_remaining',EXTRACT(EPOCH FROM (instance.lease_until-observed.now_at))) "
        "FROM cluster_session_routes route "
        "JOIN deployment_session_leases lease ON lease.full_jid=route.full_jid "
        " AND lease.connection_id=route.connection_uuid "
        "JOIN cluster_node_instances instance ON instance.xmpp_domain=route.namespace "
        " AND instance.node_id=route.owner_node_id "
        " AND instance.instance_uuid=route.owner_instance_uuid "
        " AND instance.instance_epoch=route.owner_instance_epoch "
        "CROSS JOIN observed "
        f"WHERE route.namespace='{DOMAIN}' AND route.full_jid='{jid_literal}' "
        "AND route.claim_proof_kind='lease'",
        timeout=3,
    ))
    validate_takeover_authority(result, full_jid)
    return result


def validate_takeover_authority(snapshot: dict, full_jid: str) -> None:
    expected_port = os.environ.get("PGPORT", "")
    if not re.fullmatch(r"[0-9]{1,5}", expected_port) or not 1 <= int(expected_port) <= 65535:
        raise AssertionError("takeover PostgreSQL endpoint is not explicit")
    if not isinstance(snapshot, dict) or any(snapshot.get(key) != value for key, value in {
        "database": "xmpp_test", "schema": SCHEMA, "host": "127.0.0.1",
        "port": int(expected_port), "namespace": DOMAIN,
        "full_jid": full_jid, "node": "node-a",
    }.items()):
        raise AssertionError("takeover authority identity or endpoint mismatch")
    for field in ("instance", "connection"):
        value = snapshot.get(field)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f-]{36}", value):
            raise AssertionError("takeover authority UUID is invalid")
        parsed = uuid.UUID(value)
        if str(parsed) != value or parsed.int == 0:
            raise AssertionError("takeover authority UUID is invalid")
    epoch = snapshot.get("epoch")
    if type(epoch) is not int or not 1 <= epoch <= 2**63 - 1:
        raise AssertionError("takeover process epoch is invalid")
    for field, maximum in (("live_remaining", 120), ("process_remaining", 90)):
        remaining = snapshot.get(field)
        if type(remaining) not in (int, float) or not math.isfinite(remaining) or not 0 < remaining <= maximum:
            raise AssertionError("takeover authority remaining lease is outside the production fixture bounds")
    # Keep the fresh-binding crash case. Waiting for an old session instead
    # would conceal the original 105-second test budget's mismatch with the
    # independent 120-second deployment lease.
    if snapshot["live_remaining"] <= 105:
        raise AssertionError("takeover did not capture the newly bound live lease")
    for field in ("database_observed_at", "live_expires_at", "process_expires_at"):
        value = snapshot.get(field)
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise AssertionError("takeover database-clock expiry snapshot is invalid")
    for prefix in ("live", "process"):
        delta = snapshot[f"{prefix}_expires_at"] - snapshot["database_observed_at"]
        if abs(delta - snapshot[f"{prefix}_remaining"]) > 0.001:
            raise AssertionError("takeover database-clock expiry snapshot is inconsistent")


def takeover_expiry_deadline(snapshot: dict, redis_ttl: int, killed_at: float, snapshot_started_at: float) -> float:
    if type(redis_ttl) is not int or not 1 < redis_ttl <= 90:
        raise AssertionError("crashed node did not have its production Redis liveness TTL")
    if not all(math.isfinite(value) for value in (killed_at, snapshot_started_at)) or not killed_at <= snapshot_started_at <= killed_at + 15:
        raise AssertionError("takeover authority snapshot exceeded the observation budget")
    remaining = max(snapshot["live_remaining"], snapshot["process_remaining"], redis_ttl)
    # The old fixed 105 seconds covered only Redis/process TTL=90. The exact
    # newly bound live-session authority lasts up to 120 seconds independently.
    # Keep the original 15-second observation margin, with one absolute hard
    # ceiling measured from SIGKILL; no poll or failed bind renews this budget.
    # Anchor before the PostgreSQL query, conservatively excluding the query
    # duration from the remaining lease budget. Database timestamps below are
    # a separate clock used to prove that both original deadlines really pass.
    return min(killed_at + 135, snapshot_started_at + remaining + 15)


def takeover_authorities_expired(snapshot: dict, timeout: float) -> bool:
    jid_literal = snapshot["full_jid"].replace("'", "''")
    result = json.loads(database_scalar(
        "WITH observed AS MATERIALIZED (SELECT clock_timestamp() AS now_at) "
        "SELECT json_build_object("
        "'original_deadlines_elapsed',"
        f"observed.now_at>=to_timestamp({snapshot['live_expires_at']}) "
        f"AND observed.now_at>=to_timestamp({snapshot['process_expires_at']}),"
        "'identity_matches',NOT EXISTS(SELECT 1 FROM deployment_session_leases "
        f"WHERE full_jid='{jid_literal}' AND connection_id<>'{snapshot['connection']}'::UUID) "
        "AND NOT EXISTS(SELECT 1 FROM cluster_node_instances "
        f"WHERE xmpp_domain='{DOMAIN}' AND node_id='node-a' "
        f"AND (instance_uuid<>'{snapshot['instance']}'::UUID OR instance_epoch<>{snapshot['epoch']})),"
        "'live_active',EXISTS(SELECT 1 FROM deployment_session_leases "
        f"WHERE full_jid='{jid_literal}' AND connection_id='{snapshot['connection']}'::UUID "
        "AND lease_until>observed.now_at),"
        "'process_active',EXISTS(SELECT 1 FROM cluster_node_instances "
        f"WHERE xmpp_domain='{DOMAIN}' AND node_id='node-a' "
        f"AND instance_uuid='{snapshot['instance']}'::UUID AND instance_epoch={snapshot['epoch']} "
        "AND lease_until>observed.now_at)) FROM observed",
        timeout=timeout,
    ))
    if not isinstance(result, dict) or any(type(result.get(field)) is not bool for field in (
        "original_deadlines_elapsed", "identity_matches", "live_active", "process_active",
    )):
        raise AssertionError("takeover expiry observation is malformed")
    if not result["identity_matches"]:
        raise AssertionError("takeover authority was replaced during natural expiry observation")
    # Even an absent original row cannot manufacture natural expiry before
    # its captured database-clock deadline. Any new owner remains an error.
    return result["original_deadlines_elapsed"] and not result["live_active"] and not result["process_active"]


def wait_for_takeover_expiry(snapshot: dict, alive_key: str, deadline: float) -> bool:
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        alive = redis_cli("exists", alive_key, timeout=min(2, remaining))
        if alive not in {"0", "1"}:
            raise AssertionError("takeover Redis liveness observation is malformed")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        expired = takeover_authorities_expired(snapshot, min(2, remaining))
        if time.monotonic() >= deadline:
            return False
        if alive == "0" and expired:
            return True
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    return False


def endpoint(http_port: int, xmpp_port: int) -> None:
    fixture.HTTP_HOST = "127.0.0.1"
    fixture.HTTP_PORT = http_port
    fixture.XMPP_PORT = xmpp_port
    fixture.DOMAIN = DOMAIN


def register(username: str) -> None:
    status, result = fixture.register_account(username, PASSWORD)
    fixture.check(status == 201, f"registration failed: {status} {result}")


def wait_for_peer_routes(alice, bob, alice_full: str, bob_full: str) -> None:
    """Wait for both nodes to discover the new peer's signed process authority."""
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        if not wait_for_cluster_recovery((HTTP_A, HTTP_B), deadline):
            break
        for sender, receiver, target in ((alice, bob, bob_full), (bob, alice, alice_full)):
            marker = f"cluster-peer-ready-{uuid.uuid4()}"
            sender.send(
                f"<message xmlns='jabber:client' to='{target}' type='normal' id='{marker}'>"
                "<body>peer discovery</body><no-store xmlns='urn:xmpp:hints'/></message>"
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                receiver.receive_until(marker, timeout=min(2, remaining))
            except TimeoutError:
                break
        else:
            fixture.check(time.monotonic() <= deadline, "cluster peer discovery exceeded its budget")
            return
        time.sleep(min(0.25, max(0, deadline - time.monotonic())))
    raise AssertionError("cluster peers did not establish bidirectional routes within 40 seconds")


def run() -> None:
    endpoint(HTTP_A, XMPP_A)
    fixture.wait_ready()
    register(ALICE)
    register(BOB)
    register(CAROL)
    alice_a = fixture.XmppWebSocket(ALICE, PASSWORD, "alice-node-a")

    endpoint(HTTP_B, XMPP_B)
    fixture.wait_ready()
    duplicate = fixture.XmppWebSocket(
        ALICE,
        PASSWORD,
        "alice-node-a",
        expect_bind_conflict=True,
    )
    duplicate.close()
    bob_device_id = str(uuid.uuid4())
    bob_b = DeviceXmppWebSocket(BOB, PASSWORD, "bob-node-b", device_id=bob_device_id)
    wait_for_peer_routes(
        alice_a, bob_b, f"{ALICE}@{DOMAIN}/alice-node-a", f"{BOB}@{DOMAIN}/bob-node-b"
    )
    alice_b = fixture.XmppWebSocket(ALICE, PASSWORD, "alice-node-b")
    alice_b.send(
        "<iq xmlns='jabber:client' type='set' id='cluster-carbons'>"
        "<enable xmlns='urn:xmpp:carbons:2'/></iq>"
    )
    alice_b.receive_until("cluster-carbons")

    for client, request_id in (
        (alice_a, "alice-a-roster-interest"),
        (alice_b, "alice-b-roster-interest"),
        (bob_b, "bob-roster-interest"),
    ):
        client.send(
            f"<iq xmlns='jabber:client' type='get' id='{request_id}'>"
            "<query xmlns='jabber:iq:roster'/></iq>"
        )
        client.receive_until(request_id)

    alice_a.send(
        f"<presence xmlns='jabber:client' to='{BOB}@{DOMAIN}' type='subscribe'/>"
    )
    cross_node_subscribe, _ = bob_b.receive_until("type='subscribe'")
    fixture.check(
        f"from='{ALICE}@{DOMAIN}'" in cross_node_subscribe,
        "presence subscription notification did not cross nodes",
    )
    bob_b.send(
        f"<presence xmlns='jabber:client' to='{ALICE}@{DOMAIN}' type='subscribed'/>"
    )
    cross_node_approval, _ = alice_a.receive_until("type='subscribed'")
    fixture.check(
        f"from='{BOB}@{DOMAIN}'" in cross_node_approval,
        "presence subscription approval did not cross nodes",
    )
    bob_b.send(
        "<presence xmlns='jabber:client'><status>CROSS-NODE-PROBE-STATE</status></presence>"
    )
    alice_a.receive_until("CROSS-NODE-PROBE-STATE")
    alice_a.send("<presence xmlns='jabber:client' type='unavailable'/>")
    alice_a.send("<presence xmlns='jabber:client'><status>ALICE-REAVAILABLE</status></presence>")
    replayed_presence, _ = alice_a.receive_until("CROSS-NODE-PROBE-STATE")
    fixture.check(
        f"from='{BOB}@{DOMAIN}/bob-node-b'" in replayed_presence,
        "initial-presence probe did not replay the remote node's exact resource state",
    )

    alice_a.send(
        f"<message xmlns='jabber:client' to='{BOB}@{DOMAIN}' type='chat' id='cluster-message'>"
        "<body>cross-node message</body></message>"
    )
    routed, _ = bob_b.receive_until("cluster-message")
    fixture.check(
        "cross-node message" in routed and f"from='{ALICE}@{DOMAIN}/alice-node-a'" in routed,
        "cross-node direct message was not delivered",
    )
    carbon, _ = alice_b.receive_until("cluster-message")
    fixture.check(
        "urn:xmpp:carbons:2" in carbon and "<sent" in carbon,
        "cross-node sent carbon was not delivered",
    )

    # The outer sent-Carbon wrapper is self-addressed. The receiving node must
    # evaluate a resource-local privacy list against the forwarded message's
    # recipient instead; using the wrapper's `from` would make the deny rule
    # ineffective only when the other resource lives on a different node.
    alice_b.send(
        "<iq xmlns='jabber:client' type='set' id='cluster-sent-carbon-privacy-list'>"
        "<query xmlns='jabber:iq:privacy'><list name='cluster-deny-bob-carbon'>"
        f"<item type='jid' value='{BOB}@{DOMAIN}' action='deny' order='1'><message/></item>"
        "</list></query></iq>"
    )
    privacy_list, _ = alice_b.receive_until("cluster-sent-carbon-privacy-list")
    fixture.check("type='result'" in privacy_list, "cross-node Carbon privacy list failed")
    alice_b.send(
        "<iq xmlns='jabber:client' type='set' id='cluster-sent-carbon-privacy-active'>"
        "<query xmlns='jabber:iq:privacy'><active name='cluster-deny-bob-carbon'/></query></iq>"
    )
    privacy_active, _ = alice_b.receive_until("cluster-sent-carbon-privacy-active")
    fixture.check("type='result'" in privacy_active, "cross-node Carbon privacy activation failed")
    alice_a.send(
        f"<message xmlns='jabber:client' to='{BOB}@{DOMAIN}' type='chat' "
        "id='cluster-sent-carbon-privacy-denied'>"
        "<body>cross-node private Carbon policy</body></message>"
    )
    routed, _ = bob_b.receive_until("cluster-sent-carbon-privacy-denied")
    fixture.check(
        "cross-node private Carbon policy" in routed,
        "the primary cross-node message was lost while filtering its sent Carbon",
    )
    denied_deadline = time.monotonic() + 1
    while time.monotonic() < denied_deadline:
        try:
            unexpected = alice_b.receive(max(0.05, denied_deadline - time.monotonic()))
        except (TimeoutError, socket.timeout):
            break
        fixture.check(
            "cluster-sent-carbon-privacy-denied" not in unexpected,
            f"cross-node sent Carbon bypassed the resource active privacy list: {unexpected}",
        )
    alice_b.send(
        "<iq xmlns='jabber:client' type='set' id='cluster-sent-carbon-privacy-clear'>"
        "<query xmlns='jabber:iq:privacy'><active/></query></iq>"
    )
    privacy_clear, _ = alice_b.receive_until("cluster-sent-carbon-privacy-clear")
    fixture.check("type='result'" in privacy_clear, "cross-node Carbon privacy reset failed")

    # A stanza-id can accompany volatile delivery. Cross-node no-store must
    # leave the durable queue unchanged.
    durable_before = metric_value(
        METRICS_B, "xmpp_online_queue_durable_acceptances_total"
    )
    volatile_before = metric_value(
        METRICS_B, "xmpp_online_queue_volatile_acceptances_total"
    )
    alice_a.send(
        f"<message xmlns='jabber:client' to='{BOB}@{DOMAIN}' type='chat' "
        "id='cluster-no-store-volatile'>"
        "<body>cross-node volatile delivery</body>"
        "<private xmlns='urn:xmpp:carbons:2'/>"
        "<no-store xmlns='urn:xmpp:hints'/></message>"
    )
    volatile_message, _ = bob_b.receive_until("cluster-no-store-volatile")
    fixture.check(
        "cross-node volatile delivery" in volatile_message,
        "cross-node no-store message was not delivered online",
    )
    fixture.check(
        offline_marker_count("cluster-no-store-volatile") == 0,
        "cross-node no-store message created a PostgreSQL spool row",
    )
    deadline = time.monotonic() + 7
    durable_after = durable_before
    volatile_after = volatile_before
    while time.monotonic() < deadline:
        durable_after = metric_value(
            METRICS_B, "xmpp_online_queue_durable_acceptances_total"
        )
        volatile_after = metric_value(
            METRICS_B, "xmpp_online_queue_volatile_acceptances_total"
        )
        if volatile_after > volatile_before:
            break
        time.sleep(0.25)
    fixture.check(
        durable_after == durable_before,
        "cross-node no-store message was counted as a durable queue acceptance",
    )
    fixture.check(
        volatile_after == volatile_before + 1,
        "cross-node no-store message was not counted exactly once as volatile; "
        f"before={volatile_before} after={volatile_after}",
    )

    alice_a.send(
        "<iq xmlns='jabber:client' type='set' id='cluster-roster'>"
        f"<query xmlns='jabber:iq:roster'><item jid='{BOB}@{DOMAIN}' name='Bob Cluster'/></query>"
        "</iq>"
    )
    alice_a.receive_until("cluster-roster")
    roster_push, _ = alice_b.receive_until("Bob Cluster")
    fixture.check(
        "jabber:iq:roster" in roster_push and " ver='" in roster_push,
        "versioned roster push did not cross nodes",
    )

    room = f"cluster-room@conference.{DOMAIN}"
    alice_a.send(
        f"<presence xmlns='jabber:client' to='{room}/Alice'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    alice_a.receive_until("code='110'")
    alice_a.send(
        f"<iq xmlns='jabber:client' type='set' id='cluster-instant-room' to='{room}'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<x xmlns='jabber:x:data' type='submit'/></query></iq>"
    )
    instant_room, _ = alice_a.receive_until("cluster-instant-room")
    fixture.check("type='result'" in instant_room, "cluster MUC could not become instant")
    bob_b.send(
        f"<presence xmlns='jabber:client' to='{room}/Bob'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    bob_self, bob_join_frames = bob_b.receive_until("code='110'")
    fixture.check(
        "role='participant'" in bob_self
        and any(f"from='{room}/Alice'" in frame for frame in bob_join_frames),
        "cross-node MUC join did not return the global occupant roster",
    )
    alice_join_notice, _ = alice_a.receive_until(f"from='{room}/Bob'")
    fixture.check(
        "type='unavailable'" not in alice_join_notice,
        "cross-node MUC join presence was not broadcast",
    )

    # Redis is a bounded, disposable MUC routing projection. Every live exact
    # occupant refresh must keep all three companion keys leased, while a
    # crashed node must not block healthy-node fan-out, and maintenance must
    # remove its occupants instead of renewing them behind a live room lease.
    muc_prefix = f"northstar:{DOMAIN}"
    occupants_key = f"{muc_prefix}:muc_occupants:{room}"
    owners_key = f"{muc_prefix}:muc_occupant_nodes:{room}"
    nodes_key = f"{muc_prefix}:muc_nodes:{room}"
    for key in (occupants_key, owners_key, nodes_key):
        ttl = int(redis_cli("ttl", key))
        fixture.check(
            1 <= ttl <= 300,
            f"live MUC soft-state key has no bounded sliding lease: {key} ttl={ttl}",
        )
    redis_cli("hset", occupants_key, "Ghost", "{}")
    redis_cli("hset", owners_key, "Ghost", "crashed-node")
    redis_cli("sadd", nodes_key, "crashed-node")
    bob_b.send(
        f"<message xmlns='jabber:client' to='{room}' type='groupchat' id='cluster-muc-prune'>"
        "<body>prune crashed Redis owner</body></message>"
    )
    alice_a.receive_until("cluster-muc-prune")
    # Volatile fan-out only filters bounded node hints. An explicit room read
    # answers from one PostgreSQL snapshot and writes nothing, Redis included
    # (WP-701), so the crashed-node member is absent from the reply at once.
    bob_b.send(
        f"<iq xmlns='jabber:client' type='get' id='cluster-muc-prune-read' to='{room}'>"
        "<query xmlns='http://jabber.org/protocol/disco#items'/></iq>"
    )
    room_items, _ = bob_b.receive_until("cluster-muc-prune-read")
    fixture.check(
        "type='result'" in room_items
        and f"{room}/Alice" in room_items
        and f"{room}/Bob" in room_items
        and f"{room}/Ghost" not in room_items,
        "explicit MUC room read did not reconcile the stale occupant projection",
    )
    # The maintenance pass (every 30 seconds) owns the full occupant/index
    # sweep: it refreshes the live exact occupants of each active room and
    # then removes members whose node and process leases are gone.
    def ghost_swept():
        return (
            redis_cli("hexists", occupants_key, "Ghost") == "0"
            and redis_cli("hexists", owners_key, "Ghost") == "0"
            and "crashed-node" not in redis_cli("smembers", nodes_key).splitlines()
        )

    deadline = time.monotonic() + 45
    while time.monotonic() < deadline and not ghost_swept():
        time.sleep(0.1)
    fixture.check(
        ghost_swept(),
        "cluster maintenance retained a crashed-node MUC soft-state member",
    )

    # A maintenance snapshot can outlive a kick/rejoin. Inject that stale
    # incarnation in the disposable cache without changing PG authority or
    # the node/process indexes, and observe an actual rejected refresh.
    fixture.check(bool(LOG_B), "node-B log is required for the MUC conflict probe")
    projection_log = pathlib.Path(LOG_B)
    projection_offset = projection_log.stat().st_size
    exact_bob = redis_cli("hget", occupants_key, "Bob")
    stale_bob = json.loads(exact_bob)
    stale_bob["cluster_epoch"] = str(uuid.uuid4())
    stale_json = json.dumps(stale_bob)
    redis_cli("hset", occupants_key, "Bob", stale_json)
    try:
        deadline = time.monotonic() + 45
        observed_conflict = False
        while time.monotonic() < deadline:
            if cluster_log_fields_since(projection_log, projection_offset, {
                "message": "could not refresh disposable Redis MUC soft-state",
                "error": "MUC Redis rejected the exact PostgreSQL occupant",
                "room": room,
                "nick": "Bob",
            }):
                observed_conflict = time.monotonic() <= deadline
                break
            time.sleep(min(0.1, max(0, deadline - time.monotonic())))
        fixture.check(observed_conflict, "MUC identity conflict was not exercised by maintenance")
        fixture.check(redis_cli("hget", occupants_key, "Bob") == stale_json,
                      "MUC refresh overwrote another exact cache identity")
        bob_b.send(
            f"<message xmlns='jabber:client' to='{room}' type='groupchat' id='muc-cas-conflict'>"
            "<body>PostgreSQL authority survived cache conflict</body></message>"
        )
        delivered, _ = alice_a.receive_until("muc-cas-conflict")
        fixture.check(f"from='{room}/Bob'" in delivered,
                      "cache identity conflict fenced an authoritative MUC session")
    finally:
        restored = redis_cli(
            "eval", "if redis.call('hget',KEYS[1],ARGV[1]) ~= ARGV[2] then return 0 end "
            "redis.call('hset',KEYS[1],ARGV[1],ARGV[3]); return 1",
            "1", occupants_key, "Bob", stale_json, exact_bob,
        )
        fixture.check(restored == "1", "MUC conflict fixture could not restore its exact cache value")
    print("MUC cache identity conflict preserved PostgreSQL-authoritative delivery without listener fencing")

    cleanup_room = f"soft-state-cleanup@conference.{DOMAIN}"
    alice_b.send(
        f"<presence xmlns='jabber:client' to='{cleanup_room}/Only'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    alice_b.receive_until("code='110'")
    alice_b.send(
        f"<presence xmlns='jabber:client' to='{cleanup_room}/Only' type='unavailable'/>"
    )
    alice_b.receive_until(f"from='{cleanup_room}/Only'")
    cleanup_keys = (
        f"{muc_prefix}:muc_occupants:{cleanup_room}",
        f"{muc_prefix}:muc_occupant_nodes:{cleanup_room}",
        f"{muc_prefix}:muc_nodes:{cleanup_room}",
    )
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if all(redis_cli("exists", key) == "0" for key in cleanup_keys):
            break
        time.sleep(0.05)
    fixture.check(
        all(redis_cli("exists", key) == "0" for key in cleanup_keys),
        "last MUC occupant leave retained disposable Redis room keys",
    )

    # Owner configuration is PostgreSQL-authoritative, but every process
    # caches its own live occupants. Verify moderated voice, whois visibility
    # and members-only eviction change the remote node immediately rather
    # than only taking effect after a reconnect.
    policy_room = f"cluster-policy@conference.{DOMAIN}"
    alice_a.send(
        f"<presence xmlns='jabber:client' to='{policy_room}/Owner'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    alice_a.receive_until("code='110'")
    alice_a.send(
        f"<iq xmlns='jabber:client' type='set' id='cluster-policy-instant' to='{policy_room}'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<x xmlns='jabber:x:data' type='submit'/></query></iq>"
    )
    alice_a.receive_until("cluster-policy-instant")
    bob_b.send(
        f"<presence xmlns='jabber:client' to='{policy_room}/Remote'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    bob_b.receive_until("code='110'")
    alice_a.receive_until(f"from='{policy_room}/Remote'")
    alice_a.send(
        f"<iq xmlns='jabber:client' type='set' id='cluster-policy-moderated' to='{policy_room}'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<x xmlns='jabber:x:data' type='submit'>"
        "<field var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>"
        "<field var='muc#roomconfig_moderatedroom'><value>1</value></field>"
        "<field var='muc#roomconfig_whois'><value>moderators</value></field>"
        "</x></query></iq>"
    )
    alice_a.receive_until("cluster-policy-moderated")
    remote_demoted, _ = bob_b.receive_until("role='visitor'")
    fixture.check(
        f"from='{policy_room}/Remote'" in remote_demoted,
        "moderated room configuration did not update the remote-node occupant role",
    )
    bob_b.send(
        f"<message xmlns='jabber:client' to='{policy_room}' type='groupchat' id='cluster-policy-muted'>"
        "<body>must be rejected while visitor</body></message>"
    )
    muted, _ = bob_b.receive_until("cluster-policy-muted")
    fixture.check(
        "type='error'" in muted and "forbidden" in muted,
        "remote-node visitor retained voice after moderated configuration",
    )
    alice_a.send(
        f"<iq xmlns='jabber:client' type='set' id='cluster-policy-whois' to='{policy_room}'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<x xmlns='jabber:x:data' type='submit'>"
        "<field var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>"
        "<field var='muc#roomconfig_whois'><value>anyone</value></field>"
        "</x></query></iq>"
    )
    alice_a.receive_until("cluster-policy-whois")
    # The preceding moderated+whois=moderators update can leave an older
    # privacy-safe Owner presence queued behind Remote's role update.  Wait
    # for the newly disclosed real JID itself so asynchronous cross-node
    # delivery order cannot make that stale frame satisfy the assertion.
    disclosed, _ = bob_b.receive_until(f"jid='{ALICE}@{DOMAIN}/alice-node-a'")
    fixture.check(
        f"from='{policy_room}/Owner'" in disclosed,
        "non-anonymous room configuration did not update remote-node JID visibility",
    )
    alice_a.send(
        f"<iq xmlns='jabber:client' type='set' id='cluster-policy-members' to='{policy_room}'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<x xmlns='jabber:x:data' type='submit'>"
        "<field var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>"
        "<field var='muc#roomconfig_membersonly'><value>1</value></field>"
        "</x></query></iq>"
    )
    alice_a.receive_until("cluster-policy-members")
    evicted_by_policy, _ = bob_b.receive_until("code='322'")
    fixture.check(
        "type='unavailable'" in evicted_by_policy,
        "members-only configuration did not evict the remote-node non-member",
    )

    resume_id = bob_b.enable_resumption()
    bob_b.abort()
    endpoint(HTTP_B, XMPP_B)
    bob_b = DeviceXmppWebSocket(
        BOB,
        PASSWORD,
        "ignored-after-muc-resume",
        device_id=bob_device_id,
        resume=(resume_id, 0),
    )
    bob_b.send(
        f"<message xmlns='jabber:client' to='{room}' type='groupchat' id='resumed-muc-send'>"
        "<body>SM connection ownership rebound</body></message>"
    )
    resumed_group, _ = alice_a.receive_until("resumed-muc-send")
    fixture.check(
        "SM connection ownership rebound" in resumed_group,
        "resumed MUC actor did not retain epoch with the new connection owner",
    )

    alice_b.send(
        f"<presence xmlns='jabber:client' to='{room}/Alice'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    collision, _ = alice_b.receive_until("type='error'")
    fixture.check(
        "conflict" in collision,
        "Redis MUC nickname reservation did not reject an exact duplicate",
    )

    bob_b.send(
        f"<message xmlns='jabber:client' to='{room}' type='groupchat' id='cluster-muc-message'>"
        "<body>cross-node group message</body></message>"
    )
    alice_group, _ = alice_a.receive_until("cluster-muc-message")
    fixture.check(
        f"from='{room}/Bob'" in alice_group and "cross-node group message" in alice_group,
        "cross-node MUC message was not broadcast",
    )

    # Both items must use one room transaction. A missing second nickname
    # cannot leave the first affiliation behind.
    alice_a.send(
        f"<iq xmlns='jabber:client' to='{room}' type='set' id='cluster-admin-failed'>"
        "<query xmlns='http://jabber.org/protocol/muc#admin'>"
        f"<item jid='{CAROL}@{DOMAIN}' affiliation='member'/>"
        "<item nick='Missing' role='visitor'/>"
        "</query></iq>"
    )
    failed_batch, _ = alice_a.receive_until("cluster-admin-failed")
    fixture.check(
        "type='error'" in failed_batch and "item-not-found" in failed_batch,
        "MUC admin batch accepted a missing second role target",
    )
    alice_a.send(
        f"<iq xmlns='jabber:client' to='{room}' type='get' id='cluster-admin-rollback-read'>"
        "<query xmlns='http://jabber.org/protocol/muc#admin'>"
        "<item affiliation='member'/></query></iq>"
    )
    rolled_back, _ = alice_a.receive_until("cluster-admin-rollback-read")
    fixture.check(
        "type='result'" in rolled_back and f"{CAROL}@{DOMAIN}" not in rolled_back,
        "failed MUC admin batch retained its first affiliation change",
    )
    alice_a.send(
        f"<iq xmlns='jabber:client' to='{room}' type='set' id='cluster-admin-mixed'>"
        "<query xmlns='http://jabber.org/protocol/muc#admin'>"
        f"<item jid='{CAROL}@{DOMAIN}' affiliation='member'/>"
        "<item nick='Bob' role='visitor'/>"
        "</query></iq>"
    )
    mixed_result, _ = alice_a.receive_until("cluster-admin-mixed")
    fixture.check("type='result'" in mixed_result, "mixed MUC admin batch was rejected")
    role_notice, _ = bob_b.receive_until("role='visitor'")
    fixture.check(
        f"from='{room}/Bob'" in role_notice and "type='unavailable'" not in role_notice,
        "mixed MUC admin batch did not deliver Bob's new role across nodes",
    )
    alice_a.send(
        f"<iq xmlns='jabber:client' to='{room}' type='get' id='cluster-admin-commit-read'>"
        "<query xmlns='http://jabber.org/protocol/muc#admin'>"
        "<item affiliation='member'/></query></iq>"
    )
    committed, _ = alice_a.receive_until("cluster-admin-commit-read")
    fixture.check(
        "type='result'" in committed and f"{CAROL}@{DOMAIN}" in committed,
        "mixed MUC admin batch did not commit Carol's affiliation",
    )
    alice_a.send(
        f"<iq xmlns='jabber:client' to='{room}' type='set' id='cluster-admin-mixed'>"
        "<query xmlns='http://jabber.org/protocol/muc#admin'>"
        f"<item jid='{CAROL}@{DOMAIN}' affiliation='outcast'/>"
        "<item nick='Bob' role='none'/>"
        "</query></iq>"
    )
    changed_retry, _ = alice_a.receive_until("cluster-admin-mixed")
    fixture.check(
        "type='error'" in changed_retry and "conflict" in changed_retry,
        "changed payload reused a committed MUC admin IQ identity",
    )

    alice_a.send(
        f"<iq xmlns='jabber:client' to='{room}' type='set' id='cluster-kick'>"
        "<query xmlns='http://jabber.org/protocol/muc#admin'>"
        "<item nick='Bob' role='none'><reason>runtime kick</reason></item>"
        "</query></iq>"
    )
    kick_result, _ = alice_a.receive_until("cluster-kick")
    fixture.check(
        "type='result'" in kick_result,
        "cluster MUC kick was rejected before status delivery",
    )
    kicked, _ = bob_b.receive_until("code='307'")
    fixture.check("type='unavailable'" in kicked, "remote kick was not acknowledged by owner node")
    bob_b.send(
        f"<message xmlns='jabber:client' to='{room}' type='groupchat' id='kicked-send'>"
        "<body>must not pass</body></message>"
    )
    rejected, _ = bob_b.receive_until("kicked-send")
    fixture.check("type='error'" in rejected, "kicked session retained MUC send authority")

    alice_b.send(
        f"<presence xmlns='jabber:client' to='{room}/Bob'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    alice_b.receive_until("code='110'")
    bob_b.close()
    alice_b.send(
        f"<message xmlns='jabber:client' to='{room}' type='groupchat' id='reused-nick-send'>"
        "<body>replacement survived old drop</body></message>"
    )
    replacement_message, _ = alice_a.receive_until("reused-nick-send")
    fixture.check(
        "replacement survived old drop" in replacement_message,
        "old kicked session Drop removed the reused nickname",
    )

    bob_b = fixture.XmppWebSocket(BOB, PASSWORD, "bob-node-b-rejoined")
    bob_b.send(
        f"<presence xmlns='jabber:client' to='{room}/Bob2'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    bob_b.receive_until("code='110'")
    alice_a.send(
        f"<iq xmlns='jabber:client' to='{room}' type='set' id='cluster-ban'>"
        "<query xmlns='http://jabber.org/protocol/muc#admin'>"
        f"<item jid='{BOB}@{DOMAIN}' affiliation='outcast'><reason>runtime ban</reason></item>"
        "</query></iq>"
    )
    alice_a.receive_until("cluster-ban")
    banned, _ = bob_b.receive_until("code='301'")
    fixture.check("type='unavailable'" in banned, "remote ban did not evict exact occupancy")
    bob_b.send(
        f"<message xmlns='jabber:client' to='{room}' type='groupchat' id='banned-send'>"
        "<body>must not pass after ban</body></message>"
    )
    ban_rejected, _ = bob_b.receive_until("banned-send")
    fixture.check("type='error'" in ban_rejected, "banned session retained MUC send authority")

    alice_a.send(
        f"<iq xmlns='jabber:client' to='{room}' type='set' id='cluster-destroy'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<destroy><reason>runtime destroy</reason></destroy>"
        "</query></iq>"
    )
    alice_a.receive_until("cluster-destroy")
    destroyed_remote, _ = alice_b.receive_until("<destroy")
    fixture.check(
        "type='unavailable'" in destroyed_remote,
        "room destroy did not revoke the exact remote occupancy",
    )

    # Recreate the same room/nickname after destroy. A delayed destroy control
    # must carry the previous occupancy identities and cannot match this join.
    alice_b.send(
        f"<presence xmlns='jabber:client' to='{room}/Bob'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    alice_b.receive_until("code='110'")
    alice_b.send(
        f"<message xmlns='jabber:client' to='{room}' type='groupchat' id='post-destroy-rejoin'>"
        "<body>new room epoch remains live</body></message>"
    )
    alice_b.receive_until("post-destroy-rejoin")

    # Process shutdown must send XEP-0045 status 332 to local MUC occupants
    # before draining their transports.
    shutdown_room = f"shutdown-room@conference.{DOMAIN}"
    alice_a.send(
        f"<presence xmlns='jabber:client' to='{shutdown_room}/Alice'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    alice_a.receive_until("code='110'")
    alice_a.send(
        f"<iq xmlns='jabber:client' type='set' id='shutdown-room-instant' to='{shutdown_room}'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<x xmlns='jabber:x:data' type='submit'/></query></iq>"
    )
    alice_a.receive_until("shutdown-room-instant")
    # Exercise the stronger write boundary: SM ownership alone and inactive
    # CSI deferral must not make a shutdown notice disappear before close.
    alice_a.send("<enable xmlns='urn:xmpp:sm:3' resume='false'/>")
    shutdown_sm, _ = alice_a.receive_until("<enabled ")
    shutdown_sm_element = protocol_element(shutdown_sm)
    fixture.check(
        shutdown_sm_element.tag == f"{{{SM_NAMESPACE}}}enabled"
        and shutdown_sm_element.get("resume") in {None, "false", "0"}
        and shutdown_sm_element.get("id") is None,
        "shutdown fixture did not enable non-resumable stream management",
    )
    alice_a.send("<inactive xmlns='urn:xmpp:csi:0'/>")
    alice_a.send(
        "<iq xmlns='jabber:client' type='get' id='shutdown-csi-barrier'>"
        "<ping xmlns='urn:xmpp:ping'/></iq>"
    )
    shutdown_barrier, _ = alice_a.receive_until("shutdown-csi-barrier")
    fixture.check("type='result'" in shutdown_barrier, "shutdown CSI barrier did not complete")
    server_a_pid = int(os.environ["NORTHSTAR_CLUSTER_PID_A"])
    os.kill(server_a_pid, signal.SIGTERM)
    # Earlier self-presence can still be queued for this room. Wait for its
    # shutdown notice while allowing notices for other rooms to arrive first.
    shutdown_deadline = time.monotonic() + 10
    shutdown_presence = ""
    while time.monotonic() < shutdown_deadline:
        frame, _ = alice_a.receive_until(
            "code='332'", timeout=max(0.1, shutdown_deadline - time.monotonic())
        )
        if f"from='{shutdown_room}/Alice'" in frame:
            shutdown_presence = frame
            break
    fixture.check(
        "type='unavailable'" in shutdown_presence
        and "code='332'" in shutdown_presence,
        f"graceful shutdown omitted XEP-0045 status 332: {shutdown_presence}",
    )

    alice_a.close()
    alice_b.close()
    bob_b.close()
    print(
        "cluster: Redis full-resource conflict/session routing, delivery acknowledgements, cross-node Carbons, "
        "subscription notifications, initial-presence replay, versioned roster pushes, global MUC roster, "
        "runtime room-policy synchronization, exact nickname reservation, broadcasts and shutdown 332 passed"
    )


def expect_no_frame(client: object, marker: str, timeout: float = 0.75) -> None:
    try:
        frame, _ = client.receive_until(marker, timeout=timeout)
    except (TimeoutError, socket.timeout):
        return
    raise AssertionError(
        f"unexpected cluster delivery was received for {marker}: {frame}"
    )


def expect_no_fault_frames(client: object, markers: tuple[str, ...], timeout: float = 0.75) -> None:
    """Check every received frame so one forbidden marker cannot hide another."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            frame = client.receive(max(0.1, deadline - time.monotonic()))
        except (TimeoutError, socket.timeout):
            return
        fixture.check(
            not any(marker in frame for marker in markers),
            f"fail-closed cluster delivered a rejected stanza: {frame}",
        )


def run_faults() -> None:
    fixture.check(
        REDIS_PORT > 0
        and REDIS_PID > 0
        and REDIS_PASSWORD
        and REDIS_CA
        and REDIS_CERT
        and REDIS_KEY,
        "Redis TLS fault-injection environment is incomplete",
    )
    # A was restarted after the shutdown test. B may still be reconciling
    # its subscription and routes on the 30-second maintenance cycle.
    fixture.check(
        wait_for_cluster_recovery((HTTP_A, HTTP_B), time.monotonic() + 40),
        "cluster nodes did not recover after the shutdown/restart scenario",
    )
    prefix = f"northstar:{DOMAIN}"
    endpoint(HTTP_A, XMPP_A)
    alice_a = fixture.XmppWebSocket(ALICE, PASSWORD, "fault-alice")
    alice_a.send("<enable xmlns='urn:xmpp:sm:3' resume='false'/>")
    sm_enabled, _ = alice_a.receive_until("<enabled ")
    fixture.check("urn:xmpp:sm:3" in sm_enabled, "fault sender could not enable SM")
    endpoint(HTTP_B, XMPP_B)
    bob_b = fixture.XmppWebSocket(BOB, PASSWORD, "fault-bob")
    bob_full = f"{BOB}@{DOMAIN}/fault-bob"
    wait_for_peer_routes(alice_a, bob_b, f"{ALICE}@{DOMAIN}/fault-alice", bob_full)
    bob_route = f"{prefix}:session:{bob_full}"
    bob_node = redis_cli("get", bob_route)
    fixture.check(bool(bob_node), "Bob's Redis session route is absent")
    bob_alive = f"{prefix}:node:{bob_node}:alive"
    bob_channel = f"{prefix}:node:{bob_node}"
    fixture.check(
        all(metric_value(port, "xmpp_cluster_operational_state") == 2 for port in (METRICS_A, METRICS_B)),
        "both nodes must be Healthy before the Redis pause",
    )

    # Pause the real control plane beyond the Redis client's bounded response
    # timeout. HTTP remains independently healthy; the stanza is not routed
    # around Redis. A fresh request after SIGCONT proves pool and PubSub
    # recovery rather than relying on the stalled request completing later.
    os.kill(REDIS_PID, signal.SIGSTOP)
    try:
        time.sleep(0.25)
        redis_status = pathlib.Path(f"/proc/{REDIS_PID}/status").read_text()
        fixture.check(
            re.search(r"^State:\s+T\b", redis_status, re.MULTILINE) is not None,
            "the owned Redis process did not enter the stopped state",
        )
        for port in (HTTP_A, HTTP_B):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz", timeout=2) as response:
                fixture.check(response.status == 200, "node readiness failed during Redis pause")
        alice_a.send(
            f"<message xmlns='jabber:client' to='{bob_full}' type='normal' id='redis-pause-bounded'>"
            "<body>must not bypass the paused control plane</body>"
            # The fault assertion is about a stale Redis command executing
            # after recovery; no-store cannot be accepted into PostgreSQL.
            "<no-store xmlns='urn:xmpp:hints'/></message>"
        )
        rejected, _ = alice_a.receive_until("redis-pause-bounded", timeout=6)
        fixture.check(
            "type='error'" in rejected and "service-unavailable" in rejected,
            f"paused Redis no-store route did not fail explicitly: {rejected}",
        )
        # Do not use a wall-clock sleep from the client's socket write: message
        # admission and archive work happen before Redis routing, so that
        # creates a load-dependent race. An XEP-0198 request is processed in
        # stream order and becomes the deterministic barrier proving the
        # message handler itself completed while Redis remained paused.
        alice_a.send("<r xmlns='urn:xmpp:sm:3'/>")
        handled, _ = alice_a.receive_until("<a ", timeout=6)
        fixture.check(
            "urn:xmpp:sm:3" in handled,
            "server did not finish the paused-Redis stanza within its bounded timeout",
        )
        fixture.check(
            offline_marker_count("redis-pause-bounded") == 0,
            "no-store fault marker entered the PostgreSQL offline queue",
        )
        # The no-store request may be the first command to notice the outage.
        # Wait for the actual fail-closed health decision on both nodes before
        # asserting the admission policy for an ordinary direct message.
        # PubSub may fence one node first; the other can observe the outage on
        # its 30-second maintenance tick, whose pass has a 25-second budget.
        fenced_states = wait_for_cluster_fail_closed(
            (METRICS_A, METRICS_B), time.monotonic() + 70
        )
        fixture.check(
            fenced_states == (3, 3),
            f"both nodes did not enter FailClosed while Redis was stopped: {fenced_states}",
        )
        for port in (HTTP_A, HTTP_B):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz", timeout=2).close()
            except urllib.error.HTTPError as error:
                fixture.check(error.code == 503, f"fenced readiness returned {error.code}")
            else:
                raise AssertionError("fenced node remained ready during Redis outage")

        forbidden_markers = (
            "redis-pause-bounded",
            "redis-pause-full-fail-closed",
            "redis-pause-bare-fail-closed",
        )
        for target, marker in (
            (bob_full, forbidden_markers[1]),
            (f"{BOB}@{DOMAIN}", forbidden_markers[2]),
        ):
            alice_a.send(
                f"<message xmlns='jabber:client' to='{target}' type='chat' id='{marker}'>"
                "<body>fail closed while Redis is stopped</body></message>"
            )
            rejected, _ = alice_a.receive_until(marker, timeout=6)
            fixture.check(
                "type='error'" in rejected and "service-unavailable" in rejected,
                f"ordinary chat was not rejected by FailClosed: {rejected}",
            )
            alice_a.send("<r xmlns='urn:xmpp:sm:3'/>")
            handled, _ = alice_a.receive_until("<a ", timeout=6)
            fixture.check(
                "urn:xmpp:sm:3" in handled,
                "fail-closed ordinary chat did not finish before the SM barrier",
            )
            fixture.check(
                offline_marker_count(marker) == 0,
                f"fail-closed ordinary chat entered the PostgreSQL queue: {marker}",
            )
            expect_no_fault_frames(bob_b, forbidden_markers)
    finally:
        os.kill(REDIS_PID, signal.SIGCONT)
    fixture.check(
        wait_for_cluster_recovery((HTTP_A, HTTP_B), time.monotonic() + 40),
        "cluster nodes did not recover after the Redis pause",
    )
    expect_no_fault_frames(bob_b, forbidden_markers)
    bob_b.close()
    time.sleep(0.5)
    bob_b = fixture.XmppWebSocket(BOB, PASSWORD, "fault-bob")
    expect_no_fault_frames(bob_b, forbidden_markers)
    time.sleep(0.25)
    alice_a.send(
        f"<message xmlns='jabber:client' to='{bob_full}' type='chat' id='redis-pause-recovery'>"
        "<body>fresh route after Redis resumes</body></message>"
    )
    recovered, observed = bob_b.receive_until("redis-pause-recovery", timeout=10)
    fixture.check(
        "fresh route after Redis resumes" in recovered
        and all(not any(marker in frame for marker in forbidden_markers) for frame in observed),
        "cluster route did not recover after Redis SIGCONT",
    )
    for marker in forbidden_markers:
        fixture.check(
            offline_marker_count(marker) == 0,
            f"rejected Redis-pause message entered the PostgreSQL queue after recovery: {marker}",
        )

    # A hostile/buggy trusted broker publisher cannot make the listener parse
    # an unbounded body. The subsequent authenticated route proves liveness.
    authentication_failures_before = metric_value(
        METRICS_B, "xmpp_cluster_authentication_failures_total"
    )
    rejection_log = pathlib.Path(LOG_B)
    rejection_offset = rejection_log.stat().st_size
    injected_at = time.monotonic()
    redis_cli("-x", "publish", bob_channel, input_bytes=b"x" * (2 * 1024 * 1024 + 1))
    fixture.check(
        wait_for_authentication_rejection(rejection_log, rejection_offset, injected_at + 3),
        "node B did not reject the oversized Redis envelope within the original three-second window",
    )
    # The metrics endpoint intentionally caches complete scrapes for five
    # seconds. Keep the security action's three-second deadline above, then
    # separately verify its counter after that existing cache can expire.
    metrics_deadline = injected_at + 5 + 3
    counter_updated = False
    while (remaining := metrics_deadline - time.monotonic()) > 0:
        observed_counter = metric_value(
            METRICS_B,
            "xmpp_cluster_authentication_failures_total",
            timeout=min(3, remaining),
        )
        if observed_counter > authentication_failures_before:
            counter_updated = time.monotonic() <= metrics_deadline
            break
        remaining = metrics_deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.05, remaining))
    fixture.check(
        counter_updated,
        "node B rejected the oversized envelope but its refreshed authentication counter did not advance",
    )
    alice_a.send(
        f"<message xmlns='jabber:client' to='{bob_full}' type='chat' id='after-oversize'>"
        "<body>listener remains live</body></message>"
    )
    bob_b.receive_until("after-oversize")

    # Mutate an otherwise healthy current-version heartbeat in both
    # directions. The source-derived contract and the live node heartbeat
    # must agree first; otherwise this fixture would silently test source
    # text against a stale binary.
    fixture.check(
        redis_cli("get", bob_alive) == CLUSTER_PROTOCOL_VERSION,
        "node B heartbeat protocol version differs from the repository contract",
    )
    newer_cluster_protocol_version = str(int(CLUSTER_PROTOCOL_VERSION) + 1)
    older_cluster_protocol_version = str(max(1, int(CLUSTER_PROTOCOL_VERSION) - 1))

    # Mixed application versions fail closed in both directions. New wire
    # semantics must never be published to a node which could ignore them.
    redis_cli("set", bob_alive, newer_cluster_protocol_version, "EX", "90")
    alice_a.send(version_skew_probe_stanza(bob_full, "newer-peer-version"))
    newer_rejected, _ = alice_a.receive_until("newer-peer-version", timeout=6)
    fixture.check(
        "type='error'" in newer_rejected and "service-unavailable" in newer_rejected,
        f"unknown newer cluster delivery contract did not fail closed: {newer_rejected}",
    )
    expect_no_frame(bob_b, "newer-peer-version")
    redis_cli("set", bob_alive, older_cluster_protocol_version, "EX", "90")
    alice_a.send(version_skew_probe_stanza(bob_full, "legacy-peer-version"))
    legacy_rejected, _ = alice_a.receive_until("legacy-peer-version", timeout=6)
    fixture.check(
        "type='error'" in legacy_rejected and "service-unavailable" in legacy_rejected,
        f"older cluster application version did not fail closed: {legacy_rejected}",
    )
    expect_no_frame(bob_b, "legacy-peer-version")
    redis_cli("set", bob_alive, CLUSTER_PROTOCOL_VERSION, "EX", "90")

    # Claim a dedicated nonexistent full resource through the real
    # PostgreSQL process/connection authority, then pause node B so the test
    # harness is the only actor producing acknowledgements.  This exercises
    # the production fixed node channel and signed reverse envelope instead
    # of the removed per-request ACK channel or an unauthoritative Redis key.
    fixture.check(
        PID_B > 0 and NODE_B_PRIVATE_KEY_DER,
        "node B process/signing fault fixture is incomplete",
    )
    fake_node = "node-b"
    fake_channel = f"{prefix}:node:{fake_node}"
    fake_full = f"{BOB}@{DOMAIN}/fake-ack-target"
    fake_connection = str(uuid.uuid4())
    node_b_authority = database_scalar(
        "SELECT instance_uuid::TEXT || '|' || instance_epoch::TEXT "
        "FROM cluster_node_instances "
        "WHERE xmpp_domain='cluster.localhost' AND node_id='node-b' "
        "AND lease_until>clock_timestamp() "
        "ORDER BY lease_until DESC LIMIT 1"
    )
    fixture.check("|" in node_b_authority, "node B PostgreSQL authority is absent")
    node_b_instance, node_b_epoch = node_b_authority.split("|", 1)

    # EXECUTE on the route capability is not enough to invent a connection.
    # It must first prove the exact live-session lease (or one of the two
    # bounded publication claims).  This negative probe is intentionally made
    # before the test fixture installs its exact lease.
    unbacked_connection = str(uuid.uuid4())
    authority_rejected = database_scalar(
        "DO $cluster_route_negative$ DECLARE rejected BOOLEAN:=FALSE; BEGIN "
        "BEGIN PERFORM northstar_claim_cluster_session_route("
        f"'{DOMAIN}','{fake_full}','{BOB}@{DOMAIN}','node-b',"
        f"'{node_b_instance}'::UUID,{int(node_b_epoch)},"
        f"'{unbacked_connection}'::UUID,NULL::UUID,NULL::UUID,900); "
        "EXCEPTION WHEN SQLSTATE '55000' THEN rejected:=TRUE; END; "
        "IF NOT rejected THEN RAISE EXCEPTION "
        "'unbacked cluster route was accepted' USING ERRCODE='P0001'; END IF; "
        "END $cluster_route_negative$; SELECT 'rejected'"
    )
    fixture.check(
        authority_rejected == "rejected",
        f"unbacked cluster route negative probe did not complete: {authority_rejected}",
    )
    installed_lease = database_scalar(
        "INSERT INTO deployment_session_leases("
        "lease_id,connection_id,user_id,full_jid,lease_until) "
        f"SELECT '{fake_connection}'::UUID,'{fake_connection}'::UUID,id,"
        f"'{fake_full}',clock_timestamp()+INTERVAL '15 minutes' "
        f"FROM users WHERE username='{BOB}' "
        "RETURNING connection_id::TEXT"
    )
    fixture.check(
        installed_lease == fake_connection,
        f"fake exact live-session lease was not installed: {installed_lease}",
    )
    claim = database_scalar(
        "SELECT northstar_claim_cluster_session_route("
        f"'{DOMAIN}','{fake_full}','{BOB}@{DOMAIN}','node-b',"
        f"'{node_b_instance}'::UUID,{int(node_b_epoch)},"
        f"'{fake_connection}'::UUID,NULL::UUID,NULL::UUID,900)"
    )
    fixture.check(claim == "claimed", f"fake exact route claim failed: {claim}")
    subscriber = redis_subscriber(fake_channel)
    try:
        with paused_node_for_ack(PID_B):
            alice_a.send(
                f"<message xmlns='jabber:client' to='{fake_full}' type='normal' id='forged-ack'>"
                "<body>must not reach the live resource</body>"
                "<no-store xmlns='urn:xmpp:hints'/></message>"
            )
            request_envelope = subscriber_envelope(subscriber)
            request = validate_ack_probe_request(request_envelope, fake_full, fake_connection, "forged-ack")
            request_id = request["request_id"]
            nonce = request["ack_nonce"]
            ack_channel = f"{prefix}:node:{request_envelope['source_node']}"
            invalid_acks = (
                {
                    "request_id": "stale-request",
                    "nonce": nonce,
                    "node_id": fake_node,
                    "delivered": 1,
                    "accepted_full_jid": fake_full,
                    "delivery": request["delivery"],
                },
                {
                    "request_id": request_id,
                    "nonce": "wrong-nonce",
                    "node_id": fake_node,
                    "delivered": 1,
                    "accepted_full_jid": fake_full,
                    "delivery": request["delivery"],
                },
                {
                    "request_id": request_id,
                    "nonce": nonce,
                    "node_id": "wrong-node",
                    "delivered": 1,
                    "accepted_full_jid": fake_full,
                    "delivery": request["delivery"],
                },
            )
            for ack in invalid_acks:
                redis_cli(
                    "publish",
                    ack_channel,
                    signed_ack_envelope(request_envelope, ack),
                )
            oversized_ack = dict(invalid_acks[-1])
            oversized_ack["request_id"] = str(uuid.uuid4())
            oversized_ack["padding"] = "x" * 4097
            redis_cli(
                "publish",
                ack_channel,
                signed_ack_envelope(request_envelope, oversized_ack),
            )
            rejected, _ = alice_a.receive_until("forged-ack", timeout=5)
            fixture.check(
                "type='error'" in rejected and "service-unavailable" in rejected,
                f"invalid cluster ACKs did not fail the exact route: {rejected}",
            )
        expect_no_frame(bob_b, "forged-ack")
        deadline = time.monotonic() + 40
        fixture.check(
            wait_for_cluster_recovery((HTTP_A, HTTP_B), deadline),
            "cluster nodes did not rotate/reconcile after the invalid ACK timeout",
        )

        # A valid negative ACK is deliberately duplicated. It can end the
        # request once, but it cannot manufacture a positive delivery.
        duplicate_degradations = {
            port: metric_value(port, "xmpp_cluster_degraded_transitions_total")
            for port in (METRICS_A, METRICS_B)
        }
        with paused_node_for_ack(PID_B):
            alice_a.send(
                f"<message xmlns='jabber:client' to='{fake_full}' type='normal' id='duplicate-ack'>"
                "<body>duplicate negative acknowledgement</body>"
                "<no-store xmlns='urn:xmpp:hints'/></message>"
            )
            duplicate_envelope = subscriber_envelope(subscriber)
            duplicate_request = validate_ack_probe_request(
                duplicate_envelope, fake_full, fake_connection, "duplicate-ack", request
            )
            negative_ack = {
                "request_id": duplicate_request["request_id"],
                "nonce": duplicate_request["ack_nonce"],
                "node_id": fake_node,
                "delivered": 0,
                "accepted_full_jid": None,
                # Match the real node's serialized ACK so its later reply is
                # a replay, rather than a conflicting payload for this event.
                "mix_supported": 0,
                "mix_unsupported": 0,
                "mix_unknown": 0,
                "delivery": duplicate_request["delivery"],
            }
            duplicate_channel = f"{prefix}:node:{duplicate_envelope['source_node']}"
            signed_negative = signed_ack_envelope(duplicate_envelope, negative_ack)
            redis_cli("publish", duplicate_channel, signed_negative)
            redis_cli("publish", duplicate_channel, signed_negative)
            duplicate_rejected, _ = alice_a.receive_until("duplicate-ack", timeout=5)
            fixture.check(
                "type='error'" in duplicate_rejected
                and "service-unavailable" in duplicate_rejected,
                f"duplicate negative ACK did not fail the exact route: {duplicate_rejected}",
            )
        expect_no_frame(bob_b, "duplicate-ack")
    finally:
        database_scalar(
            "SELECT northstar_release_cluster_session_route("
            f"'{DOMAIN}','{fake_full}','node-b','{node_b_instance}'::UUID,"
            f"{int(node_b_epoch)},'{fake_connection}'::UUID)"
        )
        database_scalar(
            "DELETE FROM deployment_session_leases "
            f"WHERE connection_id='{fake_connection}'::UUID"
        )
        subscriber.terminate()
        subscriber.wait(timeout=5)

    # Late fault responses can rotate either listener. Wait within the same
    # recovery budget, then send a fresh message to verify the live route.
    fixture.check(
        wait_for_cluster_recovery((HTTP_A, HTTP_B), deadline),
        "cluster nodes did not recover before the fresh correlated delivery probe",
    )
    for port, before in duplicate_degradations.items():
        fixture.check(
            metric_value(port, "xmpp_cluster_degraded_transitions_total") == before,
            "duplicate negative ACK caused a new control-plane failure",
        )
    alice_a.send(
        f"<message xmlns='jabber:client' to='{bob_full}' type='chat' id='after-forged-acks'>"
        "<body>real correlated acknowledgement restored</body></message>"
    )
    bob_b.receive_until("after-forged-acks")

    # Kill node A without cleanup and wait for its exact PostgreSQL live lease,
    # process authority and disposable Redis lease to expire naturally. The same
    # exact resource must then be claimable on node B.  The test deliberately
    # does not edit either authority, so it covers the production ABA fence.
    endpoint(HTTP_A, XMPP_A)
    takeover_a = fixture.XmppWebSocket(ALICE, PASSWORD, "ttl-takeover")
    takeover_full = f"{ALICE}@{DOMAIN}/ttl-takeover"
    takeover_route = f"{prefix}:session:{takeover_full}"
    takeover_owner = redis_cli("get", takeover_route)
    fixture.check(takeover_owner == "node-a", "takeover route was not registered on node A")
    killed_at = time.monotonic()
    os.kill(int(os.environ["NORTHSTAR_CLUSTER_PID_A"]), signal.SIGKILL)
    snapshot_started_at = time.monotonic()
    takeover_authority = read_takeover_authority(takeover_full)
    takeover_alive = f"{prefix}:node:{takeover_owner}:alive"
    original_ttl = int(redis_cli("ttl", takeover_alive, timeout=3))
    fixture.check(
        time.monotonic() < killed_at + 15,
        "takeover authority snapshot exceeded the observation budget",
    )
    deadline = takeover_expiry_deadline(takeover_authority, original_ttl, killed_at, snapshot_started_at)
    fixture.check(
        wait_for_takeover_expiry(takeover_authority, takeover_alive, deadline),
        "crashed node live/process/Redis authority did not expire within its production lease budget",
    )
    endpoint(HTTP_B, XMPP_B)
    takeover_b = fixture.XmppWebSocket(ALICE, PASSWORD, "ttl-takeover")
    takeover_b.close()
    takeover_a.abort()
    alice_a.abort()
    bob_b.close()
    print(
        "cluster faults: rediss pool/PubSub SIGSTOP recovery, oversized payload rejection, "
        "version skew, stale/wrong/oversized/duplicate ACK handling, and SIGKILL TTL takeover passed"
    )


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "faults":
        run_faults()
    else:
        run()
