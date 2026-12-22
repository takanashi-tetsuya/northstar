#!/usr/bin/env python3
"""Two real cluster processes: lost envelopes and the durable-direct policy.

Roadmap H, part 3 (cluster-fault-evidence 5).  ``cluster-wsl.sh`` starts two
``northstar-server`` processes behind one Redis whose TLS frontend is the
fixture-owned relay ``test-redis-tls-unix-relay.py``.  This driver adds two
scenarios to the ones in ``cluster-wsl.py``:

``refill``
    The relay loses one signed envelope after Redis has counted node B's
    subscriber, so the publisher sees an ordinary delivery.  MUC groupchat
    and MUC private messages need no acknowledgement: both nodes stay
    healthy and node B refills them from PostgreSQL (cluster-reliability
    4.1 and 4.3).  Roster pushes, subscription requests and presence need a
    signed acknowledgement: the sender fails closed when it expires and
    recovers, while node B converges on its own from the roster journal, the
    pending requests and the session leases (4.2 and 4.6).

``degraded``
    Both processes run with ``CLUSTER_FAILURE_POLICY=durable_direct_only``.
    While Redis is stopped, only a bare ``chat`` enters the recipient spool;
    the PostgreSQL LISTEN connections of both processes are terminated too.
    After Redis resumes, the spooled message reaches the recipient's existing
    connection on the other process exactly once (D4, D6-D8).
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.request


ROOT = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("northstar_cluster_wsl", ROOT / "cluster-wsl.py")
cluster = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(cluster)
fixture = cluster.fixture
check = fixture.check

DOMAIN = cluster.DOMAIN
PASSWORD = cluster.PASSWORD
ALICE = cluster.ALICE
BOB = cluster.BOB
CAROL = cluster.CAROL
DROP_CONTROL = os.environ.get("NORTHSTAR_CLUSTER_DROP_CONTROL", "")

HEALTHY = 2
FAIL_CLOSED = 3
DURABLE_DIRECT_ONLY = 4
GROUPCHAT_REPAIRED = "xmpp_cluster_muc_groupchat_repaired_total"
PRIVATE_RESENT = "xmpp_cluster_muc_private_resent_total"
ROSTER_REPAIRS = "xmpp_cluster_roster_reconcile_repairs_total"
SUBSCRIPTION_REPLAYS = "xmpp_cluster_subscription_reconcile_replays_total"
GHOSTS_CLEARED = "xmpp_cluster_presence_ghosts_cleared_total"
DEGRADED_TRANSITIONS = "xmpp_cluster_degraded_transitions_total"
COUNTERS = (
    GROUPCHAT_REPAIRED,
    PRIVATE_RESENT,
    ROSTER_REPAIRS,
    SUBSCRIPTION_REPLAYS,
    GHOSTS_CLEARED,
    DEGRADED_TRANSITIONS,
)


class FrameLog:
    """Every frame one client receives, read on a background thread.

    While a log is open the caller must not read from (or write to) its
    client; the log owns the socket until ``close``.
    """

    def __init__(self, client: object) -> None:
        self.client = client
        self.entries: list[tuple[float, str]] = []
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.error: BaseException | None = None
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self) -> None:
        while not self.stop.is_set():
            try:
                frame = self.client.receive(2)
            except (TimeoutError, socket.timeout):
                continue
            except BaseException as error:  # reported by the waiting check
                self.error = error
                return
            with self.lock:
                self.entries.append((time.monotonic(), frame))

    def matching(self, *markers: str) -> list[tuple[float, str]]:
        with self.lock:
            return [entry for entry in self.entries if all(marker in entry[1] for marker in markers)]

    def tail(self, count: int = 20) -> list[str]:
        with self.lock:
            return [frame for _, frame in self.entries[-count:]]

    def close(self) -> None:
        self.stop.set()
        self.thread.join(5)
        check(not self.thread.is_alive(), "cluster frame reader did not stop")


def wait_until(predicate, deadline: float, interval: float = 0.2) -> bool:
    while True:
        if predicate():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(interval, remaining))


def counters() -> dict[str, tuple[int, int]]:
    return {
        name: (
            cluster.metric_value(cluster.METRICS_A, name),
            cluster.metric_value(cluster.METRICS_B, name),
        )
        for name in COUNTERS
    }


def operational_states() -> tuple[int, int]:
    return (
        cluster.metric_value(cluster.METRICS_A, "xmpp_cluster_operational_state", timeout=1),
        cluster.metric_value(cluster.METRICS_B, "xmpp_cluster_operational_state", timeout=1),
    )


def wait_for_states(expected: int, deadline: float) -> tuple[int, int] | None:
    observed = None

    def reached() -> bool:
        nonlocal observed
        observed = operational_states()
        return all(state == expected for state in observed)

    wait_until(reached, deadline, interval=0.1)
    return observed


def drop_control() -> pathlib.Path:
    check(bool(DROP_CONTROL), "the Redis relay drop control directory is not configured")
    directory = pathlib.Path(DROP_CONTROL)
    check(directory.is_dir() and not directory.is_symlink(), "the Redis relay drop control is not a directory")
    return directory


def arm_loss(name: str, channel: str, markers: list[str]) -> None:
    """Make the relay lose the next message on ``channel`` with every marker."""
    directory = drop_control()
    for suffix in ("rule", "armed", "rejected", "dropped"):
        check(not (directory / f"{name}.{suffix}").exists(), f"loss rule {name} was already used")
    temporary = directory / f".{name}.rule.tmp"
    temporary.write_text(json.dumps({"channel": channel, "markers": markers}), encoding="utf-8")
    os.replace(temporary, directory / f"{name}.rule")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if (directory / f"{name}.armed").exists():
            return
        rejected = directory / f"{name}.rejected"
        if rejected.exists():
            raise AssertionError(f"relay rejected loss rule {name}: {rejected.read_text()}")
        time.sleep(0.01)
    raise AssertionError(f"relay did not arm loss rule {name}")


def wait_lost(name: str, timeout: float = 15) -> float:
    """Wait until the relay discarded the rule's message; return when."""
    path = drop_control() / f"{name}.dropped"
    check(
        wait_until(path.exists, time.monotonic() + timeout, interval=0.01),
        f"the relay never lost the envelope of rule {name}",
    )
    observed = time.monotonic()
    record = json.loads(path.read_text(encoding="utf-8"))
    check(record.get("dropped") == 1, f"rule {name} lost an unexpected number of envelopes: {record}")
    return observed


def node_channel(full_jid: str) -> str:
    prefix = f"northstar:{DOMAIN}"
    node = cluster.redis_cli("get", f"{prefix}:session:{full_jid}")
    check(bool(node), f"Redis has no session route for {full_jid}")
    return f"{prefix}:node:{node}"


def roster_interest(*clients: tuple[object, str]) -> None:
    for client, request_id in clients:
        client.send(
            f"<iq xmlns='jabber:client' type='get' id='{request_id}'>"
            "<query xmlns='jabber:iq:roster'/></iq>"
        )
        client.receive_until(request_id)


def sm_barrier(client: object, label: str) -> None:
    """An XEP-0198 request answered in stream order after earlier stanzas."""
    client.send("<r xmlns='urn:xmpp:sm:3'/>")
    handled, _ = client.receive_until("<a ", timeout=8)
    check("urn:xmpp:sm:3" in handled, f"server did not finish {label} before the SM barrier")


def exactly_once(log: FrameLog, label: str, *markers: str) -> tuple[float, str]:
    matches = log.matching(*markers)
    check(len(matches) == 1, f"{label} arrived {len(matches)} times: {[frame for _, frame in matches]}")
    return matches[0]


def run_refill() -> None:
    drop_control()
    check(
        cluster.wait_for_cluster_recovery((cluster.HTTP_A, cluster.HTTP_B), time.monotonic() + 60),
        "cluster nodes were not ready for the refill scenario",
    )
    room = f"refill-room@conference.{DOMAIN}"
    cluster.endpoint(cluster.HTTP_A, cluster.XMPP_A)
    alice_a = fixture.XmppWebSocket(ALICE, PASSWORD, "refill-alice")
    bob_a = fixture.XmppWebSocket(BOB, PASSWORD, "refill-bob-a")
    carol_a = fixture.XmppWebSocket(CAROL, PASSWORD, "refill-carol")
    cluster.endpoint(cluster.HTTP_B, cluster.XMPP_B)
    bob_b = fixture.XmppWebSocket(BOB, PASSWORD, "refill-bob")
    alice_b = fixture.XmppWebSocket(ALICE, PASSWORD, "refill-alice-b")
    cluster.wait_for_peer_routes(
        alice_a, bob_b, f"{ALICE}@{DOMAIN}/refill-alice", f"{BOB}@{DOMAIN}/refill-bob"
    )
    roster_interest(
        (alice_a, "refill-alice-roster"),
        (bob_a, "refill-bob-a-roster"),
        (carol_a, "refill-carol-roster"),
        (bob_b, "refill-bob-roster"),
        (alice_b, "refill-alice-b-roster"),
    )
    channel_b = node_channel(f"{BOB}@{DOMAIN}/refill-bob")
    check(
        node_channel(f"{ALICE}@{DOMAIN}/refill-alice-b") == channel_b
        and node_channel(f"{ALICE}@{DOMAIN}/refill-alice") != channel_b,
        "the refill clients did not land on two different processes",
    )

    # Alice sees Carol's presence; Carol's resources all stay on node A.
    alice_a.send(f"<presence xmlns='jabber:client' to='{CAROL}@{DOMAIN}' type='subscribe'/>")
    carol_a.receive_until("type='subscribe'")
    carol_a.send(f"<presence xmlns='jabber:client' to='{ALICE}@{DOMAIN}' type='subscribed'/>")
    alice_a.receive_until("type='subscribed'")
    carol_a.send("<presence xmlns='jabber:client'><status>REFILL-CAROL-STATE</status></presence>")
    alice_b.receive_until("REFILL-CAROL-STATE")

    alice_a.send(
        f"<presence xmlns='jabber:client' to='{room}/Alice'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    alice_a.receive_until("code='110'")
    alice_a.send(
        f"<iq xmlns='jabber:client' type='set' id='refill-instant-room' to='{room}'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<x xmlns='jabber:x:data' type='submit'/></query></iq>"
    )
    instant, _ = alice_a.receive_until("refill-instant-room")
    check("type='result'" in instant, f"refill room could not become instant: {instant}")
    bob_b.send(
        f"<presence xmlns='jabber:client' to='{room}/Bob'>"
        "<x xmlns='http://jabber.org/protocol/muc'/></presence>"
    )
    bob_b.receive_until("code='110'")
    alice_a.receive_until(f"from='{room}/Bob'")

    cluster.endpoint(cluster.HTTP_A, cluster.XMPP_A)
    carol_ghost = fixture.XmppWebSocket(CAROL, PASSWORD, "refill-ghost")
    alice_b.receive_until(f"from='{CAROL}@{DOMAIN}/refill-ghost'")
    check(operational_states() == (HEALTHY, HEALTHY), "both nodes must be healthy before the losses")
    before = counters()

    # Phase 1: no acknowledgement is expected, so the loss is silent.
    bob_log = FrameLog(bob_b)
    arm_loss("refill-groupchat", channel_b, ["REFILL-GROUPCHAT-LOST"])
    arm_loss("refill-private", channel_b, ["REFILL-PRIVATE-LOST"])
    alice_a.send(
        f"<message xmlns='jabber:client' to='{room}' type='groupchat' id='refill-groupchat'>"
        "<body>REFILL-GROUPCHAT-LOST</body></message>"
    )
    alice_a.receive_until("REFILL-GROUPCHAT-LOST")
    alice_a.send(
        f"<message xmlns='jabber:client' to='{room}/Bob' type='chat' id='refill-private'>"
        "<body>REFILL-PRIVATE-LOST</body></message>"
    )
    private_lost_at = wait_lost("refill-private")
    wait_lost("refill-groupchat")
    check(
        wait_until(
            lambda: bob_log.matching("REFILL-GROUPCHAT-LOST") and bob_log.matching("REFILL-PRIVATE-LOST"),
            time.monotonic() + 45,
        ),
        f"node B did not refill the lost groupchat and private message: {bob_log.tail()}",
    )
    time.sleep(3)  # a duplicate refill would arrive within this window
    _, groupchat = exactly_once(bob_log, "refilled groupchat", "REFILL-GROUPCHAT-LOST")
    check(
        "urn:xmpp:delay" in groupchat and f"from='{room}/Alice'" in groupchat,
        f"the groupchat was not refilled from the archive with a delay: {groupchat}",
    )
    resent_at, private = exactly_once(bob_log, "resent private message", "REFILL-PRIVATE-LOST")
    check(
        f"from='{room}/Alice'" in private and resent_at >= private_lost_at + 1,
        f"the private message was not resent from the outbox: {private}",
    )
    after_silent = counters()
    check(after_silent[GROUPCHAT_REPAIRED][1] > before[GROUPCHAT_REPAIRED][1], "node B did not count the refill")
    check(
        sum(after_silent[PRIVATE_RESENT]) > sum(before[PRIVATE_RESENT]),
        "no node counted the private outbox resend",
    )
    check(
        after_silent[DEGRADED_TRANSITIONS] == before[DEGRADED_TRANSITIONS]
        and operational_states() == (HEALTHY, HEALTHY),
        "a silent loss must not degrade either node",
    )

    # Phase 2: these hand-offs wait for node B's signed acknowledgement.
    # The sender fails closed when it expires; node B converges on its own.
    alice_log = FrameLog(alice_b)
    arm_loss("refill-roster", channel_b, [f"refill-roster@{DOMAIN}"])
    arm_loss("refill-subscribe", channel_b, ["type='subscribe'", f"{CAROL}@{DOMAIN}"])
    arm_loss("refill-ghost", channel_b, [f"{CAROL}@{DOMAIN}/refill-ghost", "type='unavailable'"])
    bob_a.send(
        "<iq xmlns='jabber:client' type='set' id='refill-roster-set'>"
        f"<query xmlns='jabber:iq:roster'><item jid='refill-roster@{DOMAIN}' name='Refill'/></query></iq>"
    )
    carol_a.send(
        f"<presence xmlns='jabber:client' to='{BOB}@{DOMAIN}' type='subscribe' id='refill-subscribe'/>"
    )
    carol_ghost.close()
    lost_at = {name: wait_lost(name) for name in ("refill-roster", "refill-subscribe", "refill-ghost")}
    roster_set, _ = bob_a.receive_until("refill-roster-set", timeout=10)
    check("type='result'" in roster_set, f"the roster change was not committed: {roster_set}")
    check(
        wait_until(
            lambda: cluster.metric_value(cluster.METRICS_A, DEGRADED_TRANSITIONS)
            > before[DEGRADED_TRANSITIONS][0],
            time.monotonic() + 15,
        ),
        "node A did not fail closed after its acknowledgement budget expired",
    )
    check(
        cluster.wait_for_cluster_recovery((cluster.HTTP_A, cluster.HTTP_B), time.monotonic() + 120),
        "node A did not recover after the lost acknowledgements",
    )
    conditions = {
        "roster push": (bob_log, ("jabber:iq:roster", f"refill-roster@{DOMAIN}")),
        "subscription request": (bob_log, ("type='subscribe'", f"from='{CAROL}@{DOMAIN}'")),
        "ghost presence": (alice_log, (f"from='{CAROL}@{DOMAIN}/refill-ghost'", "type='unavailable'")),
    }
    converged = wait_until(
        lambda: all(log.matching(*markers) for log, markers in conditions.values()),
        max(lost_at.values()) + 300,
        interval=1,
    )
    missing = [name for name, (log, markers) in conditions.items() if not log.matching(*markers)]
    check(
        converged,
        f"node B did not converge after the lost acknowledged hand-offs: missing={missing} "
        f"bob={bob_log.tail()} alice={alice_log.tail()} errors={bob_log.error!r} {alice_log.error!r}",
    )
    time.sleep(3)
    for name, rule, earliest in (
        ("roster push", "refill-roster", 10),
        ("subscription request", "refill-subscribe", 30),
        ("ghost presence", "refill-ghost", 20),
    ):
        log, markers = conditions[name]
        received_at, _ = exactly_once(log, name, *markers)
        check(
            received_at >= lost_at[rule] + earliest,
            f"the {name} arrived {received_at - lost_at[rule]:.1f}s after its loss: not a repair",
        )
    after = counters()
    for name, counter in (
        ("roster push", ROSTER_REPAIRS),
        ("subscription request", SUBSCRIPTION_REPLAYS),
        ("ghost presence", GHOSTS_CLEARED),
    ):
        check(after[counter][1] > before[counter][1], f"node B did not count the {name} repair")

    bob_log.close()
    alice_log.close()
    bob_b.send(f"<presence xmlns='jabber:client' to='{CAROL}@{DOMAIN}' type='unsubscribed'/>")
    for client in (alice_a, bob_a, carol_a, bob_b, alice_b):
        client.close()
    print(
        "cluster refill: lost groupchat and MUC private envelopes refilled without degrading "
        "either node; lost roster push, subscription request and unavailable presence failed the "
        "sender closed and converged on the receiving node; every repair arrived exactly once"
    )


def listen_backends() -> set[int]:
    raw = cluster.database_scalar(
        "SELECT pid FROM pg_stat_activity WHERE datname = current_database() "
        "AND query ILIKE 'LISTEN %' AND pid <> pg_backend_pid() ORDER BY pid;",
        timeout=10,
    )
    return {int(line) for line in raw.splitlines() if line.strip()}


def readiness_unavailable(port: int) -> bool:
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz", timeout=2).close()
    except urllib.error.HTTPError as error:
        return error.code == 503
    return False


def run_degraded() -> None:
    check(cluster.REDIS_PID > 0, "the Redis process id is required for the degraded scenario")
    check(
        cluster.wait_for_cluster_recovery((cluster.HTTP_A, cluster.HTTP_B), time.monotonic() + 60),
        "durable-direct nodes did not become ready",
    )
    check(operational_states() == (HEALTHY, HEALTHY), "both nodes must start healthy")
    alice_full = f"{ALICE}@{DOMAIN}/degraded-alice"
    bob_full = f"{BOB}@{DOMAIN}/degraded-bob"
    cluster.endpoint(cluster.HTTP_A, cluster.XMPP_A)
    alice_a = fixture.XmppWebSocket(ALICE, PASSWORD, "degraded-alice")
    alice_a.send("<enable xmlns='urn:xmpp:sm:3' resume='false'/>")
    enabled, _ = alice_a.receive_until("<enabled ")
    check("urn:xmpp:sm:3" in enabled, "degraded sender could not enable SM")
    cluster.endpoint(cluster.HTTP_B, cluster.XMPP_B)
    bob_b = fixture.XmppWebSocket(BOB, PASSWORD, "degraded-bob")
    cluster.wait_for_peer_routes(alice_a, bob_b, alice_full, bob_full)
    check(node_channel(alice_full) != node_channel(bob_full), "degraded clients share one process")
    listeners_before = listen_backends()
    check(len(listeners_before) >= 2, f"both processes must hold a LISTEN connection: {listeners_before}")
    markers = ("degraded-live-only", "degraded-full-jid", "degraded-spooled")

    os.kill(cluster.REDIS_PID, signal.SIGSTOP)
    try:
        # A volatile stanza is the first command to notice the stopped Redis.
        alice_a.send(
            f"<message xmlns='jabber:client' to='{bob_full}' type='normal' id='degraded-live-only'>"
            "<body>volatile while Redis is stopped</body><no-store xmlns='urn:xmpp:hints'/></message>"
        )
        rejected, _ = alice_a.receive_until("degraded-live-only", timeout=8)
        check(
            "type='error'" in rejected and "service-unavailable" in rejected,
            f"a volatile stanza was not rejected while Redis was stopped: {rejected}",
        )
        sm_barrier(alice_a, "the volatile stanza")
        states = wait_for_states(DURABLE_DIRECT_ONLY, time.monotonic() + 70)
        check(states == (DURABLE_DIRECT_ONLY, DURABLE_DIRECT_ONLY), f"nodes did not enter durable_direct_only: {states}")
        check(
            all(readiness_unavailable(port) for port in (cluster.HTTP_A, cluster.HTTP_B)),
            "a durable-direct node reported ready while Redis was stopped",
        )
        alice_a.send(
            f"<message xmlns='jabber:client' to='{bob_full}' type='chat' id='degraded-full-jid'>"
            "<body>degraded-full-jid</body></message>"
        )
        rejected, _ = alice_a.receive_until("degraded-full-jid", timeout=8)
        check(
            "type='error'" in rejected and "service-unavailable" in rejected,
            f"a full-JID chat entered the durable-direct spool: {rejected}",
        )
        sm_barrier(alice_a, "the full-JID chat")
        alice_a.send(
            f"<message xmlns='jabber:client' to='{BOB}@{DOMAIN}' type='chat' id='degraded-spooled'>"
            "<body>degraded-spooled</body></message>"
        )
        sm_barrier(alice_a, "the spooled chat")
        check(cluster.offline_marker_count("degraded-full-jid") == 0, "the rejected chat was stored")
        check(cluster.offline_marker_count("degraded-spooled") == 1, "the bare chat was not spooled")
        cluster.expect_no_fault_frames(bob_b, markers, timeout=1.5)
        # Lose every PostgreSQL notification channel as well: the spool wake
        # committed with the chat must not depend on NOTIFY.
        terminated = cluster.database_scalar(
            "SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = current_database() AND query ILIKE 'LISTEN %' "
            "AND pid <> pg_backend_pid()) AS terminated;",
            timeout=10,
        )
        check(int(terminated) >= 2, f"could not terminate the LISTEN connections: {terminated}")
        cluster.expect_no_fault_frames(bob_b, markers, timeout=1.5)
    finally:
        os.kill(cluster.REDIS_PID, signal.SIGCONT)
    check(
        cluster.wait_for_cluster_recovery((cluster.HTTP_A, cluster.HTTP_B), time.monotonic() + 60),
        "durable-direct nodes did not recover after Redis resumed",
    )
    delivered, frames = bob_b.receive_until("degraded-spooled", timeout=60)
    check(
        "<body>degraded-spooled</body>" in delivered and f"from='{alice_full}'" in delivered,
        f"the spooled chat did not reach Bob's connection on the other process: {delivered}",
    )
    check(
        not any(marker in frame for frame in frames for marker in markers[:2]),
        f"a rejected stanza was delivered after recovery: {frames}",
    )
    cluster.expect_no_frame(bob_b, "degraded-spooled", timeout=3)
    check(
        wait_until(lambda: cluster.offline_marker_count("degraded-spooled") == 0, time.monotonic() + 15),
        "the delivered chat stayed in the offline spool",
    )
    check(
        wait_until(lambda: len(listen_backends() - listeners_before) >= 2, time.monotonic() + 30),
        "the processes did not re-establish their LISTEN connections",
    )
    alice_a.close()
    bob_b.close()
    print(
        "cluster degraded: durable_direct_only spooled only the bare chat while Redis was stopped, "
        "survived lost LISTEN connections, and replayed the chat exactly once to the recipient's "
        "connection on the other process"
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["refill"]:
        run_refill()
    elif sys.argv[1:] == ["degraded"]:
        run_degraded()
    else:
        raise SystemExit("usage: cluster-reliability-wsl.py refill|degraded")
