#!/usr/bin/env python3
"""Clients come back at once after the server process was killed.

`prepare` connects clients and then kills the server under them, so that no
session is closed properly. `verify` runs against the next process.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import re
import signal
import sys


ROOT = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("northstar_integration", ROOT / "integration-wsl.py")
fixture = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(fixture)

DESK = "crash_desk"
PHONE = "crash_phone"
PASSWORD = "crash-recovery-password-123"
ROOM = f"crash-recovery@conference.{fixture.DOMAIN}"


def join(client, nick: str) -> None:
    client.send(
        f"<presence xmlns='jabber:client' to='{ROOM}/{nick}'>"
        "<x xmlns='http://jabber.org/protocol/muc'><history maxstanzas='0'/></x></presence>"
    )
    while True:
        reply, _ = client.receive_until(f"{ROOM}/{nick}")
        fixture.check("type='error'" not in reply, f"room join was refused: {reply}")
        if re.search(r"<status code=['\"]110['\"]", reply):
            return


def prepare(state: pathlib.Path) -> None:
    fixture.wait_ready()
    for username in (DESK, PHONE):
        status, result = fixture.register_account(username, PASSWORD)
        fixture.check(status == 201, f"crash fixture registration failed: {status} {result}")

    # A second login with the same resource takes the place of the first.
    first = fixture.XmppWebSocket(DESK, PASSWORD, "desk")
    desk = fixture.XmppWebSocket(DESK, PASSWORD, "desk")
    replaced, _ = first.receive_until("<conflict")
    fixture.check("stream" in replaced, f"the replaced stream got no stream error: {replaced}")

    join(desk, "Desk")
    desk.send(
        f"<iq xmlns='jabber:client' type='set' id='crash-room' to='{ROOM}'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<x xmlns='jabber:x:data' type='submit'/></query></iq>"
    )
    configured, _ = desk.receive_until("crash-room")
    fixture.check("type='result'" in configured, f"room configuration failed: {configured}")

    phone = fixture.XmppWebSocket(PHONE, PASSWORD, "phone")
    phone.send("<enable xmlns='urn:xmpp:sm:3' resume='true'/>")
    enabled, _ = phone.receive_until("<enabled ")
    previous = re.search(r"\bid=['\"]([^'\"]+)['\"]", enabled)
    fixture.check(previous is not None, f"stream management gave no resumption ID: {enabled}")
    state.write_text(json.dumps({"previd": previous.group(1)}), encoding="utf-8")

    os.kill(int(os.environ["XMPP_TEST_SERVER_PID"]), signal.SIGKILL)


def verify(state: pathlib.Path) -> None:
    fixture.wait_ready()
    previous = json.loads(state.read_text(encoding="utf-8"))["previd"]
    # Each of these has to work on the first try, long before the leases of
    # the killed process end.
    phone = fixture.XmppWebSocket(PHONE, PASSWORD, "phone", resume=(previous, 0))
    phone.close()
    desk = fixture.XmppWebSocket(DESK, PASSWORD, "desk")
    join(desk, "Desk")
    desk.close()
    print("integration: clients resumed, logged in and rejoined their room at once after a crash")


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] not in {"prepare", "verify"}:
        raise SystemExit("usage: crash-recovery-wsl.py {prepare|verify} STATE_FILE")
    (prepare if sys.argv[1] == "prepare" else verify)(pathlib.Path(sys.argv[2]))


if __name__ == "__main__":
    main()
