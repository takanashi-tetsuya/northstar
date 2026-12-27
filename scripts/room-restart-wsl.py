#!/usr/bin/env python3
"""A room keeps its messages for a client that is away while the server restarts.

`prepare` connects two clients to a room and leaves without closing their
sessions. The caller then stops the server gracefully and starts it again.
`verify` resumes one session, sends to the room, and only then resumes the
other one, which must get what it missed.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import sys


ROOT = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("northstar_integration", ROOT / "integration-wsl.py")
fixture = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(fixture)

SENDER = "room_restart_sender"
AWAY = "room_restart_away"
PASSWORD = "room-restart-password-123"
ROOM = f"room-restart@conference.{fixture.DOMAIN}"
MISSED = ("missed while away 1", "missed while away 2")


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


def connect(username: str):
    client = fixture.XmppWebSocket(username, PASSWORD, "restart")
    client.send("<enable xmlns='urn:xmpp:sm:3' resume='true'/>")
    enabled, _ = client.receive_until("<enabled ")
    previous = re.search(r"\bid=['\"]([^'\"]+)['\"]", enabled)
    fixture.check(previous is not None, f"stream management gave no resumption ID: {enabled}")
    return client, previous.group(1)


def prepare(state: pathlib.Path) -> None:
    fixture.wait_ready()
    for username in (SENDER, AWAY):
        status, result = fixture.register_account(username, PASSWORD)
        fixture.check(status == 201, f"room restart fixture registration failed: {status} {result}")
    sender, sender_id = connect(SENDER)
    join(sender, "Sender")
    sender.send(
        f"<iq xmlns='jabber:client' type='set' id='restart-room' to='{ROOM}'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<x xmlns='jabber:x:data' type='submit'/></query></iq>"
    )
    configured, _ = sender.receive_until("restart-room")
    fixture.check("type='result'" in configured, f"room configuration failed: {configured}")
    away, away_id = connect(AWAY)
    join(away, "Away")
    state.write_text(json.dumps({SENDER: sender_id, AWAY: away_id}), encoding="utf-8")


def verify(state: pathlib.Path) -> None:
    fixture.wait_ready()
    previous = json.loads(state.read_text(encoding="utf-8"))
    sender = fixture.XmppWebSocket(SENDER, PASSWORD, "restart", resume=(previous[SENDER], 0))
    for index, body in enumerate(MISSED):
        sender.send(
            f"<message xmlns='jabber:client' type='groupchat' id='restart-{index}' to='{ROOM}'>"
            f"<body>{body}</body></message>"
        )
        reflected, _ = sender.receive_until(f"restart-{index}")
        fixture.check("type='error'" not in reflected, f"the room refused a message: {reflected}")
    away = fixture.XmppWebSocket(AWAY, PASSWORD, "restart", resume=(previous[AWAY], 0))
    for body in MISSED:
        away.receive_until(body)
    away.close()
    sender.close()
    print("integration: a room kept its messages for a client that was away during a restart")


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] not in {"prepare", "verify"}:
        raise SystemExit("usage: room-restart-wsl.py {prepare|verify} STATE_FILE")
    (prepare if sys.argv[1] == "prepare" else verify)(pathlib.Path(sys.argv[2]))


if __name__ == "__main__":
    main()
