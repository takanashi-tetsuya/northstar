"""A minimal XMPP client for deployment tests: direct TLS, SCRAM-SHA-256 and XEP-0198.

It acknowledges stanzas only when the server asks, which the standard allows and many applications do.
"""

import base64
import hashlib
import hmac
import os
import socket
import ssl
import struct
import time
import xml.etree.ElementTree as ET

CLIENT = "{jabber:client}"
SM = "{urn:xmpp:sm:3}"
SASL = "urn:ietf:params:xml:ns:xmpp-sasl"
OMEMO = "eu.siacs.conversations.axolotl"


def encode(value):
    return base64.b64encode(value if isinstance(value, bytes) else value.encode()).decode()


def encrypted(text):
    """An envelope with the shape of an OMEMO message; the server looks at nothing else."""
    return (
        f"<encrypted xmlns='{OMEMO}'><header sid='1'><key rid='2'>{encode(text)}</key>"
        f"<iv>{encode(bytes(12))}</iv></header><payload>{encode(text)}</payload></encrypted>"
        f"<encryption xmlns='urn:xmpp:eme:0' namespace='{OMEMO}'/><store xmlns='urn:xmpp:hints'/>"
    )


def decrypted(message):
    payload = message.find(f"{{{OMEMO}}}encrypted/{{{OMEMO}}}payload")
    return None if payload is None else base64.b64decode(payload.text).decode()


class Client:
    def __init__(
        self, username, password, domain, address=("127.0.0.1", 5223), context=None, resource=None
    ):
        self.handled = 0
        self.managed = False
        self.requests = 0
        self.address = f"{username}@{domain}"
        self.domain = domain
        context = context or ssl.create_default_context()
        self.socket = context.wrap_socket(
            socket.create_connection(address, timeout=30), server_hostname=domain
        )
        self.open()
        self.authenticate(username, password)
        self.open()
        named = f"<resource>{resource}</resource>" if resource else ""
        self.write(
            "<iq type='set' id='bind'>"
            f"<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>{named}</bind></iq>"
        )
        bound = self.read()
        assert bound.get("type") == "result", ET.tostring(bound).decode()
        self.write("<enable xmlns='urn:xmpp:sm:3'/>")
        self.wait(lambda element: element.tag == f"{SM}enabled")
        self.managed, self.handled = True, 0
        self.write("<presence/>")

    def write(self, text):
        self.socket.sendall(text.encode())

    def open(self):
        self.parser = ET.XMLPullParser(["start", "end"])
        self.depth = 0
        self.write(
            f"<stream:stream to='{self.domain}' version='1.0' xmlns='jabber:client' "
            "xmlns:stream='http://etherx.jabber.org/streams'>"
        )
        return self.read()

    def read(self):
        while True:
            for event, element in self.parser.read_events():
                self.depth += 1 if event == "start" else -1
                if event == "end" and self.depth == 1:
                    return element
                assert self.depth, "the server closed the stream"
            data = self.socket.recv(65536)
            assert data, "the server closed the connection"
            self.parser.feed(data)

    def authenticate(self, username, password):
        bare = f"n={username},r={encode(os.urandom(18))}"
        self.write(
            f"<auth xmlns='{SASL}' mechanism='SCRAM-SHA-256'>{encode('n,,' + bare)}</auth>"
        )
        challenge = self.read()
        assert challenge.tag == f"{{{SASL}}}challenge", ET.tostring(challenge).decode()
        first = base64.b64decode(challenge.text).decode()
        fields = dict(field.split("=", 1) for field in first.split(","))
        salted = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), base64.b64decode(fields["s"]), int(fields["i"])
        )
        key = hmac.digest(salted, b"Client Key", "sha256")
        final = f"c=biws,r={fields['r']}"
        signed = f"{bare},{first},{final}".encode()
        signature = hmac.digest(hashlib.sha256(key).digest(), signed, "sha256")
        proof = encode(bytes(left ^ right for left, right in zip(key, signature)))
        self.write(f"<response xmlns='{SASL}'>{encode(f'{final},p={proof}')}</response>")
        outcome = self.read()
        assert outcome.tag == f"{{{SASL}}}success", ET.tostring(outcome).decode()

    def wait(self, wanted, seconds=30):
        """The next element that `wanted` accepts; None after `seconds`."""
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            self.socket.settimeout(left)
            try:
                element = self.read()
            except TimeoutError:
                return None
            if element.tag in (f"{CLIENT}iq", f"{CLIENT}message", f"{CLIENT}presence"):
                self.handled += 1
            if element.tag == f"{SM}r":
                self.requests += 1
                self.write(f"<a xmlns='urn:xmpp:sm:3' h='{self.handled}'/>")
            if wanted(element):
                return element
        return None

    def send(self, recipient, text):
        self.write(f"<message type='chat' id='{text}' to='{recipient}'>{encrypted(text)}</message>")

    def mark_displayed(self, recipient, message):
        self.write(
            f"<message type='chat' id='displayed-{message}' to='{recipient}'>"
            f"<displayed xmlns='urn:xmpp:chat-markers:0' id='{message}'/>"
            "<store xmlns='urn:xmpp:hints'/></message>"
        )

    def displayed(self, seconds=30):
        """The message that the next read marker names, or None."""
        path = "{urn:xmpp:chat-markers:0}displayed"
        marker = self.wait(lambda element: element.find(path) is not None, seconds)
        return None if marker is None else marker.find(path).get("id")

    def receive(self, seconds=30):
        """The text of the next message, or None."""
        message = self.wait(
            lambda element: element.tag == f"{CLIENT}message" and decrypted(element) is not None,
            seconds,
        )
        return None if message is None else decrypted(message)

    def request(self, payload):
        """Sends an IQ set to the server and returns its answer."""
        self.write(f"<iq type='set' id='request' to='{self.domain}'>{payload}</iq>")
        return self.answer()

    def ping(self):
        """The server answers after it has processed everything sent before."""
        self.write(
            f"<iq type='get' id='request' to='{self.domain}'><ping xmlns='urn:xmpp:ping'/></iq>"
        )
        return self.answer()

    def answer(self):
        return self.wait(
            lambda element: element.tag == f"{CLIENT}iq" and element.get("id") == "request"
        )

    def change_password(self, password):
        username = self.address.partition("@")[0]
        return self.request(
            f"<query xmlns='jabber:iq:register'><username>{username}</username>"
            f"<password>{password}</password></query>"
        )

    def remove_account(self):
        return self.request("<query xmlns='jabber:iq:register'><remove/></query>")

    def remove_contact(self, address):
        self.write(
            "<iq type='set' id='request'><query xmlns='jabber:iq:roster'>"
            f"<item jid='{address}' subscription='remove'/></query></iq>"
        )
        return self.answer()

    def subscription(self, recipient, kind):
        self.write(f"<presence type='{kind}' to='{recipient}'/>")

    def presence(self, sender, kind, seconds=30):
        """The next presence of that type from the account; `None` is an available one."""
        return self.wait(
            lambda element: element.tag == f"{CLIENT}presence"
            and element.get("from", "").partition("/")[0] == sender
            and element.get("type") == kind,
            seconds,
        )

    def settle(self, seconds=3):
        """Answers what the server still asks."""
        self.wait(lambda _: False, seconds)

    def abort(self):
        """The network is gone: no closing tag, and what is on the way is lost."""
        reset = struct.pack("ii", 1, 0)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, reset)
        self.socket.close()

    def close(self):
        self.write("</stream:stream>")
        self.socket.close()
