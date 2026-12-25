#!/usr/bin/env python3
"""Install the Compose deployment as docs/INSTALL.md describes it, and use it.

Disposable CI hosts only: it writes .env, /etc/hosts, /etc/northstar and the
trust store, and takes the public ports. The images are the ones that the CI
job built.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import random
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

import xmpp_probe

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = "chat.localhost"
ADMINISTRATION = "http://127.0.0.1:8081"
PUBLIC = f"https://{DOMAIN}"
SERVER_IMAGE = "northstar-ci:local"
GRANTS_IMAGE = "northstar-database-grants-ci:local"
# Caddy signs the public site of a local domain with an authority of its own.
CADDY = ssl.create_default_context()
CADDY.check_hostname = False
CADDY.verify_mode = ssl.CERT_NONE


def run(*command, **options):
    print("+", *command, flush=True)
    return subprocess.run([str(part) for part in command], cwd=ROOT, check=True, **options)


def output(*command):
    return run(*command, stdout=subprocess.PIPE, text=True).stdout


def request(method, url, body=None, token=None):
    headers = {"Idempotency-Key": f"compose-{time.time_ns()}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        body = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    call = urllib.request.Request(url, data=body, method=method, headers=headers)
    context = CADDY if url.startswith("https") else None
    try:
        with urllib.request.urlopen(call, timeout=30, context=context) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def expect(status, answer):
    assert answer[0] == status, answer
    return json.loads(answer[1])


def eventually(description, probe, seconds=60):
    deadline = time.monotonic() + seconds
    while True:
        try:
            if probe():
                return
            problem = "not yet"
        except (OSError, AssertionError) as error:
            problem = error
        assert time.monotonic() < deadline, f"{description}: {problem}"
        time.sleep(1)


def login(origin, username, password):
    answer = request("POST", f"{origin}/api/v1/login", {"username": username, "password": password})
    return expect(200, answer)["token"]


def register(username, password, invitation):
    body = {"username": username, "password": password, "invitation_token": invitation}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    digest = base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).decode().rstrip("=")
    intent = {"version": 2, "method": "POST", "path": "/api/v1/register", "body_sha256": digest}
    challenge = expect(200, request(
        "POST", f"{PUBLIC}/api/v1/anti-abuse/challenge", {"action": "registration", "intent": intent}
    ))
    requirement = challenge["requirement"]
    time.sleep(max(requirement["hard_wait_seconds"] or 0, requirement["retry_after_seconds"] or 0))
    target = ((1 << 64) - 1) // max(1, int(requirement["work_factor"]))
    prefix, nonce = challenge["prefix"].encode(), 0
    while int.from_bytes(hashlib.sha256(prefix + str(nonce).encode()).digest()[:8], "big") > target:
        nonce += 1
    body["pow"] = {"challenge_id": challenge["challenge_id"], "nonce": str(nonce)}
    return request("POST", f"{PUBLIC}/api/v1/register", body)


def issue_certificates(directory):
    openssl = lambda *arguments: run("openssl", *arguments, stderr=subprocess.DEVNULL)
    authority = ("-CA", directory / "ca.crt", "-CAkey", directory / "ca.key", "-CAcreateserial")
    openssl(
        "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes", "-days", "90",
        "-subj", "/CN=Northstar Compose CI", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", directory / "ca.key", "-out", directory / "ca.crt",
    )
    extensions = directory / "extensions"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n"
        f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{DOMAIN},DNS:conference.{DOMAIN}\n"
    )
    for name in ("first", "renewed"):
        openssl(
            "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-subj", f"/CN={DOMAIN}", "-keyout", directory / f"{name}.key",
            "-out", directory / f"{name}.csr",
        )
        openssl(
            "x509", "-req", "-in", directory / f"{name}.csr", *authority, "-days", "90",
            "-sha256", "-extfile", extensions, "-out", directory / f"{name}.crt",
        )
        # A full chain, as certificate authorities deliver it. For a localhost
        # domain the server takes the last certificate as the trust anchor.
        with (directory / f"{name}.crt").open("a") as chain:
            chain.write((directory / "ca.crt").read_text())


def trust_authority(directory):
    trusted = "/usr/local/share/ca-certificates/northstar-compose-ci.crt"
    run("sudo", "install", "-m", "0644", directory / "ca.crt", trusted)
    run("sudo", "update-ca-certificates")


def install_certificate(directory, name):
    script = ("sudo", "sh", "scripts/install-certificate.sh")
    run(*script, directory / f"{name}.crt", directory / f"{name}.key")


def served_certificate(directory):
    trusted = ssl.create_default_context(cafile=directory / "ca.crt")
    trusted.set_alpn_protocols(["xmpp-client"])
    with socket.create_connection((DOMAIN, 5223), timeout=10) as raw:
        with trusted.wrap_socket(raw, server_hostname=DOMAIN) as stream:
            return ssl.DER_cert_to_PEM_cert(stream.getpeercert(binary_form=True))


def deploy(directory):
    images = directory / "images.yml"
    images.write_text(
        "services:\n"
        f"  migrate: {{image: '{SERVER_IMAGE}', build: !reset null}}\n"
        f"  xmpp: {{image: '{SERVER_IMAGE}', build: !reset null}}\n"
        f"  database-grants: {{image: '{GRANTS_IMAGE}', build: !reset null}}\n"
    )
    settings = {
        "XMPP_DOMAIN": DOMAIN,
        "SERVER_NAME": '"Compose CI"',
        "TLS_CERT_HOST_PATH": "/etc/northstar/tls/fullchain.pem",
        "TLS_KEY_HOST_PATH": "/etc/northstar/tls/privkey.pem",
        "COMPOSE_FILE": f"docker-compose.yml:{images}",
    }
    example = (ROOT / ".env.example").read_text()
    changed = "".join(f"{name}={value}\n" for name, value in settings.items())
    (ROOT / ".env").write_text(f"{example}\n{changed}")
    run("sudo", "tee", "-a", "/etc/hosts", input=f"127.0.0.1 {DOMAIN}\n", text=True)
    run("sudo", "install", "-d", "-m", "0700", "/etc/northstar", "/etc/northstar/tls")
    run("sudo", "sh", "scripts/create-production-secrets.sh")
    issue_certificates(directory)
    trust_authority(directory)
    install_certificate(directory, "first")
    run("sudo", "sh", "scripts/check-deployment.sh")
    run(
        "sudo", "docker", "compose", "-f", "docker-compose.yml", "-f", images,
        "-f", "deploy/docker-compose.bootstrap.yml", "up", "-d", "xmpp", "caddy",
    )
    eventually("administration page", lambda: request("GET", f"{ADMINISTRATION}/")[0] == 200)
    eventually("public page", lambda: request("GET", f"{PUBLIC}/")[0] == 200)


def use(directory):
    bootstrap = output("sudo", "cat", "/etc/northstar/secrets/bootstrap_admin_password").strip()
    administrator = login(ADMINISTRATION, "admin", bootstrap)
    # The base file starts the server again without the bootstrap password.
    run("sudo", "docker", "compose", "up", "-d", "xmpp", "caddy")
    eventually("restarted server", lambda: request("GET", f"{PUBLIC}/api/v1/config")[0] == 200)

    invitations = f"{ADMINISTRATION}/api/v1/admin/invitations"
    invitation = expect(201, request("POST", invitations, {"label": "first user"}, administrator))
    status, answer = register("without-invitation", "a long enough password", None)
    assert status in (400, 403), (status, answer)
    status, answer = register("first-user", "a long enough password", invitation["token"])
    assert status == 201, (status, answer)
    login(PUBLIC, "first-user", "a long enough password")

    # Only Caddy knows the gateway token; the page is absent from the public site.
    direct = run_in_caddy("wget", "-S", "-O", "/dev/null", "http://xmpp:8081/")
    assert " 403 " in direct or " 401 " in direct, direct
    assert request("GET", f"{PUBLIC}/api/v1/admin/stats", token=administrator)[0] == 404

    printed = output(
        "sudo", "docker", "compose", "run", "--rm", "migrate", "admin", "reset-password", "first-user"
    )
    temporary = re.search(r"^new password of first-user: (\S+)$", printed, re.MULTILINE).group(1)
    login(PUBLIC, "first-user", temporary)

    invitation = expect(201, request("POST", invitations, {"label": "second"}, administrator))
    status, answer = register("second-user", "a long enough password", invitation["token"])
    assert status == 201, (status, answer)
    chat(directory, temporary, "a long enough password")

    assert served_certificate(directory) in (directory / "first.crt").read_text()
    install_certificate(directory, "renewed")
    renewed = (directory / "renewed.crt").read_text()
    eventually("renewed certificate", lambda: served_certificate(directory) in renewed)


def chat(directory, first_password, second_password):
    """Applications sign in and exchange messages; each message arrives once."""
    context = ssl.create_default_context(cafile=directory / "ca.crt")

    def sign_in(username, password, resource=None):
        return xmpp_probe.Client(username, password, DOMAIN, context=context, resource=resource)

    first = sign_in("first-user", first_password)
    second = sign_in("second-user", second_password)
    first.send(second.address, "while-online")
    assert second.receive() == "while-online"
    chat_on_arrival(first, second)
    second.settle()
    assert second.requests, "the server never asked for an acknowledgement"
    second.close()
    first.send(second.address, "while-offline")
    first.mark_displayed(second.address, "earlier")
    first.settle()
    second = sign_in("second-user", second_password)
    assert second.receive() == "while-offline"
    assert second.displayed() == "earlier"
    second.settle()
    second.close()
    second = sign_in("second-user", second_password)
    assert second.receive(seconds=5) is None, "an acknowledged message came again"
    second.close()
    login_after_a_broken_one(first, lambda: sign_in("second-user", second_password, "phone"))
    second = sign_in("second-user", second_password)

    # A contact is visible from the approval until its removal.
    first.subscription(second.address, "subscribe")
    assert second.presence(first.address, "subscribe") is not None
    second.subscription(first.address, "subscribed")
    assert first.presence(second.address, None) is not None, "an accepted contact stays offline"
    assert second.remove_contact(first.address).get("type") == "result"
    assert first.presence(second.address, "unavailable") is not None, "a removed contact stays"
    first.close()

    # Both requests end their own stream, after the answer.
    changed = second.change_password("another long password")
    assert changed.get("type") == "result", ET.tostring(changed).decode()
    second = sign_in("second-user", "another long password")
    removed = second.remove_account()
    assert removed.get("type") == "result", ET.tostring(removed).decode()


def chat_on_arrival(first, second):
    """A message that is sent at the moment the recipient becomes available arrives now."""
    for number in range(60):
        second.write("<presence type='unavailable'/>")
        assert second.ping() is not None and first.ping() is not None
        steps = [
            lambda: second.write("<presence/>"),
            lambda: first.send(second.address, f"on-arrival-{number}"),
        ]
        random.shuffle(steps)
        steps[0]()
        time.sleep(random.uniform(0, 0.01))
        steps[1]()
        assert second.receive() == f"on-arrival-{number}"


def login_after_a_broken_one(first, sign_in):
    """A connection that breaks while it receives offline messages does not hold them back."""
    for number in range(8):
        sent = [f"broken-{number}-{part}" for part in range(12)]
        for text in sent:
            first.send("second-user@" + DOMAIN, text)
        assert first.ping() is not None
        broken = sign_in()
        time.sleep(random.uniform(0, 0.05))
        broken.abort()
        phone = sign_in()
        assert [phone.receive() for _ in sent] == sent
        phone.settle(1)
        phone.close()


def everything_returns_after_a_reboot():
    # Like a reboot of the host: every container ends cleanly, and the Docker
    # service alone decides which of them it starts again.
    run("sudo", "systemctl", "restart", "docker")
    eventually("server after a restart of Docker",
               lambda: request("GET", f"{PUBLIC}/api/v1/config")[0] == 200)


def run_in_caddy(*command):
    command = ("sudo", "docker", "compose", "exec", "-T", "caddy", *command)
    return subprocess.run(
        command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    ).stdout


def main():
    if os.environ.get("CI") != "true":
        sys.exit("compose-deployment-ci.py changes the host; it runs on a disposable CI host only")
    with tempfile.TemporaryDirectory(prefix="northstar-compose-") as directory:
        directory = Path(directory)
        try:
            deploy(directory)
            use(directory)
            everything_returns_after_a_reboot()
        except BaseException:
            subprocess.run(["sudo", "docker", "compose", "ps", "--all"], cwd=ROOT)
            subprocess.run(["sudo", "docker", "compose", "logs", "--tail", "60"], cwd=ROOT)
            raise
        finally:
            subprocess.run(["sudo", "docker", "compose", "down", "--volumes"], cwd=ROOT)
    print("Compose deployment test passed")


if __name__ == "__main__":
    main()
