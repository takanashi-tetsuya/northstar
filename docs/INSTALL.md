# Install Northstar 0.3.0

- [Packages and local evaluation](#packages-and-local-evaluation)
- [Public server with Docker Compose](#public-server-with-docker-compose)
- [Running the server](#running-the-server)

## Packages and local evaluation

Packages become available on [GitHub Releases](https://github.com/takanashi-tetsuya/northstar/releases)
when the maintainer publishes the Release.

Use the complete archive for your platform: `northstar-0.3.0-linux-amd64.tar.gz`
or `northstar-0.3.0-windows-amd64.zip`. Both include the Web client, Swagger UI,
configuration examples and license notices. The raw executable requires these
same files beside it. Run Northstar with the extracted directory as its working
directory. Windows x64 is a development/evaluation target; Linux x64 and the
Linux AMD64 Docker images are the production baseline.

Download `SHA256SUMS` with the archive and verify its matching SHA-256 entry
before extracting. With GitHub CLI installed, verify build provenance using
`gh attestation verify <archive> --repo takanashi-tetsuya/northstar`. The included
`PACKAGE-MANIFEST.json` identifies the source commit, version, target and every
distributed file's checksum. It complements the signed build provenance.
`RELEASE-EVIDENCE.json` records the exact build run and package/container
verification; `SHA256SUMS` covers that evidence alongside the downloads.

On Linux, extract into a new directory and run `./xmpp-server --version`. On
Windows, extract the ZIP and run `.\xmpp-server.exe --version` in PowerShell.
The output must be `xmpp-server 0.3.0`. Linux packages target x86-64 GNU/Linux
with glibc 2.35 or newer. A native Windows installation requires Windows x64;
the release workflow verifies the archive on Windows Server 2022.

For a local evaluation, install PostgreSQL 15 or newer and follow the explicit
[local database bootstrap](https://github.com/takanashi-tetsuya/northstar/blob/v0.3.0/docs/DATABASE_ROLES.md#localhost-owner-only-development-mode).
The dedicated local login must directly own both the database and `public`
schema: PostgreSQL 15+ normally gives `public` to `pg_database_owner`, so creating
a database with `OWNER` alone does not satisfy the migration contract.
Copy `.env.development.example` to `.env` and replace both database URL
placeholders with that local owner/database. Configure a localhost TLS certificate
and matching private key through `TLS_CERT_PATH` and `TLS_KEY_PATH`. Never use
the development profile or its ephemeral secrets for a public deployment.
Run `xmpp-server migrate` with the migrator configuration, then `xmpp-server` in
the foreground. On Linux prefix those commands with `./`; on Windows use
`.\xmpp-server.exe`. The local Web client is at `http://127.0.0.1:8080`.

The foreground server and migration command look for an optional `.env` in the
working directory, then its parents. Existing process environment variables take
precedence. Quote values containing spaces, such as
`SERVER_NAME="Northstar Development"`. A malformed or unreadable file stops
startup with a `.env` configuration error before database configuration is used;
diagnostics omit setting values. A missing file is allowed when configuration
comes from the process environment. Set `NORTHSTAR_DISABLE_DOTENV=true` in that
environment to disable this lookup. The isolated maintenance process never
loads `.env`.

For production without containers, configure independent PostgreSQL roles,
mounted secrets and a publicly trusted TLS certificate using `.env.example` and
the matching version of the
[production operations guide](https://github.com/takanashi-tetsuya/northstar/blob/v0.3.0/docs/PRODUCTION_OPERATIONS.md).
Migration is an explicit stopped-writer operation where required by that guide;
starting the application never silently upgrades the database. The process loads
a renewed certificate when it receives `SIGHUP`.

## Public server with Docker Compose

This is the supported way to run a public server. You need a Linux AMD64 host
with a public address, Docker with Compose 2.24 or newer, and a domain name.
Install `git`, `openssl`, `python3`, `age` and `certbot` on the host.

The commands use `chat.example.org` as the domain and `/srv/northstar` as the
directory. Replace both. Every user address ends with the domain
(`alice@chat.example.org`), and the Web client is served on the same name, so
do not use a name that already has a website. The domain cannot be changed
later.

### 1. DNS and ports

| Name | Type | Value | Needed for |
| --- | --- | --- | --- |
| `chat.example.org` | A | address of the host | everything |
| `conference.chat.example.org` | A | address of the host | groups, from other servers, and the certificate |
| `_xmpp-client._tcp.chat.example.org` | SRV | `5 0 5222 chat.example.org.` | applications |
| `_xmpps-client._tcp.chat.example.org` | SRV | `5 0 5223 chat.example.org.` | applications that use direct TLS |
| `_xmpp-server._tcp.chat.example.org` | SRV | `5 0 5269 chat.example.org.` | other servers |
| `_xmpps-server._tcp.chat.example.org` | SRV | `5 0 5270 chat.example.org.` | other servers that use direct TLS |
| `_xmpp-server._tcp.conference.chat.example.org` | SRV | `5 0 5269 chat.example.org.` | groups, from other servers |

Open the TCP ports 80, 443, 5222, 5223, 5269 and 5270. Without contact to other
servers, set `FEDERATION_ENABLED=false` and leave out the server records, the
name `conference.chat.example.org` and the ports 5269 and 5270.

Few applications use MIX channels or PubSub nodes. If users of other servers
shall reach yours, add the names `mix.chat.example.org` and
`pubsub.chat.example.org` in the same way as `conference.chat.example.org`, here
and in the certificate of step 4. Without them, only your own users can use
these two services. Everything else, such as avatars, encryption keys and
bookmarks, works without them.

Some systems, for example the Ubuntu images of Oracle Cloud, also have a
firewall on the host. Docker opens it for its own ports, but not port 80 for
the certificate in step 4, because certbot answers there itself. Allow port 80
in that firewall as well.

Leave out the AAAA record: the public ports are published on IPv4 only.
Without IPv6 inside its networks, Docker would hand all IPv6 connections on
from one internal address, and all IPv6 users would share the limits for one
address. If you have configured IPv6 for Docker so that the containers see the
original address, set `PUBLIC_BIND_ADDRESS=` (empty) in `.env` and publish the
AAAA record.

### 2. Source and settings

The Compose files and the scripts are in the repository, not in the archives:

```sh
sudo git clone --branch v0.3.0 --depth 1 \
  https://github.com/takanashi-tetsuya/northstar.git /srv/northstar
cd /srv/northstar
sudo cp .env.example .env
```

Change these lines in `.env`:

```dotenv
XMPP_DOMAIN=chat.example.org
SERVER_NAME="Example chat"
TLS_CERT_HOST_PATH=/etc/northstar/tls/fullchain.pem
TLS_KEY_HOST_PATH=/etc/northstar/tls/privkey.pem
COMPOSE_FILE=docker-compose.yml:deploy/docker-compose.release.yml
```

`COMPOSE_FILE` selects the published images. Replace the three
`NORTHSTAR_*_IMAGE_REF` values with the digests of `IMAGE_DIGESTS` from the
release: a tag can move, a digest cannot. Leave `COMPOSE_FILE` out to build the
images from the source instead.

### 3. Secrets

```sh
sudo install -d -m 0700 /etc/northstar /etc/northstar/tls
sudo sh scripts/create-production-secrets.sh
```

The script writes every password and key to `/etc/northstar/secrets` and
changes none that exists. Keep a copy of this directory in a safe place: a
database backup cannot be read without the backup keys in it.

### 4. Certificate

Caddy obtains the certificate of the Web client by itself. Applications and
other servers connect to Northstar directly, which needs its own certificate.
This command obtains it from Let's Encrypt, installs it, and repeats both
before it expires:

```sh
sudo certbot certonly --standalone --key-type ecdsa \
  -d chat.example.org -d conference.chat.example.org \
  --pre-hook 'sh -c "cd /srv/northstar && docker compose ps -q caddy | xargs -r docker stop"' \
  --post-hook 'sh -c "cd /srv/northstar && docker compose ps -aq caddy | xargs -r docker start"' \
  --deploy-hook 'sh /srv/northstar/scripts/install-certificate.sh'
```

certbot answers the check of Let's Encrypt on port 80, so the hooks stop Caddy
for some seconds. The Web client is not available during that time; connected
applications notice nothing. The first run finds no container and stops
nothing.

`scripts/install-certificate.sh` checks a certificate, writes it into the
existing files and lets the running server load it. With a certificate from
another source, run it yourself, now and after every renewal:

```sh
sudo sh scripts/install-certificate.sh fullchain.pem privkey.pem
```

Do not replace the two files under `/etc/northstar/tls` by renaming or linking
other files to their place: a running container keeps the old file.

### 5. First start

```sh
sudo sh scripts/check-deployment.sh
sudo docker compose -f docker-compose.yml -f deploy/docker-compose.release.yml \
  -f deploy/docker-compose.bootstrap.yml up -d xmpp caddy
```

The first command checks the settings, the secrets and the certificate; repair
what it reports. The second also creates the account `admin`. Its password is in
`/etc/northstar/secrets/bootstrap_admin_password`. Leave out
`-f deploy/docker-compose.release.yml` if you build the images yourself.

Sign in at `https://chat.example.org/client.html` as `admin` and change the
password in the settings. Then restart the server without the first password
and remove the file:

```sh
sudo docker compose up -d xmpp caddy
sudo rm /etc/northstar/secrets/bootstrap_admin_password
```

### 6. Administration page

The page is published on the host itself only, never on the public address.
From another computer, open an SSH tunnel and then `http://127.0.0.1:8081`:

```sh
ssh -L 8081:127.0.0.1:8081 user@chat.example.org
```

Never forward port 8081 to the public. The page shows the users, groups,
reports and connections of the server.

### 7. Users

Nobody can register without an invitation. Create one on the administration
page and give it to the new user, who enters it when registering in the Web
client or in an application that shows the registration form of the server.
One invitation can serve several users if you allow more than one use.

`INVITATION_REQUIRED=false` lets everybody register who can reach the server.
Automated registrations and abuse then have to be expected, and somebody has to
read the reports. `OPEN_REGISTRATION=false` turns registration off, with or
without an invitation.

After a change of `.env`, run `sudo docker compose up -d`.

## Running the server

### Messages without encryption

The server does not store the text of an unencrypted message
(`REQUIRE_ENCRYPTED_ARCHIVE=true`). Such a message reaches a contact who is
online, but it is missing from the history on other devices, and it is refused
if the contact is offline. The Web client always encrypts. In other
applications, turn on OMEMO, or this looks like lost messages.

`REQUIRE_ENCRYPTED_ARCHIVE=false` stores unencrypted messages as well. Everyone
with access to the database can then read them.

### A forgotten password

Open the administration page and use the button for a new password beside the
user. The page shows a temporary password once. All sessions of the user end;
the user signs in with it and changes it in the settings.

If no administrator can sign in, reset the password on the host:

```sh
sudo docker compose run --rm migrate admin reset-password admin
```

The Web client keeps its encryption keys and its history in the browser, so
both stay after a reset. They are lost if the user also loses the browser
profile.

### Certificate renewal

The certbot package renews on its own. Test it once, and look at the date that
the server uses:

```sh
sudo certbot renew --dry-run
openssl s_client -connect chat.example.org:5223 -servername chat.example.org \
  -alpn xmpp-client </dev/null 2>/dev/null | openssl x509 -noout -enddate
```

### Repeated wrong passwords

After five wrong passwords within a minute, an address has to wait before it can
try the same account again. The Web client solves a small calculation instead.
A single stranger cannot lock you out. Many addresses together can make a new
device wait and the Web client calculate, but not an XMPP application on an
address that you used in the last 30 days. Every refused sign-in
is a log line with the address; [production
operations](https://github.com/takanashi-tetsuya/northstar/blob/v0.3.0/docs/PRODUCTION_OPERATIONS.md#login-limits-and-the-login-log) shows how
fail2ban can use it.

### Backups and upgrades

- [Backup security](https://github.com/takanashi-tetsuya/northstar/blob/v0.3.0/docs/BACKUP_SECURITY.md) and
  [production operations](https://github.com/takanashi-tetsuya/northstar/blob/v0.3.0/docs/PRODUCTION_OPERATIONS.md#online-backup) describe
  backup, verification and restore. A backup exists only after you have
  restored it once.
- Read the [upgrade guide](https://github.com/takanashi-tetsuya/northstar/blob/v0.3.0/docs/UPGRADE_FROM_0.2.0.md) before starting a new version
  on an existing database. Starting the server never changes the database
  schema silently.
- Verify the provenance of the published images as described above for the
  archives.
