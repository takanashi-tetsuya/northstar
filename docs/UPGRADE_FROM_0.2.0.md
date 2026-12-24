# Upgrade from 0.2.0

This guide covers an installation of 0.2.0, whose database ends at migration
`0143`. The upgrade needs a short stop: nodes of 0.2.0 and of the new version
cannot run on the same database at the same time.

## Before you start

- Create and verify a backup with the tools of 0.2.0. Migrations only go
  forward: the way back to 0.2.0 is to restore this backup.
- Tell the users of the Web client to finish their work. The upgrade signs them
  out.
- Read the notes on [changed settings](#changed-settings) below.

## Docker Compose

1. Stop everything that uses the database, but keep the volumes:

   ```sh
   docker compose stop
   ```

2. Check out the new version in the deployment directory and keep your `.env`.
   Change the four lines in it that name 0.2.0 (`NORTHSTAR_VERSION` and the
   three `NORTHSTAR_*_IMAGE_REF`) to the values of the new `.env.example`, or to
   the digests of the new release. With the old lines, published images would
   start 0.2.0 again.

   If you build the images yourself, build all of them now. Otherwise Compose
   goes on with the old ones, and a backup image of another version refuses the
   upgraded database:

   ```sh
   docker compose --profile backup --profile restore build
   ```

3. Create the secrets that 0.2.0 did not have. The script leaves existing
   secrets unchanged:

   ```sh
   sudo sh scripts/create-production-secrets.sh
   sudo sh scripts/check-deployment.sh
   ```

   The second command changes nothing. Repair what it reports before you go on.

4. Start PostgreSQL alone and apply the migrations:

   ```sh
   docker compose up -d --wait postgres
   docker compose run --rm migrate
   ```

5. Create the two new database logins, `northstar_storage` and
   `northstar_auth`, and apply the permissions of the new version:

   ```sh
   docker compose run --rm --no-deps \
     --volume "$PWD:/workspace:ro" --workdir /workspace \
     --entrypoint bash postgres \
     scripts/reconcile-database-roles.sh --apply
   ```

   The last line must be `Northstar database role audit passed.` If this step
   runs before the migrations, it stops and asks for them; apply them and
   repeat it.

6. Start the other services:

   ```sh
   docker compose up -d
   ```

Add `-f docker-compose.yml -f deploy/docker-compose.release.yml` to every
command if you use the published images.

## Native package

1. Stop the server and every maintenance process.
2. Unpack the new version into a new directory. Do not copy the new files over
   the old ones: the `web` directory must contain the files of one version
   only. Take over your `.env`, certificates, secrets and the upload directory.
3. Run `xmpp-server migrate` with the migrator configuration.
4. With separate database roles, run `scripts/reconcile-database-roles.sh
   --apply` from a checkout of the new version, with the password files named in
   its `--help`. Then set `STORAGE_DATABASE_URL_FILE` and
   `AUTH_DATABASE_URL_FILE` for the server. A local evaluation with one
   unrestricted database role needs neither.
5. Start the server.

## After the upgrade

- Open `/client.html` and sign in. A browser that used 0.2.0 may still show the
  old page; reload it once.
- Contacts, device keys, trust decisions, offline messages, uploads and rooms
  are kept. Messages that the Web client had already shown in 0.2.0 cannot be
  shown again, because 0.2.0 did not store them and their keys work only once.
  From now on the browser keeps them, sealed.
- A browser in which 0.2.0 refused the sign-in with "Transferred OMEMO session
  is not canonical" works again.
- Groups that the Web client of 0.2.0 created are temporary: the server removes
  one as soon as nobody is in it. Create such a group again in the new Web
  client, whose groups stay. Join other groups once more with their address,
  because 0.2.0 forgot the list at every sign-out; they then stay in the list on
  every device.
- Rooms that Gajim created on 0.2.0 may have their archive switched off. An
  owner can switch it on in the room configuration.
- 0.2.0 let anybody who knew the address of a members-only room register as a
  member of it, and so read its archive. The new version refuses that, but it
  keeps the members it finds. This lists the members that registered themselves;
  an owner can remove those who do not belong there:

  ```sh
  docker compose exec -T postgres sh -c \
    'PGPASSWORD=$(cat /run/secrets/postgres_bootstrap_password) \
     psql -U northstar_bootstrap -d xmpp' <<'SQL'
  SELECT room.localpart AS room, member.name, member.updated_at
  FROM muc_rooms room
  JOIN (
    SELECT affiliation.room_id, users.username AS name, affiliation.updated_at,
           affiliation.affiliation, affiliation.reserved_nick
    FROM muc_affiliations affiliation
    JOIN users ON users.id = affiliation.user_id
    UNION ALL
    SELECT room_id, jid, updated_at, affiliation, reserved_nick
    FROM muc_external_affiliations
  ) member ON member.room_id = room.id
  WHERE room.members_only AND member.affiliation = 'member'
    AND member.reserved_nick IS NOT NULL
  ORDER BY room, member.updated_at;
  SQL
  ```
- If you go back to 0.2.0, a browser that has signed in to 0.3 is refused by the
  older Web client until its site data is deleted. The device and the messages
  it kept are lost then; other applications are not affected.
- Do not restore a database backup that is older than the key of a browser: the
  Web client treats a key that the server does not list as removed and erases
  it, together with the messages it kept.

## Changed settings

| Setting | Change |
| --- | --- |
| `STORAGE_DATABASE_URL_FILE`, `AUTH_DATABASE_URL_FILE` | New. Required when the database roles are separated; Compose sets them. |
| `INVITATION_REQUIRED` | The default is now `true`: a new account needs an invitation. An existing `.env` that says `false` keeps open registration; one that does not name the setting now requires invitations. |
| `FEDERATED_CREATION_ENABLED` | New, and `false`: users of other servers and of external components can no longer create PubSub nodes and MIX channels. The ones they have keep working. Set it to `true` only if you trust every server that can connect. |
| `SM_MAX_UNACKED_STANZAS` | The default is now `2048`. An existing `512` keeps working. |
| `ABUSE_MESSAGE_FREE_BURST` | The default is now `240`, and an `.env` from 0.2.0 says `60`. Raise it: typing notifications and read markers count as well, and only the Web client can send more. |
| `S2S_OUTBOX_RETRY_MAX_SECONDS`, `S2S_OUTBOX_MAX_ATTEMPTS` | The defaults are now `300` and `2500`, and an `.env` from 0.2.0 says `3600` and `200`. With the old values, messages can wait an hour after another server came back. Change both together. |
| `SM_REQUIRE_SAME_DEVICE`, `SM_IP_BINDING` | The defaults are now `false` and `none`, and an `.env` from 0.2.0 says `true` and `subnet`. With the old values, most desktop clients cannot resume a session after a short interruption, and a phone cannot when it changes networks. |
| `PUBLIC_BIND_ADDRESS` | New. Compose publishes the public ports on `0.0.0.0`, IPv4 only. Before, they were also open on IPv6. If you have an AAAA record, remove it, or configure IPv6 for Docker and set the value to empty. |
| `RUST_LOG` | The server's log target is `northstar_server`, no longer `rust_xmpp_server`. The default is now `info`. A filter that names single targets should include `northstar_login=warn`, which reports refused logins. |
| `WEB_ADMIN_BIND`, `WEB_ADMIN_GATEWAY_TOKEN_FILE` | Compose sets both and publishes the administration page on `127.0.0.1:8081` of the host. Step 3 creates the token files. |
| Values with spaces in `.env` | Need quotes, for example `SERVER_NAME="My server"`. |
| `monitoring/` | Moved to `deploy/monitoring/`; Compose uses the new place. |

`.env.example` lists the other new settings with their defaults. None of them
needs a value for an upgrade.
