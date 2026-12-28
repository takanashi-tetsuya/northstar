# PostgreSQL Role and Privilege Model

Northstar separates database bootstrap, schema migration, application runtime,
and backup into different credentials. The long-lived XMPP process is neither a
PostgreSQL superuser nor the database/schema owner.

## Roles

| Role | Login | Ownership/capability | Cluster attributes | Intended exposure |
| --- | --- | --- | --- | --- |
| `northstar_bootstrap` | yes | Creates/reconciles roles and repairs an existing volume | `SUPERUSER`, `CREATEDB`, `CREATEROLE` | PostgreSQL container and explicit break-glass maintenance only |
| `northstar_migrator` | yes | Owns the application database/schema; migration, grant reconciliation and stopped restore | non-superuser, no role memberships, `CONNECTION LIMIT 4` | One-shot migration/reconciliation/restore jobs |
| `northstar_runtime` | yes | Application DML except account authority; `users` is SELECT-only and all account writes use an exact reviewed command-capability allowlist | non-owner/non-superuser, no CREATE/TEMP, `CONNECTION LIMIT 64` | Long-lived server |
| `northstar_storage` | yes | Upload lifecycle through owner-held functions; no direct table or sequence rights | non-owner/non-superuser, no CREATE/TEMP, `CONNECTION LIMIT 16` | Bounded storage pool when uploads are enabled or draining |
| `northstar_commands` | yes | No relation or sequence access; eight typed XEP-0133 session functions and nine bounded REST command functions for TLS reload, panic disconnect and registration policy | non-owner/non-superuser, no CREATE/TEMP, `CONNECTION LIMIT 8` | Isolated four-connection command pool in the long-lived server |
| `northstar_backup` | yes | `SELECT` only, no routine execution or sequence allocation | same non-privileged attributes, `CONNECTION LIMIT 2` | Backup job only |

The five workload roles use `NOINHERIT`. All six protected roles, including
bootstrap, are forbidden from participating in any direct role membership in
either direction; reconciliation removes delegated membership chains with
`CASCADE`. The bootstrap role must never
be mounted into the Northstar, backup, migration, or restore containers.
Role reconciliation also fixes `VALID UNTIL 'infinity'` and executes
`ALTER ROLE ... RESET ALL`; a stale role-level `search_path`, timeout or other
GUC is catalog drift, not an accepted operator override. The one exception is
set by reconciliation itself: right after the reset it sets
`log_parameter_max_length=0` and `log_parameter_max_length_on_error=0` on the
runtime role, so statement logging never writes the API bearers the runtime binds
as parameters (see the migration `0238` notes below).

`CONNECTION LIMIT` is cluster-wide per PostgreSQL role, not per Northstar
process. `DATABASE_MAX_CONNECTIONS` is therefore constrained to 2 through 60: each runtime
process reserves the remaining four of `northstar_runtime`'s 64 connections for
OMEMO recovery polling (2), the SM authority listener (1), and durable
service-control observation (1). Every node sharing `northstar_runtime` must
still keep the sum of **all** these pool maxima below 64 with headroom for
same-version process restart overlap. Larger deployments need separately
attested runtime roles and an explicit capacity plan; raising the role limit to
unbounded is not a supported scaling mechanism. In the split deployment,
`serve core` further limits its primary pool to 57, reserving three connections
for the separate maintenance process. Both processes still use the runtime
role; see [subserver ownership and budgets](SUBSERVERS.md).

The storage pool has its own role limit of 16 and is capped at two connections
per enabled or draining node. Disabled-upload mode opens no storage connection.
`xmpp-server --storage-connection-budget` prints these limits as JSON. Eight
enabled nodes fill the role's entire connection limit, so reserve
headroom for operational connections instead of treating eight as a target.
The PostgreSQL server's `max_connections` must cover the sum across all nodes:
each primary runtime pool plus four reserved runtime connections, four command
connections, and two storage connections when uploads run, followed by
migration, backup, supervision and PostgreSQL reserved capacity. The separate
role limits still apply even when the server-wide limit is higher.

## Localhost owner-only development mode

The production role table above does not describe the explicit localhost
source-development exception. On an all-loopback reserved-domain instance, the
development flags may reuse one local PostgreSQL owner login for migration,
runtime, storage and command execution. The long-lived process shares its
attested primary pool for command and storage work. Separate URLs using that
same owner identity add connections without reducing its authority. A
development command or storage URL is therefore rejected. Migration and
startup still verify an owner-only catalog and ACL shape and reject
authorization granted to `PUBLIC` or any third-party principal.

This local workflow does not create the production workload roles and does not
run production grant reconciliation, which would intentionally install
workload ACLs instead of preserving the owner-only development shape. It is not
a deployment shortcut. Production must provision separate migrator, runtime,
storage, command and backup identities and run the exact post-migration grant
reconciliation described below before starting the long-lived server.

### Explicit fresh local bootstrap

Use a **new, disposable database and dedicated non-superuser login**. The
commands below assume PostgreSQL listens only on loopback and that its local
administrator login is `postgres`; substitute your existing administrator if
necessary. They do not modify a production installation or migrate an existing
database to the development role model.

Connect as that administrator (`psql -X -h 127.0.0.1 -U postgres -d postgres`)
and run:

```sql
\set ON_ERROR_STOP on
CREATE ROLE northstar_dev LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOINHERIT NOREPLICATION NOBYPASSRLS;
\password northstar_dev
CREATE DATABASE northstar_dev OWNER northstar_dev TEMPLATE template0 ENCODING 'UTF8';
\quit
```

`\password` prompts for a local password rather than recording it in the SQL
text. Connect to the **new database as its owner**
(`psql -X -h 127.0.0.1 -U northstar_dev -d northstar_dev`) and run:

```sql
\set ON_ERROR_STOP on
BEGIN;
ALTER SCHEMA public OWNER TO CURRENT_USER;
REVOKE ALL ON DATABASE northstar_dev FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE ALL ON TYPES FROM PUBLIC;
COMMIT;

SELECT current_user, current_database(),
       pg_get_userbyid(nspowner) AS schema_owner,
       nspowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
           AS directly_owned_by_current_user
  FROM pg_namespace WHERE nspname = 'public';
\quit
```

The final column must be `t`. PostgreSQL 15+ normally creates `public` with
`pg_database_owner` as its owner. Database ownership confers effective schema
privileges, but Northstar's owner-held capabilities intentionally require the
schema's owner OID to match the migration login itself. The explicit
`ALTER SCHEMA` above establishes that contract before any migrations run.
The revocations preserve the fresh database's owner-only development shape;
do not run production grant reconciliation for this local database.

Copy `.env.development.example` to `.env` and set **both** `DATABASE_URL` and
`MIGRATOR_DATABASE_URL` to this same local owner/database. Percent-encode any
special characters in the URL's password. Keep the loopback host and reserved
development domain. Then run `xmpp-server migrate` before starting the server
(or `cargo run --release --locked -- migrate` from a source checkout).

The migrator performs a read-only schema ownership preflight under the
database policy lock, on the same connection that SQLx will use, before SQLx
creates its migration ledger or applies DDL. It rejects missing/system schemas and indirect or foreign ownership with a
bootstrap diagnostic; it never takes ownership automatically. This check does
not replace migration checks, runtime catalog/ACL attestation, or production
role attestation. Named isolated development schemas are supported when the
same login directly owns the schema selected by `search_path`.

If an older quickstart already stopped at migration 0114, do not delete or edit
the SQLx ledger or migration files. For that disposable local database, first
verify the existing objects belong to the intended local owner, explicitly
correct `public` ownership while connected as that owner, and rerun `migrate`.
Foreign-owned objects or third-party grants require deliberate administrator
review; changing only the schema owner cannot repair those conditions.

### Migration admission regression

With a freshly built binary and PostgreSQL 15+ tools installed, run (the
release-equivalent validation uses PostgreSQL 17):

```sh
python3 scripts/test-migration-preflight.py \
  --binary target/debug/northstar-server \
  --pg-bin /path/to/postgresql/17/bin \
  --evidence /tmp/northstar-migration-preflight.json
```

This creates and stops its own private, TCP-only loopback PostgreSQL cluster.
It uses a non-superuser database owner and checks default `pg_database_owner`,
foreign, missing and system-schema rejection before any ledger or DDL change;
explicit bootstrap; a quoted owner-held schema; exact source checksums and
idempotent reruns; and recovery from the actual pre-0114 migration chain
without changing already-applied ledger rows. It never connects to an existing
application database. Run it as an ordinary OS user because `initdb` rejects
root. Omit `--pg-bin` to use `pg_config --bindir`. The JSON evidence and
adjacent logs identify each checked case.

## Secret files

The deployment uses six password files and five URL files:

- `postgres_bootstrap_password`
- `northstar_migrator_password`
- `northstar_runtime_password`
- `northstar_storage_password`
- `northstar_command_password`
- `northstar_backup_password`
- `migrator_database_url`
- `runtime_database_url`
- `storage_database_url`
- `command_database_url`
- `backup_database_url`

The password files are consumed by fresh-volume initialization. Each URL embeds
only the password of the role named by the URL. A service receives one URL file
for its capability; it never receives all database passwords. Restore is an
explicitly privileged maintenance action and therefore uses the migrator URL,
not the read-only backup URL.

`runtime_database_url` is the ordinary application identity.

The independent `storage_database_url` is mounted into the long-lived server
for the bounded upload pool. Its login can execute only reviewed upload
functions and has no direct table or sequence rights. The runtime login retains
the disabled-upload
state probe and the two dead-letter administrator functions because those
operations must share the caller's authorization transaction. Production
requires `STORAGE_DATABASE_URL_FILE` when uploads are enabled or draining.
Disabled-upload mode does not open the storage pool.

The independent `command_database_url` serves XEP-0133 command sessions and
the REST TLS reload, panic-disconnect and registration-policy requests. It has
no direct table access. Each REST command capability admits an authorized
administrator request and commits an audit record with encrypted replay; TLS
reload and panic disconnect also commit a fixed operation. The registration
capability can change only `registration_closed` and returns a durable 200
replay. These routines rotate replay after a key change. The runtime role can
consume a valid XEP-0133 claim only after that isolated pool has minted it,
but cannot create, inspect, renew, release, or complete a command session.
The command, runtime and storage pools use distinct PostgreSQL credentials
within the same `xmpp-server` process. Their database capabilities are separate;
their process boundary is shared.

## Fresh volumes

The production Compose deployment sets `POSTGRES_USER=northstar_bootstrap` and
mounts the complete `deploy/postgres-init` directory read-only at
`/docker-entrypoint-initdb.d`. On the first initialization only,
`010-northstar-roles.sh`:

1. validates all six file-backed password secrets without printing them;
2. verifies that it is connected as the dedicated bootstrap superuser;
3. creates the migrator, runtime, storage, command, and backup roles with independent
   SCRAM-SHA-256 passwords;
4. removes cluster privileges, inheritance, and role memberships;
5. assigns database and schema ownership to the migrator; and
6. revokes PostgreSQL's permissive `PUBLIC` defaults and installs workload ACLs.

Fresh initialization uses SCRAM-SHA-256 for both host and local database
authentication. Peer authentication is intentionally not used: the container's
operating-system user is `postgres`, while the database bootstrap identity is
`northstar_bootstrap`, so peer name matching would reject initialization.

PostgreSQL init scripts do not rerun when a data volume already exists. Never
assume that changing Compose retrofits an old volume.

## Existing volumes

The upgrade tool defaults to a read-only audit:

```text
bash scripts/reconcile-database-roles.sh --audit
```

A deployment that already has `northstar_bootstrap` applies the migrations of the
new version first and then runs the tool with `--apply`: it creates the missing
logins and applies the exact grants. The [upgrade guide](UPGRADE_FROM_0.2.0.md)
has the command for Docker Compose.

For an old deployment whose only superuser is `xmpp`, perform the first explicit
apply while connecting as that existing role:

```text
bash scripts/reconcile-database-roles.sh --apply \
  --connect-as xmpp \
  --connection-password-file /root/northstar-legacy/postgres_password \
  --bootstrap-password-file /etc/northstar/secrets/postgres_bootstrap_password
```

The connection password is the **old** `xmpp` credential; the bootstrap password
is the **new** `northstar_bootstrap` credential. They are intentionally separate
and are never copied from one identity to the other. That pass creates
`northstar_bootstrap`, reconciles workload roles, transfers
application relations, routines and explicit types/domains (including
standalone composite types) in schema `public`
to the migrator, and repairs grants. It
orders relation ownership changes so tables move before their `OWNED BY`
sequences, avoiding PostgreSQL's same-owner constraint. It does **not** disable
the old login. Update deployment URLs, stop processes using the legacy role,
verify the new bootstrap credential through a protected administrative path,
reconnect as `northstar_bootstrap`, and only then run:

```text
bash scripts/reconcile-database-roles.sh --apply --demote-legacy-xmpp
```

The demotion is fail-closed: it refuses to demote the current role or the last
remaining login superuser. It makes the legacy role `NOLOGIN` and removes its
cluster privileges, removes its role memberships, and erases its stored password
verifier. The tool never drops a role or deletes application data.

Connection endpoints are supplied separately (`--host`, `--port`, and
`--connect-as`); passwords are accepted only through named secret files. The
tool rejects symlinks, short values, control characters, and multi-line secret
contents, disables shell tracing before reading them, and never places a secret
in process arguments. Audit mode reads only the connection credential; apply
mode additionally reads the five destination-role password files.

## Every migration

Migrations create new objects, so the one-shot migrator must finish with:

```text
bash scripts/reconcile-database-grants.sh \
  --database-url-file /run/secrets/migrator_database_url
```

When a numbered migration is added or its pre-release bytes change, regenerate
the repository ledger before building either the application or operations
images:

```text
python3 scripts/generate-database-migration-ledger.py --write
python3 scripts/generate-database-migration-ledger.py --check
```

The independent database-capability checker recomputes every digest, so hand
editing the generated SQL cannot make a modified migration pass CI.

This script has no bootstrap secret. It refuses to continue unless:

- the current connection is the migrator (or an explicit bootstrap session);
- all workload roles have the required non-privileged attributes;
- no workload role membership exists;
- bootstrap has no inbound or outbound role membership;
- every unknown superuser is rejected even when it is `NOLOGIN`; an external
  dedicated-cluster/isolated-CI controller must be named explicitly;
- connection limits are migrator=4, runtime=64, storage=16, command=8 and backup=2;
- the migrator owns the database, schema, application relations, routines, and
  non-extension explicit types/domains; and
- it is connected to database `xmpp`.

Grant application is ledger-gated. The exact manifest for this release contains
163 migrations from `0001` through `0164`; `0021` is the sole intentional gap.
Every listed row is identified by version, SQLx description and SHA-384 checksum.
`bootstrap` accepts only a genuinely empty
database with no sqlx ledger or application object. `auto` accepts either that
shape, a stopped migration-0113 installation (the `prepare` phase), or a fully
migrated installation. Both non-empty shapes must match the checked-in manifest
by exact version, SQLx description and SHA-384 checksum; the intentional `0021`
gap is part of that set. Missing, unknown, failed, duplicated or modified rows,
one-sided 0114/0115, and post-0115-without-boundary ledgers fail closed. `exact`
requires the complete checked-in `0001`-`0164` manifest, not merely the
`0114`/`0115` transition boundary. Bootstrap and prepare
leave runtime, storage, command, and backup with **zero** database, schema, object, type,
or routine capability. Only post-migration exact reconciliation installs the
current-object workload grants.

Migration `0130` is a stopped-writer identity-index transition. It replaces the
raw canonical-scope unique B-tree for durable personal-message admissions with
fixed-width, domain-separated lookup discriminators, and adds the corresponding
candidate indexes used during account deletion. The discriminators are not
identity authority: the archive conflict path compares the full canonical
actor/target scopes, raw authority spelling, identity value, and payload
evidence; account deletion rechecks the full canonical scope before selecting
and locking candidate rows. A digest collision therefore fails the attempted
admission closed or is excluded from deletion, rather than turning it into
another principal's replay or deleting another principal's admission. Do not
run a pre-`0130` binary beside a post-`0130` schema: the old
raw-column `ON CONFLICT` target cannot infer the replacement unique index. Stop
all application and maintenance writers, apply the migration, run exact grant
reconciliation, and only then start the matching runtime binary.

Migrations `0131` through `0142` are forward security/capability hardenings, not
additional stopped-writer transitions. `0131` keeps the authoritative upload
capacity ledger owner-only through a private `FOR UPDATE NOWAIT` primitive.
Runtime-facing upload capabilities and table-mutator guards use that primitive
so contention is a typed retryable SQLSTATE `55P03`, rather than an
application-pool wait; their established `FALSE` and `in_progress` outcomes
retain their existing meanings. Neither the lock primitive nor its trigger
helper may receive a workload-role grant. `0132` pins the existing PubSub
collection-edge trigger helper to the installation schema while retaining
`SECURITY INVOKER`; it repairs caller-controlled name resolution without
turning the graph guard into a privileged routine. Normal repository-ledger and
ACL verification still applies to both migrations. `0133` adds only a
`SECURITY INVOKER` schema-only MIX delivery wake trigger: runtime cannot invoke
the trigger function directly, and a notification can never replace the
fenced delivery claim. `0134` adds the persisted route-wake generation and its
row trigger, so a committed verified-route transition defeats a concurrent
lease defer/retry without granting a new workload capability. `0135` records
typed MIX ownership in SM and BOSH, `0136` releases SM-owned MIX leases before
parent-session cascade, and `0137` adds a node/request hand-off fence for
cross-node MIX transport. `0138` extends the strict session-capability catalog
with the reviewed `0136` teardown trigger; it still rejects unknown triggers,
routine bindings, owners, search paths and grants. `0139` repairs the
expired-upload cleanup admission's named conflict target while preserving its
existing function signature and schema-pinned `SECURITY DEFINER` boundary.
`0140` moves the two physical-projection delete accounting edges to `BEFORE
DELETE`, so only the final surviving projection can release a logical retained
object during a multi-row deletion; it retains their owner-only capability
shape and exact schema-pinned paths. `0141` reasserts the complete fixed-path,
`SECURITY DEFINER`, and `PUBLIC`-revoked contract for the existing expired
cleanup admission after its immutable `0139` replacement; it does not rewrite
the earlier migration or widen the runtime grant surface. `0142` applies the
same forward-only contract reassertion to the two capacity trigger functions
replaced by immutable `0140`, including their exact installation-schema path
and `PUBLIC` execution revocation.
Migration `0143` changes the bounded upload queue snapshot to PL/pgSQL so each
backend can reuse its query plan. It preserves the return columns, scan limits,
installation-schema path and existing runtime capability.
These migrations add no new runtime-executable capabilities. Final M00
validation evidence remains pending and these migrations are not production
acceptance claims.

Exact reconciliation atomically revokes `PUBLIC`, refreshes current object
grants, and makes future objects owner-only. Every revocation that can remove a grant
option uses `CASCADE`, so a retired role's downstream grants cannot make
reconciliation abort in `RESTRICT` mode. Relation, column, sequence and type
ACLs are reduced to the complete owner/runtime/backup identity, privilege,
grantor and grant-option sets. Explicit type/domain owner ACL rows are also
normalized before `USAGE` is rebuilt. Global and schema-local default ACLs for
tables, sequences, functions, types and PostgreSQL 17 schemas are emptied for every non-owner
grantee—including unknown roles, delegated chains, workload roles and
`PUBLIC`. PostgreSQL combines those two scopes additively, so checking only the
schema row is insufficient. No future workload grant is installed: after a
migration, exact reconciliation grants each reviewed current object. Default
ACL rows owned by any identity other than the migrator are
rejected: the ordinary non-superuser reconciler cannot safely rewrite another
role's defaults, so an operator must clear that drift through explicit
bootstrap maintenance before ordinary reconciliation.

PostgreSQL may remove a `pg_default_acl` row when an `ALTER DEFAULT
PRIVILEGES` operation restores its built-in value. That absence is unsafe for
functions and types because the built-ins grant `PUBLIC` EXECUTE/USAGE. Exact
reconciliation therefore materializes owner-only global overrides for both
object kinds, and audit/startup checks require those rows to remain present.

Routine execution is rebuilt from an empty set. The owner `EXECUTE` row is
explicitly normalized as well; relying on implicit ownership would let a prior
owner `REVOKE` produce a different catalog shape with the same effective power.
The version-controlled, full-signature capability manifest assigns every
`SECURITY DEFINER` routine to exactly one of `runtime`, `command`, or `private`;
there is no name-only or numeric-count allowlist. The command role receives only
its session-lifecycle capabilities and no relation, column, sequence, or other
routine authority. Private definers remain owner-only. Backup and `PUBLIC`
receive no definer execution. Reconciliation removes every explicit stale
grantee and grant option before rebuilding the exact owner-plus-workload ACL.
Future functions receive no default runtime or `PUBLIC` `EXECUTE` and become available only
after their complete normalized signature enters the reviewed manifest.
Grant reconciliation, the role audit's command set and startup attestation
read each workload's signatures from that manifest instead of keeping their
own copies, and the capability checker rejects a copied partition, so a new
capability is declared in one place. The
cluster MUC handoff-history table is explicitly
reduced to runtime `SELECT`, so only the owner-executed transfer function can
append a handoff. A migration that accidentally creates an object under another
owner causes the step to fail instead of silently widening the boundary.
Capability migrations also revoke default `PUBLIC EXECUTE` for their actual,
identifier-quoted installation schema before creating routines, and harden each
new definer inside the same SQLx transaction. This closes the observable
migration-before-grant-job interval while retaining isolated-schema tests.

Compose runs this as the separate one-shot `database-grants` service after
`migrate` and before `xmpp`. Its image contains the migration tree solely as a
release-generation input, ensuring a migration change also changes the ACL-job
image; it does not execute those files. The long-lived application image does
not contain `psql` or the grant wrapper.

Restore reuses the same checked-in boundary assertions and grant body. Dump
validation runs in a private temporary PostgreSQL instance rather than asking
the `NOCREATEDB` migrator to create a database in the target cluster. At
cutover, a bounded migrator session connected to the standard `postgres`
maintenance database changes the target's `ALLOW_CONNECTIONS` setting. The
migrator receives one explicit database-level `CONNECT` on `postgres` for this
operation and no database-level `TEMPORARY`. The control connection pins
`search_path=pg_catalog,pg_temp` and does not rely on maintenance-database user
objects. Fresh-volume initialization and existing-volume role reconciliation
fix the maintenance owner/configuration, revoke every arbitrary database-level
grantee and install only this non-owner capability. This policy assumes a
dedicated PostgreSQL cluster. `ALLOW_CONNECTIONS=false` then prevents new peers;
restore refuses to
proceed while any existing peer remains instead of requiring
`pg_signal_backend`. The dump, migrator-owned `public` schema, current-object
ACLs, and default privileges commit in one replacement transaction before the
database is reopened. Operators must therefore stop Northstar and all other
database clients before invoking restore.

Online backup independently compares every SQLx version, description and
SHA-384 checksum with the same checked-in migration manifest before `pg_dump`.
It keeps both the backup/restore maintenance fence and the migration/ACL policy
fence in one persistent database session through capture, so a migration or
grant reconciliation cannot race the ledger check. Missing, unknown, failed,
duplicated or modified ledger rows refuse the backup before any canonical
artifact is published.

Restore likewise requires the dump ledger to match its image manifest before
the replacement transaction can commit. Historical backups must first be
restored by their matching release; only then may the normal one-shot migrator
and exact grant job advance the recovered database.

## Release gates

`scripts/check-database-role-boundaries.sh` checks the Compose service/secret
mapping, required role attributes, fresh-volume mount, PUBLIC revocations, and
the runtime/backup/migrator secret separation without starting PostgreSQL. Run
it with `bash scripts/check-database-role-boundaries.sh` in CI and during release
preflight.

The dedicated `database-role-boundary` GitHub Actions job runs
`scripts/database-role-boundary-db-ci.sh` against a disposable PostgreSQL 17
service. The script refuses non-CI and non-loopback targets, refuses pre-existing
Northstar roles or database `xmpp`, marks the database it creates, and verifies
that marker before cleanup. It then:

1. creates a legacy `xmpp` login superuser, applies the real migration chain
   through 0113 with sqlx-compatible checksums, and adds separately-owned probes;
2. performs the explicit stopped `prepare` reconciliation through that old role
   and proves all workload capabilities remain absent;
3. reconnects as `northstar_bootstrap`, exercises guarded legacy-role demotion,
   and separately proves empty bootstrap plus partial/tampered-ledger rejection;
   demotion;
4. runs Northstar's real `migrate` command as `northstar_migrator`, comparing
the successful sqlx ledger with all 163 checked-in migrations from `0001`
through `0164` (including the intentional numbering gap at `0021`);
5. reapplies the shared `exact` post-migration ACL policy;
6. removes the function/type override rows and injects missing, unknown, failed,
   and checksum/description-tampered ledger states to prove every audit fails
   closed; and
7. performs live positive and negative privilege probes, including PostgreSQL
   17 schema default privileges.

Those probes assert that:

- runtime cannot create a table, alter an owner, change a schema, disable a
  trigger, create temporary objects, or use `SET ROLE` to reach another
  Northstar identity;
- runtime cannot directly update/delete immutable audit, legal-hold and cluster
  MUC histories; setting a cleanup GUC does not grant authority;
- every reviewed definer's full normalized signature is present in the
  independent manifest, migrator-owned, and fixed to the
  catalog/application-schema/temporary-schema path; its direct ACL contains
  exactly the owner and its one authorized workload, with no grant option and
  with the owner as grantor;
- startup repeats that catalog-wide comparison and also attests all four
  workload-role attributes/memberships, database/schema and application-object
  ownership, relation/column/sequence/type/default ACL grantee sets, global
  runtime dangerous privileges, and backup read-only completeness. It fails
  for `PUBLIC`, backup,
  command/runtime crossover, unknown or retired grantees, and unmanifested
  overloaded helpers; session trigger health additionally checks exact table,
  trigger name, function OID/signature, event bitmask, enabled state, absence of
  a `WHEN` predicate, `UPDATE OF` column numbers/order, argument count/bytes,
  constraint/deferrability flags, parent-trigger OID, trigger-function ABI,
  fixed path, the exact per-trigger security mode, and absence of extra
  triggers. Migration `0127`'s version/notification trigger functions and
  migration `0128`'s MIX capacity projection triggers are
  owner-only `private` definers; runtime cannot execute them or select the
  sensitive `state_version` column directly;
- runtime can select `users` but cannot insert, update, delete, truncate,
  reference, attach triggers, or retain column-level write grants; negative
  probes cover direct DML, forged/cross-target/expired/replayed claims and old
  generations, while positive probes exercise typed commands and a concurrent
  single-winner claim;
- neither runtime nor the command role can read or write the command-session or
  keyed-authority tables; the command role has no application relation access;
- backup can read all required tables but cannot write, call application
  routines, advance sequences, or create temporary objects;
- migrator can apply the real migration chain but remains non-superuser;
- stale grants with dependent downstream grants are removed with `CASCADE`,
  missing owner ACLs are reconstructed, and newly-created probe objects inherit
  only the canonical defaults; and
- the complete migration chain succeeds in a real schema containing whitespace
  and an embedded quote while a populated `public` installation acts as a
  decoy, proving identifier-safe isolated-schema behavior rather than merely
  testing `format('%I', ...)`.

This job verifies separation from superuser/owner/DDL powers, exact
immutable-history/capability manifests, and the table-level account-authority
boundary. Other mutable application tables still share the runtime role.

## Deliberate residual limitations

This boundary removes superuser, DDL, trigger-disable, ownership, role
escalation, and direct account-authority DML from the long-lived application.
Migration `0108` owns registration, bootstrap administration, login-verifier
upgrade, password rotation, administrator lifecycle, account deletion, roster
versioning and recovery-generation writes behind fixed typed commands. Those
commands validate exact actor/account generations or bearer hashes where the
transport provides them, enforce self/last-administrator rules, revoke stale
sessions and FAST tokens, and write audit records in the same transaction.

The boundary does **not** yet give every other application subsystem a
separate database role: the runtime role still has broad DML on mutable
non-`users` tables because current protocol modules share one connection pool.
Directly callable invoker routines are available to runtime except for private
command helpers. Invoker routines returning `trigger` remain owner-only for
direct `EXECUTE`; an already-installed trigger still runs for the runtime's
approved table DML without granting an independently callable routine. All
future functions default denied, and the runtime definer allowlist is the exact
full-signature `runtime` partition of the canonical manifest.

Credential rotation, disablement and deletion commit the new
`auth_generation`, FAST/API revocation, durable SM revocation and audit record
before the XEP-0133 result is completed. Local live routes are canceled
immediately. In Experimental multi-node mode, Redis normally propagates the
same generation fence immediately; if Redis control delivery fails while
PostgreSQL remains healthy, the next 30-second cluster maintenance sweep closes
generation-stale sockets. A simultaneous PostgreSQL outage can extend that
window, so this design is not advertised as a consensus-grade synchronous
cross-node revocation acknowledgement.

The ownership transfer covers non-extension relations, routines and explicit
types/domains, including standalone composite types, in schema `public`.
Deployments with custom application schemas or
additional extensions must audit and reconcile those objects explicitly. The bootstrap
role also remains a true superuser by design; isolation depends on keeping its
secret inside the PostgreSQL/bootstrap trust boundary and using it only for
explicit maintenance.

The `0001`-`0164` migration SQL and checksums used by both the one-shot migrator
and normal startup verifier are embedded in the release binary. The checked-in
migration directory remains an auditable source/build input, but replacing
files beside an installed binary cannot redefine the schema that binary accepts.

Migration `0144` records account revocations in the credential-change transaction.
Each cluster process consumes its own queue and acknowledges the revision it read.
Migration `0145` adds Passkeys and one-use, five-minute WebAuthn challenges. Runtime
may read public credential metadata; all writes and challenge-state access go
through generation-checked capabilities. Apply the exact grants after both migrations.
Migration `0146` adds an owner-held probe for the disabled-upload startup check;
the runtime role can learn whether durable upload work remains without reading
the upload tables.
Migration `0147` moves upload lifecycle execution to the storage role. Existing
volumes need the new role, secret and exact grant reconciliation before the new
server starts. Stop older servers before this cutover: their embedded role and
ACL attestation does not accept the new role catalog.
Migration `0148` admits durable cluster MUC administrative batches and the
existing subject operation. Roll out readers before enabling batch writers.
Migration `0149` adds the offline upload migration journal and restore outcome
markers. The migrator owns these tables; backup can read them for a complete
logical dump, while runtime, storage and command roles have no table access.
Runtime can execute only the owner-held `northstar_storage_migration_active()`
boolean probe; startup refuses an unfinished migration without reading its
journal.
Storage cutover requires stopped nodes and drained upload work. Restore writes
its outcome marker in the same transaction as database replacement.
Migration `0150` adds a narrow runtime capability to lock an enabled account's
current authentication generation inside a transaction. It avoids granting
runtime account UPDATE privilege for C2S bind and message admission.
Migration `0151` checks an exact enabled account name under a row lock for MUC
and durable delivery. The runtime role receives EXECUTE on the narrow
capability, not UPDATE on `users`.
Migration `0152` adds an index for MIX MAM's timestamp and authoritative stanza
ID order. It changes no workload grants.
Migration `0153` gives the table-free command role three fixed REST TLS reload
functions. Reconcile the exact function grants before starting the updated
server; runtime receives no direct access to these functions.
Migration `0154` adds three equally purpose-bound functions for REST panic
disconnect. The command role gains only their EXECUTE grants; it still has no
direct relation or sequence access.
Migration `0155` records a coalesced wake for each live cluster node when a
local direct message enters the recipient spool. The wake and spool row commit
together. The runtime role can claim and acknowledge wakes through scoped
functions, but has no direct access to the wake table.
Migration `0156` moves REST registration policy changes to the command role.
Its three fixed functions fence the current administrator bearer and generation,
then commit the setting, audit and encrypted 200 replay in one transaction.
Runtime cannot execute them and the command role still cannot write tables
directly.

[Migration `0157`](../migrations/0157_sm_recovery_retention.sql) adds the runtime
retention classifier and resecures the existing session/SM capabilities. It
requires stopped claim writers and old startup binaries, with every legacy
claim pair resolved by its existing owner before the authority gate. The new
claim-purpose fact distinguishes Resume from Teardown without granting runtime
direct access to protected SM columns or capacity tables.
[Migration `0158`](../migrations/0158_sm_cleanup_claim_alias.sql) replaces only
`northstar_session_cleanup_live(int8)` to give its expired binding-claim subquery
a distinct alias. The function's introduction origin remains `0114`; the
classifier's remains `0157`. Workload grants, owner requirements, pinned
search_path, PUBLIC revocation and the original retention/lock policy are
unchanged. Exact reconciliation requires the forward migration's ledger row;
never rewrite the applied `0157` checksum to perform this correction.
[Migration `0159`](../migrations/0159_mix_source_retractions.sql) adds
`mix_source_retractions`, the permanent, insert-only record that a MIX channel
retracted one of its source messages. Local channel retraction and verified
remote reflection insert it; personal MAM, HTTP history, PIE and report
evidence read it, so runtime holds exactly `SELECT, INSERT`; backup reads it;
storage, command and `PUBLIC` have no access. Runtime never updates or deletes
a fact, and retention does not remove it. The migrator owns the table. Since
migration `0231` runtime holds only `SELECT` and records facts through
`northstar_mix_source_retraction_record`.
[Migration `0160`](../migrations/0160_s2s_outbox_enqueue_generation.sql) adds
the singleton `s2s_outbox_enqueue_generation` row that fences S2S outbox quota
admission. Every successful enqueue locks the row `FOR NO KEY UPDATE` in the
statement that counts the outbox and advances the generation in the statement
that inserts the row, so runtime holds exactly `SELECT, UPDATE` (migration
`0226` reduces it to `SELECT`); backup reads it; storage, command and `PUBLIC`
have no access. The migrator owns the table.
[Migration `0161`](../migrations/0161_archive_display_overlays.sql) adds the
legal-hold display overlay: `personal_archive_display_changes`,
`muc_archive_display_changes`, `legal_hold_export_display_cutoffs`, the shared
`archive_display_change_seq` sequence and a `display_sequence` column on
`mix_source_retractions`. A retraction or moderation of a held row inserts an
overlay instead of replacing the stored stanza, and the first page of a hold
export records its sequence cutoff, so runtime holds exactly `SELECT, INSERT`
on the three tables (migrations `0201` and `0202` reduce
`personal_archive_display_changes` and `muc_archive_display_changes` to
`SELECT`) and `USAGE, SELECT` on the sequence; backup reads all four;
storage, command and `PUBLIC` have no access. Runtime never updates or deletes
an overlay or cutoff: they disappear only through the cascade from their base
archive row or export lease. The runtime may also execute the admin-checked
`SECURITY DEFINER` capability `northstar_lock_legal_hold_export(uuid,uuid,bool)`,
which locks the hold header `FOR UPDATE` and, on the first page of an active
hold, takes `SHARE` on `mix_source_retractions` without widening the runtime's
table privileges. The migrator owns every new object.
[Migration `0162`](../migrations/0162_user_row_lock_capabilities.sql) adds the
runtime-only `SECURITY DEFINER` capabilities
`northstar_lock_user_rows_key_share(uuid[])`,
`northstar_lock_user_rows_share(uuid[])` and
`northstar_lock_user_rows_update(uuid[])`. PostgreSQL requires `UPDATE` on a
relation for every `FOR KEY SHARE`, `FOR SHARE`, `FOR NO KEY UPDATE` or
`FOR UPDATE` clause that locks it, and runtime keeps `users` read-only, so a
runtime transaction takes an account row lock only through these functions or
the narrower `0150`/`0151` capabilities. Each locks exactly the requested
existing rows in id order at its fixed strength and returns the locked `id`,
`username`, `auth_generation`, `is_admin` and `is_disabled`, which runtime can
already read; callers apply their authorization predicates to that locked
version. The functions change no data, and runtime still has no table or
column `UPDATE` on `users`. `scripts/check-runtime-row-locks.py` rejects a
direct row lock in production SQL on any relation whose runtime manifest row
lacks `UPDATE`, and the role CI replays every production statement that calls
a runtime lock capability as the reconciled runtime login. It reads a format
string's `{NAME}` placeholder as the `const NAME: &str` it names (in the same
module, or unique in the same crate) and the literal arguments of one
`concat!` as one statement, and it fails a lock it still cannot attribute to
a manifest relation. The same script
rejects an `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE` or `MERGE` in production
SQL whose target lacks that privilege in the runtime manifest, is not a
manifest relation, names another schema or is assembled at run time; the
modules that connect with the migrator role or run identity migrations list
their exact flagged writes. The migrator owns the functions.
[Migration `0163`](../migrations/0163_mix_delivery_recipient_account.sql)
adds the nullable `recipient_local_user_id` column to
`mix_delivery_recipients` and `mix_delivery_dead_letters` and backfills live
local recipients from `users`. It adds no routine or grant: runtime already
inserts and updates both tables and reads `users`, and binding a recipient
takes no row lock on `users`.
[Migration `0164`](../migrations/0164_retraction_intent_account_incarnation.sql)
adds the nullable `sender_account_id` column to `personal_retraction_intents`,
referencing `users(id)` with `ON DELETE CASCADE`, backfills it only where
surviving owner evidence proves one local sender, and replaces the address
identity index with two partial unique indexes: account-scoped for local
intents and address-scoped otherwise. It adds no routine or grant: runtime
already inserts and reads the intents, and the foreign-key check runs as the
table owner with only a `FOR KEY SHARE` lock on the referenced `users` row.
[Migration `0165`](../migrations/0165_blocklist_revisions.sql)
creates `blocklist_revisions` and `blocklist_change_log`, both removed with
their `users` row. Runtime holds `SELECT`, `INSERT` and `UPDATE` on the
revision counter and `SELECT`, `INSERT` and `DELETE` on the journal, which it
prunes to the retained window. It adds no routine.
[Migration `0166`](../migrations/0166_account_lifecycle_floors.sql)
replaces `northstar_user_set_status_api`, `northstar_admin_user_lifecycle` and
`northstar_user_quiesce_deletion` under the same signatures, owners and grants
and re-pins all three. Re-enabling an account that has a deletion intent
returns `-5` or `pending_deletion`. Quiesce takes the administrator advisory
lock before the account row and raises SQLSTATE `55000` with constraint
`northstar_last_enabled_administrator` for the last enabled administrator.
The migration also deletes intents of accounts that are not disabled.
`xmpp-server admin` (`promote`, `reset-password`) runs as the migrator, which owns the tables; the
runtime role gains nothing.
[Migration `0167`](../migrations/0167_mix_role_account_incarnation.sql) adds
`mix_channel_roles.local_user_id`, a nullable reference to `users` with
`ON DELETE CASCADE`, and `mix_channels.owner_frozen_at`. It adds no routine or
grant: runtime already writes both tables and reads `users`, and the
foreign-key check runs as the table owner with only a `FOR KEY SHARE` lock on
the referenced `users` row.
[Migration `0168`](../migrations/0168_pep_subscription_account_incarnation.sql)
adds `pep_subscriptions.subscriber_user_id`, a nullable reference to `users`
with `ON DELETE CASCADE`, and a partial index on it. It adds no routine or
grant: runtime already writes `pep_subscriptions` and reads `users`.
[Migration `0169`](../migrations/0169_public_registration_admissions.sql)
adds `public_registration_admissions`, one row per public registration with
its admission time and no reference to `users`, so deleting an account leaves
its admission counted. `northstar_user_register` is replaced under the same
signature, owner and grants and re-pinned: under the registration-hour lock it
deletes admissions older than one hour, counts the rest against the limit and
inserts the new account's row, and it judges an invitation's expiry against
`clock_timestamp()` taken after the invitation row is locked. Runtime holds
exactly `SELECT` on the table for the HTTP pre-check; only the capability,
running as the table owner, writes it. Backup reads it; storage, command and
`PUBLIC` have no access.
[Migration `0170`](../migrations/0170_account_compromise_revocation.sql) adds
the runtime-only `SECURITY DEFINER` capability
`northstar_user_revoke_compromised_credentials_api(uuid,int8,bytea,uuid)`.
Under the account-authority advisory lock it locks the actor and target rows
in id order, revalidates the enabled administrator and its exact bearer, then
advances the target's `auth_generation`, revokes its FAST tokens, API sessions
and resumable streams, deletes its `webauthn_credentials` and
`webauthn_challenges`, revokes its `preparing` and `prepared` OMEMO transfers
and shortens their poll capabilities to at most 24 hours, and writes one
audit row. It returns the previous generation, or `-1` (no target), `-2`
(unauthorized) or `-3` (the actor's own account). Runtime gains no table
privilege; the migrator owns the function.
[Migration `0171`](../migrations/0171_session_live_binding_fence.sql) adds
the runtime-only `SECURITY DEFINER` capability
`northstar_session_check_live_binding(uuid,uuid,text)`. Under the session's
full-JID advisory lock it share-locks the exact connection, account and
full-JID lease row and returns whether its lease is still current. It never
writes, so a privacy-list selection no longer borrows
`northstar_session_publish_binding` as its liveness fence. Runtime still has
no row-lock or write privilege on `deployment_session_leases`; the migrator
owns the function.
[Migration `0172`](../migrations/0172_upload_owner_active_admission.sql)
replaces the runtime-only `SECURITY DEFINER` capabilities
`northstar_upload_reserve_slot` and `northstar_upload_claim_slot` with the same
signatures and exact grants. Reservation reads the owner's `is_disabled` under
its existing NOWAIT owner-row lock and raises
`northstar_upload_reserve_owner_inactive`; a lock collision is re-raised as
`55P03` after the savepoint releases the ledger. Claim rejects a new write
when the owner is disabled. Both are rebound to the installation search path
and attested; runtime gains no privilege.
[Migration `0173`](../migrations/0173_fast_token_capabilities.sql) moves XEP-0484
FAST credentials behind six runtime-only `SECURITY DEFINER` capabilities and
grant reconciliation removes every runtime privilege on `fast_tokens`.
`northstar_fast_issue`, `northstar_fast_candidates`, `northstar_fast_advance`
and `northstar_fast_finalize` share-lock the enabled account at the expected
`auth_generation`, then take the device's FAST advisory gate, then the token
rows. Issuance accepts lifetimes of 1 to 3650 days and inherits a
strong-authentication chain only when a token of the same account, device and
generation already carries exactly that chain. The replay counter only
advances, and only on a live token of the named account, device and
generation. Finalization promotes from the slot stored in the locked row and
may revoke; nothing clears a revocation except installing a fresh pending
token with a new identity. `northstar_fast_revoke_account` revokes every live
token of one account and `northstar_fast_cleanup` deletes at most 10000
expired or long-revoked rows per call. The routines cannot verify the HMAC
proof: a compromised runtime can still mint a FAST token for an enabled
account at its current generation, but can no longer revive a revoked token,
reset a counter, extend a chain or write for a disabled or rotated account.
The migrator owns the functions.
[Migration `0174`](../migrations/0174_api_session_capabilities.sql) moves REST
API bearer sessions behind five runtime-only `SECURITY DEFINER` capabilities,
and grant reconciliation leaves runtime only `SELECT` on `api_sessions`, for
non-locking owner discovery and login replay. `northstar_api_session_create`
share-locks the enabled account at the expected `auth_generation`, serializes
creation per account, deletes the account's expired sessions and keeps its 31
newest, then inserts a 32-byte digest whose lifetime of 1 to 8760 hours comes
from the database clock, and writes the `user.session.login` audit row in the
same call. `northstar_api_session_hold` takes `FOR SHARE`, or `FOR UPDATE` for
a credential change, on one live bearer of an account whose row the caller has
already locked. `northstar_api_session_logout` discovers the owner without a
row mark, share-locks the account, deletes the bearer and writes the
`user.session.logout` audit row; it refuses a logout without a request id.
`northstar_api_session_revoke_account` ends every session of an account the
caller has fenced, and `northstar_api_session_cleanup` deletes expired
sessions. The routines cannot verify a password or passkey proof: a
compromised runtime can still open a session for an enabled account at its
current generation, but can no longer extend or reassign a session, exceed
the bound, or open one unaudited or for a disabled or rotated account. The
migrator owns the functions.
[Migration `0175`](../migrations/0175_login_epoch_capabilities.sql) moves
XEP-0388 user-agent login epochs behind three runtime-only `SECURITY DEFINER`
capabilities. Grant reconciliation leaves runtime only `SELECT` on
`user_agent_login_epochs`, for the replacement projection, and no privilege on
`user_agent_login_epoch_sequences` or `user_agent_login_epoch_stages`.
`northstar_login_epoch_stage` share-locks the enabled account at the expected
`auth_generation`, advances the device's allocation sequence from the
published epoch and stores the stage under its connection and operation fence
with a lifetime of 1 to 3600 seconds from the database clock.
`northstar_login_epoch_publish` locks the account row for update and compares
its generation, locks the exact unexpired stage while its connection holds a
live lease or, when the caller allows it, a binding claim, raises the
published epoch only upward and consumes the stage; a stage that lost to a
later login publishes nothing. `northstar_login_epoch_stage_cleanup` deletes
at most 10000 expired stages per call. The routines cannot verify the
authentication proof: a compromised runtime can still stage an epoch for an
enabled account at its current generation, but can no longer lower an epoch,
publish one without its own live route, or write for a disabled or rotated
account. The migrator owns the functions.
[Migration `0176`](../migrations/0176_account_deletion_lease_capabilities.sql)
moves account-deletion finalization leases behind five runtime-only
`SECURITY DEFINER` capabilities. Grant reconciliation leaves runtime only
`SELECT` on `account_deletion_requests`, for the non-locking pending-deletion
checks; the quiesce capabilities create a request and the account deletion
cascade removes it, so no capability inserts or deletes one.
`northstar_account_deletion_claim` and `northstar_account_deletion_claim_due`
(at most 128 due requests, skipping locked rows) lease only a request whose
lease is free, for 30 to 3600 seconds from the database clock, and count every
claim as an attempt. `northstar_account_deletion_renew` extends only a current
lease and never revives an expired one. `northstar_account_deletion_release`
accepts an error code of 1 to 128 non-control characters and makes the
request due again after `2^attempts` seconds clamped to 2..1024, computed from
the locked row rather than from the caller. `northstar_account_deletion_hold`
locks the caller's current lease until commit inside the final deletion,
after the account rows. A compromised runtime can still claim and release a
due request, but cannot postpone its recovery beyond 1024 seconds, take over
a held lease, or erase the request. The migrator owns the functions.
[Migration `0177`](../migrations/0177_invitation_capabilities.sql) moves
registration invitations behind three runtime-only `SECURITY DEFINER`
capabilities. Grant reconciliation leaves runtime only `SELECT` on
`invitation_tokens`, for listings, metrics and replay expiry; registration
already consumes invitations through its own definers.
`northstar_invitation_create` accepts a 32-byte token hash, a label of 1 to
128 characters without control or bidirectional override characters, a use
limit of 1 to 100000 and an optional expiry of 1 to 8760 hours from the
database clock, share-locks the actor only while it is an enabled
administrator, and writes the invitation with its audit row.
`northstar_invitation_revoke` takes the same administrator lock, then the
invitation row, sets `revoked_at` at most once and audits the outcome,
`not_found` included. `northstar_invitation_hold_active` share-locks an
invitation only while it can still admit a registration, so an idempotent
creation replay and a concurrent revocation serialize. The functions cannot
verify the administrator's bearer: the caller does. A compromised runtime can
still create or revoke an invitation as an enabled administrator, but can no
longer do so unaudited or out of bounds, or reinstate a revoked or exhausted
invitation. The migrator owns the functions.
[Migration `0178`](../migrations/0178_omemo_recovery_capabilities.sql) moves
OMEMO device transfer recovery behind five runtime-only `SECURITY DEFINER`
capabilities. Grant reconciliation leaves runtime only `SELECT` on
`omemo_recovery_counters`, `omemo_recovery_transfers` and
`omemo_recovery_poll_capabilities`, for the authority read, the transfer read
and the source poll. `northstar_omemo_recovery_prepare`,
`northstar_omemo_recovery_seal`, `northstar_omemo_recovery_consume` and
`northstar_omemo_recovery_revoke` each lock the account at the expected
authorization generation and then its live API session by digest, the order
of the caller's authorization, and return `NULL` without writing when either
is absent. Preparation serializes retries of one transfer UUID on an advisory
lock, allocates the next generation at most once, keeps one active transfer
per account and compacts terminal history to the newest 63 rows. A seal binds
one 32-byte package digest once. A consume locks the counter before the
transfer, checks the consumed high-water fence and, in the same statement,
advances the authorization generation, revokes every FAST token and API
session, expires every older stream resumption and raises the fence; an exact
earlier consume replays without tearing anything down again.
`northstar_omemo_recovery_cleanup` deletes expired poll capabilities, revokes
expired active transfers and deletes terminal transfers older than 30 days
within one batch of 1 to 10000 rows, skipping rows a live request holds. Every
mutation writes its audit row in the same transaction. Only digests reach the
functions: the poll secret, the consumer secret and the package stay outside
PostgreSQL. The migrator owns the functions.

[Migration `0179`](../migrations/0179_push_capabilities.sql) moves XEP-0357
push registrations behind seven runtime-only `SECURITY DEFINER` capabilities.
Grant reconciliation leaves runtime only `SELECT` on `push_subscriptions` and
`push_delivery_attempts`, for the handoff check, and no privilege on
`push_enable_rate_limits`. `northstar_push_enable` and
`northstar_push_disable_owned` lock the account at the expected authorization
generation; `northstar_push_disable_for_account`, used when the push service
itself disables a node, holds the account `FOR KEY SHARE`. Every capability
then serializes on the account's push advisory lock. Enabling enforces the
30-per-minute limit, counting refused attempts, and the 16-registration quota.
`northstar_push_claim` counts the account's spooled messages and pending
subscriptions in one statement and reserves one correlation per due
registration, deferring its next notification by 15 seconds;
`northstar_push_expire_attempts` deletes expired correlations within a batch
of 1 to 1024 rows, skipping rows a live request holds.
`northstar_push_mark_unroutable` and `northstar_push_complete` settle a
correlation once; only the registered service completes it, and a permanent
error removes the registration. Every timestamp is `pg_catalog.now()` under
the pinned search path.

[Migration `0180`](../migrations/0180_mam_preference_capabilities.sql) moves
XEP-0313 archiving preferences behind the runtime-only `SECURITY DEFINER`
capability `northstar_mam_preferences_replace`. Grant reconciliation leaves
runtime only `SELECT` on `mam_preferences` and `mam_preference_jids`, for the
archive admission and the preference query. The capability returns `NULL`
for an unknown default policy, more than 500 JIDs across both lists, a nested
array, an empty, `NULL` or over-long JID, and a JID listed twice; it returns
`FALSE` unless the account holds the expected name and authorization
generation and is enabled. It holds the account `FOR SHARE`, which runtime
cannot take itself, while it replaces the default policy and both lists in
one statement, so an account change waits for an admitted replacement.

[Migration `0181`](../migrations/0181_offline_replay_lease_capabilities.sql)
moves XEP-0160 offline replay leases behind three runtime-only
`SECURITY DEFINER` capabilities, and grant reconciliation leaves runtime no
privilege on `offline_replay_leases`. `northstar_offline_replay_lease_acquire`
returns no rows for a `NULL` argument, a resource outside 1 to 1023 bytes or a
lease outside 75 to 300 seconds. Otherwise it takes over a resource lease only
once it has expired on the database clock, returning the acquisition time, or
returns the live lease's expiry and the remaining wait in milliseconds; it
tries twice when the conflicting lease disappears between its statements.
`northstar_offline_replay_lease_renew` extends only the exact unexpired owner
and `northstar_offline_replay_lease_release` removes only the exact owner;
both return `NULL` for a malformed request. The lease fences concurrent
replay of one resource; it does not prove that the caller authenticated as
the account.

[Migration `0182`](../migrations/0182_sm_resume_queue_capabilities.sql) moves
XEP-0198 resumption queue writes behind two runtime-only `SECURITY DEFINER`
capabilities. Grant reconciliation leaves runtime only `SELECT` on
`sm_resume_stanzas`, for resumption and the delivery ownership checks, so it
can neither write nor lock queue rows. `northstar_sm_queue_append_suspended`
returns `NULL` for a `NULL` or nil volatile source, a stanza outside 1 byte to
1 MiB, or limits outside 1 to 16384 stanzas and 1 byte to 64 MiB; it returns
`FALSE` unless the session is suspended and unexpired. It locks the session,
accepts a retried append of the same source and stanza once, refuses a
different stanza under that source and a stanza beyond the stated limits,
and advances the outbound counter modulo 2^32 with the stanza.
`northstar_sm_queue_replace` takes the whole queue as six equal-length
arrays and returns `NULL` for a nested or unequal array, more than 16384
entries, a stanza outside 1 byte to 1 MiB, more than 64 MiB in all, or a
source that is neither volatile, one offline message, nor one MIX delivery
lease; it returns `FALSE` unless the stated connection owns the session, and
otherwise rewrites the queue in order under the session row lock. It does
not prove that the client acknowledged the stanzas a replacement drops.

[Migration `0183`](../migrations/0183_bosh_delivery_fence_capabilities.sql)
moves BOSH response fences over spooled C2S messages behind six runtime-only
`SECURITY DEFINER` capabilities. Grant reconciliation leaves runtime only
`SELECT` on `bosh_delivery_fences`, for the delivery ownership checks and the
per-session limits of 512 fenced messages and two unacknowledged responses,
which the server process still enforces; runtime can neither write nor lock a
fence. Each capability that touches a spooled message locks it before its
fence. `northstar_bosh_fence_bind` returns `NULL` for a `NULL` argument other
than the claim, a negative RID or a lifetime outside 1 to 300 seconds; it
returns `superseded` when the message is gone, queued for XEP-0198, fenced by
a live response of another session or RID, or claimed by another replay page,
`renewed` for the same response, `aged` once that response is five minutes
old, and otherwise `bound` after consuming the claim. `northstar_bosh_fences_lock_session`
locks and lists a session's fences, `northstar_bosh_fences_renew` extends only
live fences within the five-minute bound, `northstar_bosh_fence_acknowledge`
consumes a message only for its owning session, a RID at or after the fenced
one and a live fence, and `northstar_bosh_fences_release` and
`northstar_bosh_fences_expire` drop a session's fences and at most 256
expired fences of an account. MIX response fences keep their direct grants
because they share each transaction with the MIX recipient rows that runtime
still writes.

[Migration `0184`](../migrations/0184_admission_ledger_trigger_definers.sql)
turns the five trigger functions that maintain the message admission ledgers
into private `SECURITY DEFINER` routines owned by the schema owner, with the
pinned search path and no `EXECUTE` grant: the offline admission capacity
release and spooled-message detach, and the personal admission archive,
delivery and federation outbox detach. A trigger keeps the ledgers consistent
when runtime deletes a spooled message, an archived message or an outbox row,
so it must not run with the deleting role's privileges once those ledgers
leave the runtime grant.

[Migration `0185`](../migrations/0185_offline_message_admission_capabilities.sql)
moves offline message identity admissions behind three runtime-only
`SECURITY DEFINER` capabilities. Grant reconciliation leaves runtime only
`SELECT` on `offline_message_admissions`, for the anti-abuse key rotation
fence, and no privilege on `offline_message_admission_capacity`.
`northstar_offline_admission_lock` first removes the identity's expired
admission that no longer names a spooled message, then returns the live one
locked, or no row for a digest that is not 32 bytes.
`northstar_offline_admission_reserve` returns `NULL` for a digest or MAC that
is not 32 bytes, a key name outside 1 to 64 characters, a `NULL` identifier or
a retention outside 0 to 3650 days. It returns `unknown` unless the message is
spooled for the stated recipient, `conflict` for an identity or message that
is already admitted, and `quota` beyond 4096 live admissions per recipient or
32768 per capacity shard; otherwise it admits the identity until the retention
plus one day and returns `reserved`. Before counting, it removes at most 128
expired admissions of the identity's shard. `northstar_offline_admissions_expire`
removes at most 1000 expired admissions that no longer name a spooled message.
The server process still verifies the stored authenticator in constant time.

[Migration `0186`](../migrations/0186_offline_replay_lease_renew_instant.sql)
replaces the body of `northstar_offline_replay_lease_renew` so the renewal
time, the new expiry and the liveness check share one clock reading. Its
callable identity, bounds and grants are unchanged.

[Migration `0187`](../migrations/0187_personal_message_admission_capabilities.sql)
moves personal message identity admissions behind four runtime-only
`SECURITY DEFINER` capabilities. Grant reconciliation leaves runtime only
`SELECT` on `personal_message_admissions`, for retraction target discovery,
the anti-abuse key rotation fence and offline replay authority.
`northstar_personal_admission_claim` returns no row for an unknown identity
kind, a scope outside 1 to 3071 octets, an identity value outside 1 to 1024
octets, a digest or MAC that is not 32 bytes, a key name that is not 16
URL-safe characters, or a request without a durable projection. Otherwise it
admits the identity, or returns the conflicting admission locked with its
stored scopes, value and evidence; the server process still compares them
exactly before it treats the message as a replay.
`northstar_personal_admission_upgrade_legacy` replaces unkeyed evidence only
for the exact stored legacy digest and never replaces keyed evidence.
`northstar_personal_admissions_release_account` returns `NULL` for a value
that is not a bare JID. It removes the admissions whose actor or target scope
is that bare JID only while the account is quiesced for self-service
deletion, or inside a live administrator delete-user claim that has issued
this account's cleanup in the same transaction, and returns `false`
otherwise. The self-service path binds only the local part to the account,
since the database does not record the served domain; the account is already
disabled and pending deletion. `northstar_personal_admissions_expire` returns
`NULL` for a batch outside 1 to 10000, and otherwise removes at most that
many admissions with no remaining projection whose delivery ended before both
the requested cutoff and 720 hours ago.

[Migration `0188`](../migrations/0188_admin_service_message_delivery_capabilities.sql)
moves administrator service message deliveries behind two runtime-only
`SECURITY DEFINER` capabilities. Grant reconciliation leaves runtime only
`SELECT` on `admin_service_message_deliveries`, for the check that a lease is
still live before its message is queued.
`northstar_admin_service_messages_claim` returns no row unless the account is
enabled at the stated authentication generation. It then leases each
configured message for 30 seconds, the welcome message once per account and
the message of the day once per revision and day, leases again only an
expired lease that never completed, and removes at most 1000
message-of-the-day deliveries that ended more than 90 days ago.
`northstar_admin_service_message_complete` returns `NULL` for an unknown kind
or a missing argument, and marks a delivery done only under its exact lease.
[Migration `0189`](../migrations/0189_admin_service_message_claim_purge_index.sql)
replaces the claim with the same signature, pins and grants; its purge reads
the cutoff once and uses a partial message-of-the-day index.
[Migration `0190`](../migrations/0190_foreign_key_referencing_indexes.sql)
adds indexes only and changes no grant.
[Migration `0191`](../migrations/0191_drop_redundant_message_indexes.sql)
drops indexes only and changes no grant.
[Migration `0192`](../migrations/0192_pep_subscriber_bare_index.sql)
adds an index only and changes no grant.
[Migration `0193`](../migrations/0193_s2s_outbox_usage_counters.sql)
adds `s2s_outbox_usage` and `s2s_outbox_usage_deltas`, on which runtime has
no privilege. The private definer trigger `record_s2s_outbox_usage()` appends
usage deltas for every write to `s2s_outbox`, and runtime executes only
`northstar_s2s_outbox_usage(text)`, which folds the deltas under the outbox
advisory lock and returns the global and per-domain usage.
[Migration `0194`](../migrations/0194_personal_retraction_capabilities.sql)
moves the personal retraction replay evidence behind eight runtime
capabilities, and runtime keeps only `SELECT` on `personal_retraction_intents`
and `personal_retraction_action_projections`.
`northstar_personal_retraction_intent_record` requires keyed semantic and owner
evidence, and keyed C2S evidence exactly when a local delivery is requested.
`northstar_personal_retraction_intent_lock` and
`northstar_personal_retraction_projections_lock` are the locking reads of the
exact replay comparison. `northstar_personal_retraction_intent_upgrade_legacy`
replaces only the complete legacy digest shape with keyed evidence.
`northstar_personal_retraction_projections_record` writes an intent's projection
plan once, with one or two owners. The two bind capabilities set the C2S
delivery or S2S outbox owner once, and only when the intent requested it, and
`northstar_personal_retraction_intents_expire` removes at most 10,000 intents
past their replay window that no delivery or outbox row still owns.
[Migration `0195`](../migrations/0195_muc_nick_comparison_keys.sql)
adds columns and indexes only and changes no grant.
[Migration `0196`](../migrations/0196_mix_delivery_recipient_capabilities.sql)
moves the MIX delivery recipients and their BOSH response fences behind
eighteen runtime capabilities, and runtime keeps only `SELECT` on
`mix_delivery_recipients` and `mix_bosh_delivery_fences`. Both tables move
together because every BOSH fence writer also rewrites the exact recipient
lease in the same transaction. `northstar_mix_delivery_recipients_insert`
accepts a recipient only at the newest sequence its ordering authority has
allocated. Every lease change (`renew`, `rotate`, `release`, `retry`, `defer`,
`remove`) needs the exact lease token; a lease lasts at most 300 seconds, a
rotation always issues a new token, a retry advances the stored attempt count
by exactly one below the limit of 20, and a deferral waits at most 30 seconds.
`northstar_mix_delivery_claim` and `northstar_mix_delivery_lease_expired` are
the worker claim and the retention lease, with their batch bounds, and
`northstar_mix_delivery_lock` and the two BOSH fence lock functions are the
locking reads. `northstar_mix_bosh_fence_create` fences only a recipient whose
exact lease is live, `northstar_mix_bosh_fence_bind` keeps a fence's first
response binding, and a fence is removed only by its owning session and token
(`northstar_mix_bosh_fence_release`) or after it expired
(`northstar_mix_bosh_fence_remove_expired`).

[Migration `0197`](../migrations/0197_offline_message_capabilities.sql)
moves every runtime write and lock on spooled offline messages behind
nineteen runtime capabilities, and runtime keeps only `SELECT` on
`offline_messages`. `northstar_offline_message_store` spools one copy;
`reserve_live`, `claim_page`, `renew_claims`, `set_claim`, `release` and
`release_claims` move a delivery claim, which lasts at most 300 seconds and
changes only under its exact owner and claim. `acknowledge`,
`remove_claimed` and `complete` delete delivered copies (`acknowledge` and
`remove_claimed` only under the exact claim), and `retract` and the three
expiry functions delete only copies that no live claim, Stream Management
queue, BOSH response or active legal hold owns. The four `lock` functions are
the locking reads, and `northstar_offline_messages_clear` is the
administrator's clear command (migration `0201` adds its administrator check). PIE import and the identity migration still
write the table as the migrator.

[Migration `0198`](../migrations/0198_personal_archive_capabilities.sql)
moves every runtime write and lock on the personal message archive behind
twelve runtime capabilities, and runtime keeps only `SELECT` on
`message_archive`. `northstar_personal_archive_store` stamps a direct
message after the caller's locks, and
`northstar_personal_archive_store_mix_source` stores a MIX channel message
at most once per source identity. `replace_display` rewrote only an
unheld original without a display overlay that still holds the exact stanza
the caller read; migration `0201` replaces it and `lock_original` with
`apply_display`. The two retention functions keep the legal-hold guard and
bound every batch, and the remaining functions are the bounded locking reads
for display changes, legal holds, report evidence, MAM proofs and
retraction. PIE import and the identity migration still write the table as
the migrator.

[Migration `0199`](../migrations/0199_sm_suspended_helpers_private.sql)
makes `northstar_sm_lock_suspended`, `northstar_sm_advance_suspended` and
`northstar_sm_expire_before_generation` private definers. Runtime has no
direct caller left: the resumption queue capabilities from migration `0182`
and OMEMO recovery from migration `0178` call them as the migrator. The
session capability catalog is republished unchanged apart from those three
workloads, so a runtime grant on any of them now fails startup health.

[Migration `0200`](../migrations/0200_table_lock_capabilities.sql) adds six
runtime capabilities that each take one whole-table lock: `SHARE` and
`ROW EXCLUSIVE` on `message_archive`, `SHARE`, `ROW EXCLUSIVE` and
`SHARE ROW EXCLUSIVE` on `offline_messages`, and `SHARE` on `audit_log`.
PostgreSQL only lets a role take `ROW EXCLUSIVE` with a write privilege and
`SHARE` or stronger with `UPDATE`, `DELETE` or `TRUNCATE`, so after
migrations `0197` and `0198` the runtime could no longer fence legal holds,
held-record and audit exports, retraction, offline queue clearing or archive
display changes. The lock taken inside a definer stays with the caller's
transaction. `check-runtime-row-locks.py` now also rejects a direct
`LOCK TABLE` whose mode needs a privilege the runtime lacks in the manifest.

[Migration `0201`](../migrations/0201_message_capability_tightening.sql)
tightens the message capabilities of migrations `0197`, `0198` and `0200`.
The four retention functions clamp a caller's cutoff to one day before the
database clock and a caller's policy clock to the database clock, so a runtime
cannot pass a future or infinite cutoff to delete recent rows, and
`northstar_offline_message_expire_recipient` accepts only a default of 0 to
36500 days. `northstar_offline_messages_clear` and the three `SHARE` barriers
now take the acting account and act only for an enabled administrator: another
caller gets `FALSE` and no lock or deletion, and the old signatures without an
actor are dropped. The three `ROW EXCLUSIVE` barriers are unchanged.
`northstar_personal_archive_apply_display` replaces
`northstar_personal_archive_lock_original` and `replace_display`: it locks the
unchanged original, checks the stanza, existing overlays and legal holds again
in a new statement, and either rewrites the stanza (`replaced`), inserts one
display overlay for a held row (`overlay`) or changes nothing (`missing`).
Runtime therefore keeps only `SELECT` on `personal_archive_display_changes`;
the MUC overlay table keeps its `0161` grants until the MUC slice.

[Migration `0202`](../migrations/0202_muc_capabilities.sql) moves every
runtime write and locking read on `muc_rooms`, `muc_affiliations`,
`muc_external_affiliations`, `muc_messages`, `muc_origin_admissions`,
`muc_retention_policies`, `muc_archive_display_changes` and
`api_muc_destroy_intents` behind forty capabilities. Runtime executes
thirty-nine of them and keeps only `SELECT` on the eight tables;
`northstar_muc_origin_digest` is a private helper. A room reservation inserts
the room and its single owner together and refuses a second live room with the
same name. Affiliation changes take exactly one principal, and an outcast
cannot register a nickname. The two MUC archive retention functions clamp the
cutoff like migration `0201`. `northstar_muc_archive_lock_table_share` and the
room retention policy act only for an enabled administrator (the policy also
for the room owner, who may only shorten it). A destroy intent is recorded
only for a pending `admin.muc_destroy` operation of an enabled administrator
and a live room. `northstar_muc_archive_apply_retraction` locks the original
and, in a new statement, rewrites it or writes the legal-hold overlay. The
identity migration and the nickname key backfill still write these tables as
the migrator.

[Migration `0203`](../migrations/0203_cluster_muc_outbox_capabilities.sql)
moves every runtime write and locking read on `cluster_muc_operations`,
`cluster_muc_event_outbox`, `cluster_muc_event_delivery_items`,
`cluster_muc_event_dead_letters`, `cluster_muc_outbox_capacity`,
`cluster_muc_room_outbox_capacity` and `cluster_muc_dead_letter_capacity`
behind fifteen capabilities. Runtime executes twelve of them and keeps only
`SELECT` on the seven tables; `northstar_cluster_muc_dead_letter_capacity_lock`,
`northstar_cluster_muc_outbox_lock_claim` and
`northstar_cluster_muc_outbox_move_to_dead_letters` are private helpers. The
journal accepts only an event the live room incarnation has allocated, with
the event id equal to the operation id. The outbox accepts a delivery only
when its digest is the payload's SHA-256, its capacity shard is the low six
bits of the delivery id's first byte, and it matches the same operation and
event. Acknowledgement, renewal, retry, item reservation, item completion and
dead-lettering require the live claim token and lease; renewal and items also
check the recipient incarnation, connection and handoff version. Moving rows
to dead letters locks outbox shards, then rooms, then dead-letter shards. The
capacity ledgers are still maintained by the `0089` definer triggers, and
`cluster_muc_occupancies` keeps its grants until migration `0204`.

[Migration `0204`](../migrations/0204_cluster_muc_occupancy_capabilities.sql)
moves every runtime write and locking read on `cluster_muc_occupancies` behind
twenty-one capabilities. Runtime executes twenty of them and keeps only
`SELECT` on the table; `northstar_cluster_muc_occupancy_durable_affiliation`
is a private helper. A join is admitted only for a live room of the same
incarnation and configuration version, an occupancy epoch below the room's
next allocated epoch, an affiliation equal to the stored local or federated
affiliation (never an outcast, never `none` in a members-only room), the role
the room's flags allow, an active configuration (or a locked one joined by its
owner), free capacity and no live occupancy of the same full JID. Renewal,
presence refresh, stream management association, suspend, resume, rebind,
leave and nickname changes require the exact occupancy and its owner node;
expiry requires a lapsed lease. Affiliation and configuration updates read the
role flags and affiliation from the durable rows, so a caller cannot grant an
affiliation the room does not record. Revoking a room's occupancies requires a
recorded `destroy` or `locked_expiry` operation of the live room incarnation.
Two checks stay in the runtime: reserved-nickname conflicts (the live nickname
key index still rejects two live occupants with one nickname) and, for a local
occupant, that the bare JID belongs to the account.

[Migration `0205`](../migrations/0205_cluster_muc_occupancy_fixes.sql)
replaces two of those capabilities without changing their identities or
grants. `northstar_cluster_muc_occupancy_join` locks the room row `FOR UPDATE`
before it counts capacity, so two joins of one room serialize even when a
caller skips `northstar_muc_room_lock_authority`.
`northstar_cluster_muc_occupancy_apply_configuration` revokes an occupancy
whose durable affiliation is `outcast`, or which has none in a members-only
room, with role `none` and its lease and end time set to now, as
`northstar_cluster_muc_occupancy_set_affiliation` does. Revoking or changing
the role of a single occupancy (`northstar_cluster_muc_occupancy_revoke` and
`northstar_cluster_muc_occupancy_set_role`) still needs no recorded
operation; the moderator's authority over that occupant is checked in the
runtime.

[Migration `0206`](../migrations/0206_pep_capabilities.sql) moves
`pep_nodes`, `pep_items` and `pep_subscriptions` behind sixteen runtime
capabilities, and the runtime keeps only `SELECT` on the three tables. Creating,
configuring, publishing, replacing and subscribing require an owner account
that exists and is not disabled. Configuring a node trims its items to the new
configuration; publishing stores items only when the node persists items and
trims them to `max_items`. Binding a subscription accepts only the enabled
local account whose username equals the subscriber JID's localpart, and only
while the subscription is unbound. A node holds at most 10,000 subscriptions.
Cancelling subscriptions that the roster no longer grants derives the audience
from `roster_items`. Locked reads (`northstar_pep_node_lock`,
`northstar_pep_items_lock`, `northstar_pep_item_lock_latest`,
`northstar_pep_subscription_lock` and `northstar_pep_audience_lock`) replace
the runtime's `FOR UPDATE` and `FOR SHARE` queries. The node quota, the storage
quota and the access decision stay in the runtime.

[Migration `0207`](../migrations/0207_pep_subscription_fixes.sql) replaces
`northstar_pep_subscription_insert` without changing its identity or grant.
After validating its input and before any row lock, it takes the node's
audience advisory lock (`hashtextextended('<owner>:<node>', 5)`), which the
runtime's subscription path already holds, so two inserts into one node
serialize and cannot both pass the 10,000-subscription limit. Binding a local
account compares only the JID's localpart with `users.username`: the database
does not know the local domain, so the domain check stays in the runtime.

[Migration `0208`](../migrations/0208_abuse_report_capabilities.sql) moves
`abuse_reports`, `abuse_report_evidence` and `abuse_appeals` behind eleven
capabilities, eight granted to the runtime and three private, and the runtime
keeps only `SELECT` on the three tables. `northstar_abuse_report_create`
requires an enabled reporter, locks every archived message the reporter still
sees (not retracted, not hidden by a personal display change) and derives each
evidence row's hash, source, client message id and time from that row, so the
runtime supplies only the parsed sender and body snapshots. Appeals require an
enabled appellant who filed the report, a decided report and no earlier
appeal. `northstar_abuse_moderation_update` returns an empty set unless the
actor is an enabled administrator, applies the report and appeal state rules
and writes an audit row for every attempt, including `not_found` and
`invalid_transition`. Purge keeps its two statements:
`northstar_abuse_moderation_purge_candidates` locks candidates with
`SKIP LOCKED`, and `northstar_abuse_moderation_purge_delete` locks them again
and deletes only the rows that are still eligible. The legal-hold and
held-record export paths lock evidence through
`northstar_abuse_report_evidence_lock_table_share`,
`northstar_abuse_report_evidence_lock_record` and
`northstar_abuse_report_key_share`. The identity migration's table lock and
JID rewrite (`northstar_abuse_report_identity_lock`,
`northstar_abuse_report_identity_rewrite`) and the shared eligibility
predicate are private to the migrator. Parsing the archived stanza, matching
the evidence to the reported JID and checking the client message id stay in
the runtime.
[Migration `0218`](../migrations/0218_abuse_challenge_capabilities.sql)
moves `abuse_actor_states`, `abuse_pow_challenges` and
`abuse_challenge_issue_windows` behind nine capabilities, and the runtime
keeps only `SELECT` on the three tables.
`northstar_abuse_actor_states_lock` takes each actor's transaction advisory
lock with a try-lock, in key order, and raises `55P03` when another
transaction holds it, so contention stays a retryable busy outcome.
`northstar_abuse_actor_states_persist` writes only
rows whose advisory lock this transaction holds (checked by the private
`northstar_abuse_actor_state_lock_held`) and never moves a row back to an
older sequence. Since
[migration `0260`](../migrations/0260_abuse_actor_states_on_charge.sql) the
lock returns an empty state for an actor without a row and inserts nothing;
persist inserts the row once the state is charged. `northstar_abuse_challenge_issue_reserve` and
`northstar_abuse_pow_challenge_insert` take the same capacity advisory lock as
the runtime did, lock the issue windows `FOR UPDATE` and check the per-window
limits and the global limit of 50,000 active challenges under that lock.
`northstar_abuse_pow_challenge_consume` deletes and returns a challenge once,
and the three cleanup capabilities delete expired challenges, stale issue
windows and stale actor states. The requirement, decay, penalty and key
rotation decisions, the per-actor issue and capacity limits and the cleanup
horizons stay in the runtime, which passes them in.
Migration `0218` also replaces the `0208` purge candidate selection so it
filters on status and resolution first, marks the eligibility predicate
`VOLATILE`, and makes `northstar_abuse_moderation_purge_candidates` and
`northstar_abuse_moderation_purge_delete` accept a retention ceiling of 0 or
30 to 36500 days only, the floor of a per-account `moderation_evidence_days`.
[Migration `0222`](../migrations/0222_abuse_message_admission_capabilities.sql)
moves `abuse_message_admissions` and `abuse_message_admission_capacity`
behind seven capabilities, and the runtime keeps only `SELECT` on the two
tables. `northstar_abuse_message_admissions_begin_lock` takes each candidate
key's transaction advisory lock (the same lock id the runtime took: the
first eight key bytes as a big-endian `bigint`), drops expired candidate rows
and locks the rest `FOR UPDATE`; `northstar_abuse_message_admission_lock`
does the same for one key without dropping it, for finalization and
reconciliation. `northstar_abuse_message_admission_reclaim`,
`northstar_abuse_message_admission_reserve` and
`northstar_abuse_message_admission_accept` refuse unless this transaction
holds that key lock (checked by the private
`northstar_abuse_message_admission_lock_held`): reclaim needs a pending row
of the same account and payload whose lease has expired, accept needs the
same payload and lease token, and reserve needs no row for the key. Reserve
takes a per-account transaction advisory lock before it counts the account's
live admissions against 4,096, because the account's anti-abuse state lock
that used to serialize that count is keyed by a digest the database cannot
compute, and moves the shard counter with the same conditional `UPDATE` as
before against 32,768. The lease, pending and accepted lifetimes (60
seconds, 30 minutes, 6 hours) are set by the database.
`northstar_abuse_message_admissions_delete_expired` removes expired rows in
bounded batches, and the existing delete trigger returns each shard slot.
Proof-of-work verification, actor-state decisions and the choice of
candidate keys, payload digests and lease tokens stay in the runtime.
[Migration `0223`](../migrations/0223_abuse_key_deployment_capabilities.sql)
moves `abuse_key_deployments` and `abuse_key_deployment_history` behind five
capabilities, and the runtime keeps only `SELECT` on the two tables. Each
capability first takes the deployment-wide transaction advisory lock the
runtime took for the whole reconciliation (`4741070036074865761`).
`northstar_abuse_key_deployment_lock` returns the domain's row locked
`FOR UPDATE`; `northstar_abuse_key_deployment_initialize` records the first
row only when none exists, deriving the phase and its timestamps from the
configured keys and the database clock;
`northstar_abuse_key_deployment_begin_overlap` needs a stable row of the
previous epoch whose current key is the new previous key;
`northstar_abuse_key_deployment_begin_retirement` needs the overlap row of
this epoch and these keys; and `northstar_abuse_key_deployment_finish_overlap`
needs the retiring row of this epoch and current key, its deadline to have
passed and the same six live-reference counts on the previous key that the
runtime takes, counted under the same lock. The history trigger and the
delete guard now run as the migration role. The runtime still decides which
transition the configured keys call for, still reports the reference counts
in its error, and still passes the minimum overlap, which is derived from
configuration; the database accepts 1 second to 100 years.
[Migration `0224`](../migrations/0224_audit_log_capabilities.sql)
moves the runtime's `audit_log` writes behind
`northstar_audit_log_append(actor, action, target, details, request_id, operation_id)`,
and the runtime keeps only `SELECT` on the table. The capability returns
`NULL` unless the action is a lowercase dotted name of at most 128 characters
and the details are a JSON object, and otherwise writes exactly one row and
returns `TRUE`. The row id, `created_at` (the transaction start time, as
before) and the empty `ip_address` come from the column defaults, so runtime
SQL can no longer back-date a row or name a source address. The `INSERT`
takes the same `ROW EXCLUSIVE` lock as the former direct insert, so it still
waits behind, and still blocks, the `SHARE` barrier the first audit export
page takes. Capabilities that already appended audit rows are owned by the
migration role and are unchanged. The runtime still decides which actor,
action, target and details an event records.
[Migration `0209`](../migrations/0209_legal_hold_retention_capabilities.sql)
moves `user_retention_policies`, `legal_holds`, `legal_hold_personal_archives`,
`legal_hold_muc_archives`, `legal_hold_offline_messages`,
`legal_hold_report_evidence`, `legal_hold_scopes` and
`legal_hold_offline_snapshots` behind two runtime capabilities, and the runtime
keeps only `SELECT` on the eight tables.
`northstar_user_retention_policy_apply` locks both accounts with `FOR KEY
SHARE` and the existing policy with `FOR UPDATE`; it changes a policy only for
the account itself or an administrator, refuses a non-administrator any longer
retention, and returns the previous values for the runtime's audit record.
`northstar_legal_hold_create` takes the `SHARE` barrier for each scope kind it
holds and locks every held row and scope subject through the capabilities the
runtime called before (`northstar_personal_archive_lock_table_share`,
`northstar_abuse_report_evidence_lock_table_share`,
`northstar_abuse_report_evidence_lock_record`,
`northstar_abuse_report_key_share` and their peers), in the same order,
rechecks the enabled administrator with `FOR SHARE`, and writes every target
or none. A repeated request id returns `conflict`. The floors and ceiling of retention days, the hold's text and
target validation and the audit records stay in the runtime as well; the
capabilities check them again. Releasing a hold and offline snapshots keep
their existing functions.
[Migration `0210`](../migrations/0210_governance_export_lease_capabilities.sql)
moves `governance_export_leases` and `legal_hold_export_display_cutoffs` behind
four runtime capabilities, and the runtime keeps only `SELECT` on both.
`northstar_audit_export_lease_open` takes the initial-exporter advisory lock
and then `northstar_audit_log_lock_table_share`, and
`northstar_legal_hold_export_lease_open` takes the archive, offline and report
evidence barriers of `0201`, `0202` and `0208` in the same order as before and
writes the lease with its display cutoff, for an active hold only; both choose
the snapshot time, high-water mark or cutoff and expiry in the database.
`northstar_governance_export_lease_lock` takes the lease row `FOR UPDATE` and
`northstar_governance_export_lease_complete` completes it, each only for the
enabled administrator who opened the lease. Matching the cursor and the
filter, and the audit records, stay in the runtime. Bounded lease cleanup
keeps `northstar_purge_governance_export_leases`. `0210` also replaces
`northstar_user_retention_policy_apply` so it takes a transaction advisory
lock keyed on the account before reading the old policy: `FOR UPDATE` locks
nothing while an account has no policy row, so two changes could both compare
against "no policy" and the later one would win.

[Migration `0211`](../migrations/0211_mix_channel_capabilities.sql) moves `mix_channels`,
`mix_channel_roles`, `mix_allowed`, `mix_banned`, `mix_invitations` and
`mix_muc_mirrors` behind twelve runtime capabilities and two private helpers
(`northstar_mix_bare_jid_valid` and `northstar_mix_channel_role_grant`), and
the runtime keeps only `SELECT` on the six tables. Every mutation locks the
channel row `FOR UPDATE` and repeats, under that lock, the checks the runtime
makes first: the revision, the frozen state and the actor's owner or
administrator role. Creating a channel takes the creator's advisory lock
(`hashtextextended(<creator>, 0)`), the lock the runtime held, before counting
the creator's channels against the quota, and binds a local creator or role
address only to an existing account. A configuration keeps at least one owner
and no address with two roles; only an owner, or an enabled local server
administrator assigning owners to a frozen channel, may change it. A frozen
channel takes bans but no allow, unban, spent invitation or information
change. An invitation is spent once, only by its inviter and invitee, only on
an allowlist channel and never for a banned invitee. Freezing the channels of
a deleted account uses the deletion authority of
`northstar_personal_admissions_release_account` (`0187`). Mirroring a MUC room
requires an actor that owns both sides. `northstar_mix_channel_lock` replaces
the runtime's `FOR UPDATE` and `FOR SHARE` queries on `mix_channels`. The
actor is the JID the caller passes, and the runtime can read every role, so
these checks stop caller mistakes but not a compromised runtime choosing an
owner's JID; the runtime can also read invitation token hashes.

[Migration `0212`](../migrations/0212_roster_presence_capabilities.sql) moves
`roster_items`, `roster_change_log`, `pending_presence_subscriptions` and
`federated_presence_pending` behind twelve runtime capabilities, and the
runtime keeps only `SELECT` on the four tables. Every roster change
(`northstar_roster_item_set_client`, `northstar_roster_item_set_subscription`,
`northstar_roster_item_set_mix` and `northstar_roster_item_remove`) locks the
owner's `users` row `FOR UPDATE`, bumps the roster version, journals the change
and trims the journal to its last 10,000 versions and to less than 8 MiB in the
same call; a removal
of an absent item is journalled only when the caller asks for a MIX-PAM
tombstone. A new client item is refused when the owner already holds the
limit the caller passes, counted under that row lock, which is the lock the
version bump takes, so concurrent additions cannot overshoot it. A local
subscription request needs two distinct enabled accounts. An inbound federated
request needs an enabled recipient, whose `users` row is locked `FOR UPDATE`
while the caps are counted: at most 50 pending requests per remote domain and
500 per recipient, where a full recipient evicts the oldest request of the
heaviest domain only when that domain would still hold more than the sender's.
Locked reads (`northstar_roster_items_lock`, `northstar_roster_owner_items_lock`,
`northstar_pending_presence_lock` and `northstar_federated_presence_lock`)
replace the runtime's `FOR UPDATE` and `FOR SHARE` queries. The XEP-0227
import and the authorization identity migration connect as the migrator and use
five `private` capabilities (`northstar_pie_import_roster_item`,
`northstar_pie_import_pending_presence`,
`northstar_pie_import_federated_presence`,
`northstar_identity_lock_authorization_tables` and
`northstar_identity_rewrite_roster_change`) instead of direct SQL. The runtime
still decides the roster limit it passes, the RFC 6121 subscription state
machine, the presence envelopes it stores, blocking and privacy decisions,
MIX membership, and whether a federated sender's domain is the authenticated
peer's.
[Migration `0220`](../migrations/0220_mix_event_capabilities.sql) moves
`mix_events` behind ten runtime capabilities, and the runtime keeps only
`SELECT` on it. Every capability that changes events locks the channel row
`FOR UPDATE`, the lock the runtime holds, before it reads the limits it
enforces. `northstar_mix_event_store` accepts only MIX and avatar nodes,
derives `publisher_jid` from the participant row, requires a presence item's
source to be one of the publisher's own resources, keeps the first copy of a
message, keeps one information, configuration and avatar metadata item, prunes
message history to the locked `max_events` and avatar data to 64 items.
`northstar_mix_event_remove` removes a participants or access list item only
after its participant or entry is gone, and avatar items.
`northstar_mix_presence_remove`, `northstar_mix_presence_item_remove`,
`northstar_mix_presence_retract` and `northstar_mix_presence_touch` act only on
the named participant's presence items, and a refresh never moves an item past
the database clock. `northstar_mix_presence_lock` replaces the runtime's
`FOR UPDATE` read of presence with participants and preferences, and
`northstar_mix_presence_expire` removes at most 128 stale items with
`FOR UPDATE SKIP LOCKED`. `northstar_mix_message_lock` and
`northstar_mix_message_tombstone` replace the retraction's locked read and
update; the tombstone repeats the channel's own and administrator retraction
rules. Migration `0220` also replaces `northstar_mix_participant_set_nick` from
`0214`: it takes the `mix-actor:`, then `mix-nick:` advisory lock, then the
channel row, refuses a nickname another address registered on the service, and
in a channel that enforces registered nicknames refuses any nickname other
than the address's own registration. Who may publish information,
configuration, access list and avatar items, which presence item to keep, the
JID map and business intents and the payloads themselves stay in the runtime,
and the actor is the JID the caller passes.

[Migration `0230`](../migrations/0230_mix_delivery_capabilities.sql) moves the
MIX delivery queue behind twelve runtime capabilities: `mix_delivery_events`,
`mix_delivery_recipient_sequences`, `mix_delivery_capacity`,
`mix_delivery_dead_letters` and `mix_cluster_delivery_fences`, on which the
runtime keeps only `SELECT`. `northstar_mix_delivery_event_insert`,
`northstar_mix_delivery_sequences_allocate` and
`northstar_mix_delivery_capacity_reserve` take the producer admission fence,
the same transaction advisory lock the runtime takes first in every producer
transaction and that the `0126` drain and `0128` reconcile retake, before they
write. `northstar_mix_delivery_capacity_reserve` then folds the release
journal, sums the ledger and charges it only while the outbox stays within
100,000 rows and 268,435,456 bytes, so a reservation that skipped the
runtime's fence still waits and counts the other producer's charge.
`northstar_mix_delivery_dead_letter_move` copies a recipient into the dead
letter journal only with its live lease, removes it and keeps the newest
10,000 dead letters. `northstar_mix_delivery_dead_letter_requeue` takes the
fence, locks the dead letter and its event, charges capacity before it writes
anything and requeues the recipient at the tail of its sequence; it answers
`requeued`, `missing`, `conflict` or `capacity`.
`northstar_mix_delivery_events_prune` and
`northstar_mix_delivery_sequences_prune` run only in `READ COMMITTED`, lock
their candidates with `SKIP LOCKED` and delete them in a second statement that
rechecks them with a fresh snapshot. `northstar_mix_cluster_fence_lock`,
`northstar_mix_cluster_fence_consume`,
`northstar_mix_cluster_fence_remove_expired`,
`northstar_mix_cluster_fence_create` and
`northstar_mix_cluster_fence_release` replace the runtime's writes and
`FOR UPDATE` reads of remote-node hand-off fences; creating or consuming a
fence needs the recipient's live lease token. The capacity deltas, the
channel address and the stanza template are still the caller's, and the
recipient count, template size, reason, node id and fence lifetime are also
checked in the runtime, as are the session ownership checks of a transfer.

[Migration `0231`](../migrations/0231_mix_replay_capabilities.sql) moves the
hosted MIX business-intent replay journal (`mix_business_intents`), the
federated MIX IQ result journal (`mix_federated_iq_results`) and the MIX
source retraction facts (`mix_source_retractions`) behind seven runtime
capabilities; the runtime keeps only `SELECT` on the three tables and loses
the `INSERT` it had on `mix_source_retractions`.
`northstar_mix_business_intent_lock` share-locks a live replay commitment for
the transaction. `northstar_mix_business_intent_admit` requires an existing
channel, removes the expired commitment of the same key, inserts the new one
and otherwise returns the live commitment share-locked, so a concurrent
admission of the same key waits for the first and replays it.
`northstar_mix_federated_iq_result_lock` takes the per-key transaction
advisory lock the runtime took before, removes an expired result of the key
and returns the journaled digest and response;
`northstar_mix_federated_iq_result_insert` takes the same lock again, so a
caller that skipped the lookup still waits for the transaction that holds the
key. `northstar_mix_business_intents_prune` and
`northstar_mix_federated_iq_results_prune` remove at most 2,048 expired rows
with `SKIP LOCKED`. `northstar_mix_source_retraction_record` records a fact
only while the transaction holds the exclusive source lock of both the target
and the action (it reads `pg_locks`), keeps the first fact for a target as
the primary one and reports whether the action is bound to this target and
participant. The actor, the request digest, the rendered response, the
semantic MAC and the source locks themselves are still the caller's.

[Migration `0233`](../migrations/0233_mix_pam_membership_capabilities.sql)
moves the hosted MIX PAM membership projection (`mix_pam_memberships`) and its
subscription rows (`mix_pam_subscriptions`) behind ten runtime capabilities;
the runtime keeps only `SELECT` on both tables.
`northstar_mix_pam_membership_lock` locks one membership `FOR UPDATE` and
returns it with its nodes. `northstar_mix_pam_membership_begin_join` and
`northstar_mix_pam_membership_begin_leave` check that the requester is the
account itself, take the account capacity lock of migration `0128` and the
per-membership transaction advisory lock the runtime took before, and only
then lock the row, so a concurrent join or leave of the same channel waits
and then sees the pending state. `northstar_mix_pam_membership_complete` and
`northstar_mix_pam_membership_rollback` act only through the pending or
reconciling `mix_pam_operations` row that carries the request id: a completed
join keeps only requested nodes, and a rollback restores exactly the prior
participant, nick and nodes that row recorded.
`northstar_mix_pam_membership_join_local` binds a hosted-channel membership
to the channel's own participant, only for the account whose username is that
participant's localpart; `northstar_mix_pam_memberships_set_nick` and
`northstar_mix_pam_subscriptions_mirror` copy the participant's committed nick
and nodes. `northstar_mix_pam_memberships_remove_departed` removes only
memberships whose participant has left, and
`northstar_mix_pam_memberships_remove_for_destroy` requires the channel owner,
as `northstar_mix_channel_destroy` does. The operation journal's prior state,
node validation and nick preparation are still the caller's.

[Migration `0234`](../migrations/0234_mix_pam_operation_capabilities.sql)
moves the MIX PAM operation journal (`mix_pam_operations`) behind eleven
runtime capabilities; together with the 0128 insert and prune capabilities,
the runtime keeps only `SELECT` on it. `northstar_mix_pam_operation_replay_lock`
share-locks a client request's row for replay and
`northstar_mix_pam_operation_lock` locks a remote request's row `FOR UPDATE`.
`northstar_mix_pam_operation_finish` makes a pending or reconciling operation
terminal only while no membership is still pending under its request id, so
the membership capability resolves first.
`northstar_mix_pam_operations_lock_expired` locks at most 256 pending
operations past their deadline with `SKIP LOCKED`, and
`northstar_mix_pam_operation_mark_reconciliation` moves only such an
operation. `northstar_mix_pam_results_expire` dead-letters at most 256 expired
results; `northstar_mix_pam_results_claim` leases at most 64 due results, the
oldest of each requester first, for a fixed 90 seconds;
`northstar_mix_pam_result_renew`, `northstar_mix_pam_result_acknowledge` and
`northstar_mix_pam_result_defer` (1 to 300 seconds) act only with the live
lease token; and `northstar_mix_pam_result_retry` counts from the stored
attempt count under `FOR UPDATE` and dead-letters the result at 20 attempts.
The rendered responses and their digests are still the caller's.

[Migration `0214`](../migrations/0214_mix_participant_capabilities.sql) moves
`mix_participant_identities`, `mix_participants`, `mix_subscriptions`,
`mix_participant_preferences` and `mix_registered_nicks` behind nine runtime
capabilities and two private helpers
(`northstar_mix_participant_preference_valid` and
`northstar_mix_subscription_nodes_valid`), and the runtime keeps only `SELECT`
on the five tables. `northstar_mix_participant_join` takes the channel's
advisory lock (`hashtextextended(<channel id>, 0)`) and the channel row
`FOR UPDATE`, the locks the runtime holds, before it counts the participants
against `max_participants`, and repeats under them the address visibility,
required and registered nickname, nickname collision, address or domain ban,
allow list or role and frozen-state checks; a new participant's role comes
from `mix_channel_roles`. `northstar_mix_participant_set_nick` and
`northstar_mix_registered_nick_put` take the runtime's `mix-actor:` and
`mix-nick:` advisory locks and check collisions under them. Preferences must
fit the channel's address visibility, and a subscription change names only
MIX nodes and never one node on both lists. Removing banned participants
needs a stored ban entry and removes only the addresses it matches.
`northstar_mix_participant_lock` and `northstar_mix_participants_lock`
replace the runtime's `FOR UPDATE` reads of participants and preferences.
Migration `0214` also replaces `northstar_mix_channel_configure` from `0211`:
a role grant that finds the new local owner's or administrator's account gone
now fails the transaction with `40001` instead of leaving the channel without
that owner. The participant is the JID the caller passes, so these checks stop
caller mistakes but not a compromised runtime choosing another address.

[Migration `0213`](../migrations/0213_api_idempotency_capabilities.sql) moves
`api_idempotency_records` and `api_idempotency_capacity` behind twelve runtime
capabilities, and the runtime keeps only `SELECT` on both.
`northstar_api_idempotency_admit` takes the capacity row `FOR UPDATE SKIP
LOCKED` and answers `busy` without waiting, purges the scope's and principal's
expired records, locks the scope's records `FOR UPDATE SKIP LOCKED` and
answers `in_progress` for one another transaction holds, and counts and
inserts under the capacity lock it keeps until commit; the limits of 32
started and 128 live records per principal and 100000 records in the cluster
are fixed in the function. Lease recovery, replay re-keying, renewal, the
anti-abuse marker, yield, abandon, session and actor binding, completion and
bounded cleanup each have their own capability, and every write after
admission checks the lease token. The keyed hashes, the encryption of
replays, the constant-time comparison of the stored fingerprint, method,
route, principal kind and actor, the invitation and login replay checks and
the password-change replay lookup stay in the runtime. The command
capabilities of `0153`, `0154` and `0156` keep their own admission.

[Migration `0228`](../migrations/0228_pubsub_subscription_capabilities.sql) moves
`pubsub_affiliations`, `pubsub_subscriptions` and `pubsub_digest_queue` behind
eighteen capabilities, and the runtime keeps only `SELECT` on the three
tables. `northstar_pubsub_digest_within_limits` is a private helper; the other
seventeen are granted to the runtime. Subscribing takes the node row
`FOR UPDATE`, checks the access model, the affiliation and the requested
options, then takes the subscribe lock on the requester's bare JID
(`hashtextextended(<bare JID>, 2)`) and counts every live subscription of that
account against the limit. The runtime used to key this lock on the full JID,
so two resources could pass the limit together; both now key it on the bare
JID. A subscriber subscribes, reconfigures and unsubscribes only its own JID.
Affiliation changes, owner subscription changes, approving or denying a
pending subscription and narrowing a node to its whitelist require an owner
and take the node row `FOR UPDATE`, which also serializes the last-owner rule
and the node's limit of 10,000 subscriptions. Since `0262` an owner adds only
the owner's own JIDs. Making an entity an outcast or
publish-only, or removing a whitelist member, deletes its subscriptions and
queued digests. All three digest enqueue paths take the recipient lock
(`hashtextextended(<subscriber JID>, 3)`) before checking the limits of
10,000 rows and 64 MiB per subscriber and 1,000 rows and 16 MiB per subscriber
and node. Release and acknowledgement act only on claimed digests. Releasing
a deleted account's subscriptions and affiliations requires the deletion
precondition or a valid administrator claim, and locks the account's nodes
before it deletes the ones left without an owner. The per-account
subscription limit, the server's own domain and the recipient and content of
a digest snapshot are passed by the caller, so the runtime still chooses
them.

The header of migration 0228 says that every subscription write keeps the
node's 10,000-subscription limit; that is not accurate for 0228 itself, where
only `northstar_pubsub_subscriptions_owner_set` checks it.
[Migration `0235`](../migrations/0235_pubsub_node_subscription_limit.sql)
replaces `northstar_pubsub_subscribe` without changing its identity or grant
and re-pins it. Under the node row lock it already holds `FOR UPDATE`, it
counts the node's live subscriptions as owner_set does (expired leases do not
count, and a subscriber that already holds a live subscription is not counted
again) and returns `FALSE` without writing when a new subscription would be
the 10,001st. It adds no lock; the order stays node `FOR UPDATE`, subscribe
advisory lock, subscription row lock. The runtime makes the same count under
the same node lock first and answers a full node with its limit outcome.

[Migration `0215`](../migrations/0215_pubsub_node_capabilities.sql) moves `pubsub_nodes`,
`pubsub_items`, `pubsub_collection_members` and `pubsub_node_redirects` behind
fifteen capabilities, and the runtime keeps only `SELECT` on the four tables.
`northstar_pubsub_account_deletion_authorized` is a private helper; the other
fourteen are granted to the runtime. Creating a node takes the creator's
node-quota lock (`hashtextextended(<creator>, 0)`), refuses a taken name or a
full quota and adds the creator as owner. Publishing takes the creator's
storage-quota lock (`hashtextextended(<creator>, 1)`), the collection-graph
lock and the node row, checks the publish model, the payload size and the
storage quota, and trims the node to `max_items`. Associating a child requires
an owner of the child and the collection's association policy, and the edge
trigger enforces `children_max`, cycles and depth under the graph lock.
Configuring, purging, deleting and retracting require an owner (retracting
another publisher's item) or the publish authority (one's own item). Releasing
a deleted account's nodes requires the deletion precondition or a valid
administrator claim. The node and storage quotas are passed by the caller, so
the runtime still chooses them.

[Migration `0216`](../migrations/0216_api_operation_capabilities.sql) moves
`api_operation_journal`, `api_operation_kinds` and `api_operation_targets`
behind twenty-seven runtime capabilities, and the runtime keeps only `SELECT`
on the three. `northstar_api_operation_enqueue` inserts an operation only for a
started idempotency reservation whose lease token, request id and actor match,
with the authorization policy the kind registry gives. `northstar_api_operation_claim`
and `northstar_api_operation_target_claim` pick one due row `FOR UPDATE SKIP
LOCKED` and choose the lease token in the database, so a claim has one winner
and never waits on a row another worker holds; lease windows are bounded to
5..300 seconds. Renewal, the point of no return, success, failure, retry,
cancellation and their target counterparts check the worker and the lease token
on the row they lock. `northstar_api_operations_expire_exhausted` and
`northstar_api_operations_reject_revoked` select `FOR UPDATE SKIP LOCKED` and
re-check each row under its lock, and revocation re-reads the actor `FOR
SHARE`. `northstar_api_operation_reconcile` and
`northstar_api_operation_target_reconcile` lock the operation `FOR UPDATE`,
require an enabled administrator reconciler `FOR SHARE`, and resolve an
indeterminate operation once. The payload schema of each kind, the target
identity keys, the credential scan of payloads and results, the evidence note
checks, the retry backoff (the capability only requires the retry time to fall
before the deadline), the batch sizes and the audit rows stay in the runtime.
The RFC 7622 identity migration keeps its `ACCESS EXCLUSIVE` lock on
`api_operation_journal` on the migrator pool, counted exactly in
`scripts/check-runtime-row-locks.py`.

[Migration `0227`](../migrations/0227_admin_runtime_setting_capabilities.sql)
moves `admin_runtime_settings` behind two runtime capabilities, and the runtime
keeps only `SELECT` on it. `northstar_admin_runtime_settings_initialize` seeds
`island_mode` and `registration_closed` at startup; it inserts only missing
rows and can only change an existing row by closing registration when the
deployment requires registration to stay closed, so it needs no administrator.
`northstar_admin_runtime_setting_set` accepts only those two keys and the
`rest` source, takes a per-setting advisory lock, re-reads the actor `FOR
SHARE` and requires an enabled administrator whose authority generation still
matches, then updates the setting and writes the `admin.runtime_setting.set`
audit row in the same call; otherwise it returns `FALSE` and changes nothing.
As with 0201 and 0202, the actor is passed by the caller, so the check stops a
caller mistake but not a compromised runtime that can read an administrator's
id and generation. Migration `0237` binds it to the administrator's own API
session bearer as well.

[Migration `0229`](../migrations/0229_cluster_authority_capabilities.sql)
moves `cluster_key_deployments`, `cluster_key_deployment_history`,
`cluster_node_instances` and `cluster_node_instance_history` behind six
runtime capabilities, and the runtime keeps only `SELECT` on the four tables.
`northstar_cluster_key_deployment_reconcile` and
`northstar_cluster_node_instance_claim` take the cluster key authority advisory
lock (direct commits hold it shared), then the key row `FOR UPDATE`, and the
claim then the instance row `FOR UPDATE`, as the runtime did. Reconciliation
enforces the key generation rules in the database: an unknown node is
bootstrapped, the recorded epoch may only stage a next key, activate it by
advancing the epoch by exactly one with the old current key kept as previous,
or retire the previous key once the current key owns a live instance and the
20 second rotation grace has passed; a peer allowlist may only bootstrap or
prepare, and otherwise only accepts a generation one step ahead or behind.
Claims take a 90 to 3600 second lease by the database clock, keep the epoch for
the same process, advance it only over an expired lease, never take over a live
lease of another process, and append the `claim` history row in the same call;
`northstar_cluster_node_instance_heartbeat` renews only the exact live lease,
and `northstar_cluster_node_instance_release` expires it and appends the
`release` row. The history tables stay append-only: the runtime cannot
`UPDATE` or `DELETE` them, and the 0088 guards reject both for every role.
`northstar_cluster_key_authority_lock` and
`northstar_cluster_node_instance_lock` replace the direct-commit fence (`FOR
SHARE`) and the recovery barrier (`FOR UPDATE`) and lock exactly the rows the
runtime locked. Key IDs and fingerprints still come from the deployment
configuration the runtime passes, and the process UUID is chosen by the caller.

[Migration `0232`](../migrations/0232_deployment_capacity_capabilities.sql)
moves `deployment_capacity_limits`, `deployment_capacity_shards`,
`deployment_capacity_allocations` and `deployment_account_capacity` behind one
runtime capability, and the runtime keeps only `SELECT` on the four tables.
`northstar_deployment_capacity_reconcile` runs the whole startup
reconciliation: it takes the startup advisory lock and the 0114 reconcile table
lock (`SHARE ROW EXCLUSIVE` on `users`, `muc_rooms`, `sm_resume_sessions`,
`deployment_session_leases` and the four ledgers) before it reads or counts
anything, so every usage count and per-account maximum is checked under the
same lock that blocks the runtime's creates and deletes. It deletes the
expired live leases that are not held for resume, locks the limits row `FOR
UPDATE` and enforces the epoch rules (bootstrap adopts epoch 1, an epoch never
moves backwards, the same epoch must carry the same limits, and a change
advances it by exactly one), refuses a limit below authoritative usage or a
shard budget that cannot hold the persisted usage, removes orphan allocations,
backfills missing ones without re-hashing existing placement, and rebuilds the
shard budgets and per-account counters. Shards and owners charged by a protected
SM binding are only adjusted by exact known removals. A refusal rolls back
every write the call made and returns the reason; a peer that finds the
committed epoch and consistent ledgers writes nothing beyond its expired-lease
cleanup. The 0090 triggers and the 0114 session capabilities, which already run
as the table owner, keep charging and releasing capacity for ordinary creates
and deletes. The requested epoch and limits still come from the runtime
configuration.

[Migration `0217`](../migrations/0217_blocklist_capabilities.sql) moves the
XEP-0191 tables `blocked_jids`, `blocklist_revisions` and
`blocklist_change_log` behind four runtime capabilities, and the runtime keeps
only `SELECT` on the three tables. `northstar_blocklist_block`,
`northstar_blocklist_unblock` and `northstar_blocklist_unblock_all` each take
the runtime's two blocklist locks in the runtime's order (the owner's `users`
row `FOR UPDATE`, refused for a disabled account, then the block policy
advisory lock on the owner id), change the list, and when the list changed
advance the owner's revision by one, journal exactly the changed patterns with
their action and trim the journal to its last 10,000 revisions, all in the same
call; a call that changes nothing journals nothing. A block counts the stored
patterns and the new ones under those locks and refuses, changing nothing, when
the list would pass 1,024 patterns, so a block that skipped the runtime's own
locks still waits for a concurrent one and counts it.
`northstar_blocked_jids_lock` replaces the runtime's `FOR SHARE` reads. The
journal writer and the owner lock are `private` helpers, and the XEP-0227 import
stores blocked patterns through the `private`
`northstar_pie_import_blocked_jid`. The runtime still decides whether a
stanza or a presence is blocked, the privacy and presence effects of a change
and the order it pushes them in, and it passes the patterns, which the
capabilities only check for length.

[Migration `0219`](../migrations/0219_privacy_capabilities.sql) moves the XEP-0016
tables `privacy_lists`, `privacy_list_items`, `privacy_default_lists` and
`privacy_active_sessions` behind twelve runtime capabilities, and the runtime
keeps only `SELECT` on the four tables. `northstar_privacy_list_replace`
checks the items (1 to 256, unique orders in range, valid actions and match
types), takes the owner's `users` row `FOR UPDATE`, the lock the runtime list
commands take, and refuses a 65th list under it, so a replacement that skipped
the runtime's lock still waits for a concurrent one and counts its list.
`northstar_privacy_list_remove` takes the same lock, drops the owner's expired
active selections and refuses a list that is the default, a live active
selection or a suspended stream management session's selection; the default
list is set and cleared under the same lock.
`northstar_privacy_active_session_select` takes the owner's row `FOR SHARE`,
as stream management finalization does, and selects an existing list for 24
hours; `northstar_privacy_active_sessions_renew` extends only selections that
have not expired, so an expired selection is never brought back, and
`northstar_privacy_active_sessions_reap` deletes expired ones. Four lock
capabilities replace the runtime's `FOR SHARE` reads in privacy decisions,
PubSub and vCard notification admission and offline replay. The RFC 7622
identity migration connects with the migration role, which owns the tables, and
keeps its own lock and rewrite of `privacy_list_items`; the row-lock gate lists
that one migrator-only module exactly. The runtime still parses and evaluates
the lists and decides which resources a default change or removal conflicts
with.

[Migration `0221`](../migrations/0221_profile_storage_capabilities.sql) moves the XEP-0054
`vcards` table and the XEP-0049 `private_xml` table behind three runtime
capabilities, and the runtime keeps only `SELECT` on both.
`northstar_private_xml_store` checks the batch (1 to 65,536 distinct elements,
names up to 255 bytes, namespaces up to 1,024 bytes and never
`jabber:iq:private`), takes the owner's `users` row `FOR UPDATE`, the
account-wide lock the runtime already takes for the same budget, sums the
stored bytes under it and writes the whole batch or nothing; the budget the
runtime passes may not exceed 8 MiB, so a store that skipped the runtime's
lock still waits for a concurrent one and counts its bytes.
`northstar_vcard_store` takes the owner's row `FOR SHARE`, as the authorized
profile mutation does, needs an enabled account and stores only a missing or
40-digit lowercase hex avatar hash; `northstar_vcard_lock` replaces the
runtime's `FOR UPDATE` read of the stored vCard. The XEP-0227 import connects
with the migration role, which owns the tables, and keeps its two inserts; the
row-lock gate lists them exactly for that migrator-only module. The runtime
still validates the XML, renders the vCard and its avatar projection, and
orders the PEP avatar publication around the vCard write.

[Migration `0225`](../migrations/0225_pubsub_outbox_capabilities.sql) moves the XEP-0060 and
XEP-0163 event outbox, its ordering streams, its capacity counters and its
dead letters behind nine runtime capabilities, and the runtime keeps only
`SELECT` on the five tables. `northstar_pubsub_outbox_enqueue` checks the
delivery's structured identity (source and delivery kind, the PEP subject and
its accounts, the coalescing rules and the size limits of migration `0085`)
before it writes, draws the stream sequence or accepts a reused one only for
an earlier delivery of the same event, derives the capacity shard from the
delivery id, and counts the shard (10,000 rows, 64 MiB) and the target
domain (781 rows per shard) under the capacity rows `FOR UPDATE`, the rows and
the order the `0085` trigger already locks; a full shard or domain returns
`FALSE`, and since `0262` a publisher's full share does too. `northstar_pubsub_outbox_claim` takes due stream heads `FOR UPDATE
SKIP LOCKED`, checks their lease on the locked row (since `0265`) and draws the lease token in the database; acknowledge, renew,
retry and dead-letter match that token, renewal also needs an unexpired lease
and delivery, and a dead letter records only `expired`, `attempt-limit` or
`payload-integrity`. Expiry, dead-letter purge and idle stream cleanup take a
batch of 1 to 10,000. The runtime still builds the audience snapshot and the
payload, decides the retry delay and the attempt limit, and checks the payload
binding before routing.

[Migration `0226`](../migrations/0226_s2s_outbox_capabilities.sql) moves the durable S2S and
component outbox and its enqueue generation row behind eight runtime
capabilities, and the runtime keeps only `SELECT` on `s2s_outbox` and
`s2s_outbox_enqueue_generation`. `northstar_s2s_outbox_enqueue` takes the
outbox advisory lock and then the generation row `FOR NO KEY UPDATE`, the
locks and order the runtime statement took, reads the folded usage of
migration `0193` and counts the live rows exactly only when that usage reaches
a limit; a full outbox or domain returns `FALSE` with `global` or `domain`,
and only an admitted row advances the generation. The database derives the
admission key from the row id. `northstar_s2s_outbox_claim` keeps the
per-domain FIFO (an earlier row blocks while it is unexpired or still
leased), takes due rows `FOR UPDATE SKIP LOCKED` and draws the lease token;
complete, renew and retry match that token, and renewal also needs a live
lease and an unexpired row. Expiry removes only rows without a live lease and
returns them for the router bounce; the lease owner of an expired row removes
it with its token. The route-recovery wake moves only the observed, unleased
FIFO head, and a MIX-PAM terminal response withdraws only the request of an
operation that is still pending or in reconciliation. The runtime still
canonicalizes the target domain and the bounce address, stamps the XEP-0359
identity, sets the byte budget of one domain, and decides the retry delay and
when a row has used its attempts. The RFC 7622 identity migration keeps its
table lock and rewrite of `s2s_outbox` on the migrator pool.

The administrator checks of migrations `0201`, `0202`, `0209` and `0210` compared only the
actor the caller passes. Runtime can read administrator ids from `users`, so the checks
stopped caller mistakes but not a compromised runtime.

[Migration `0236`](../migrations/0236_admin_session_bearer_binding.sql) binds the ten of
them that a REST request reaches to the caller's own API session bearer:
`northstar_legal_hold_create`, `northstar_release_legal_hold`,
`northstar_lock_legal_hold_export`, `northstar_governance_export_lease_lock`,
`northstar_audit_export_lease_open`, `northstar_legal_hold_export_lease_open`,
`northstar_governance_export_lease_complete`, `northstar_offline_messages_clear`,
`northstar_muc_retention_policy_apply` and `northstar_user_retention_policy_apply`
drop their actor-only signatures and take the bearer as a trailing `text` argument.
The private helper `northstar_api_session_bind_actor(uuid,text,bool)` accepts only
64 ASCII letters and digits, hashes the bearer with SHA-256 (the `BearerDigest` of
migration `0174`), locks the actor's `users` row `FOR KEY SHARE` while it is enabled
(and an administrator, except for the two retention policies, which an account or a
room owner may change), then locks the matching `api_sessions` row `FOR SHARE` while
it belongs to the actor and has not expired. Both locks last until commit, so a
logout, password change, session revocation, disable or demotion either commits
first and the call is refused, or waits for the caller's transaction. The runtime
can read `api_sessions.token_hash` but never the bearer itself, and the digest is
not accepted as a bearer. The runtime already holds the same users -> api_sessions
locks from authorizing the request, so the helper adds no new lock order.

[Migration `0237`](../migrations/0237_admin_session_bearer_binding_rest.sql) binds the
rest of the REST administrator API the same way.
`northstar_invitation_create` and `northstar_invitation_revoke` (`0177`),
`northstar_abuse_moderation_update` (`0208`), `northstar_admin_runtime_setting_set`
(`0227`), and `northstar_api_operation_reconcile` and
`northstar_api_operation_target_reconcile` (`0216`) take the bearer as a trailing
`text` argument and call the `0236` helper; a refusal answers as an unauthorized actor
did before (`FALSE`, `NULL`, no row or `not_found`). `northstar_user_set_status_api`,
`northstar_user_revoke_compromised_credentials_api` and
`northstar_upload_retry_dead_letter` compared the bearer's SHA-256 digest, which the
runtime can read from `api_sessions`; they now take the bearer in the digest's place,
refuse one that is not 64 ASCII letters and digits, and hash it themselves. Their
existing users -> api_sessions row locks are unchanged. The canonical manifest now lists
the five administrator `SHARE` barriers (`northstar_personal_archive_lock_table_share`,
`northstar_offline_messages_lock_table_share`, `northstar_audit_log_lock_table_share`,
`northstar_muc_archive_lock_table_share`,
`northstar_abuse_report_evidence_lock_table_share`) as `private`: only other
capabilities call them, and exact grant reconciliation removes the runtime's
`EXECUTE`, so the runtime can no longer take a table-wide `SHARE` lock with an
administrator's id.

[Migration `0238`](../migrations/0238_owner_session_bearer_binding.sql) does the same for
the account owner's own REST operations, which compared the bearer's digest:
`northstar_user_change_password_api` and `northstar_user_consume_recovery_generation`
(baseline), `northstar_passkey_challenge`, `northstar_passkey_register` and
`northstar_passkey_remove` (`0145`), `northstar_api_session_hold` (`0174`), which every
owner and administrator mutation takes at its commit point, and
`northstar_omemo_recovery_prepare`, `northstar_omemo_recovery_seal`,
`northstar_omemo_recovery_consume` and `northstar_omemo_recovery_revoke` (`0178`). Each
takes the bearer in the digest's place, refuses one that is not 64 ASCII letters and
digits with its existing refusal (`FALSE` or `NULL`), and hashes it in the database;
the bodies, row locks and lock order are otherwise unchanged. A passkey login
challenge still takes no bearer, and a registration challenge still stores the digest
that `northstar_passkey_consume` compares, which only the registration that follows,
itself bearer-bound, can use. `northstar_api_session_logout` keeps the digest: it only
ends a session, and the runtime can already end every session of an account with
`northstar_api_session_revoke_account`. After `0238` every REST capability needs a
live bearer of the acting account. That does **not** stop a compromised runtime from
acting as an account, because the runtime can still issue that account a bearer
itself; see "Credentials the runtime can still issue" below.

The bearers now reach PostgreSQL as statement parameters. PostgreSQL does not log
parameters by default, but statement logging (`log_min_duration_statement`,
`log_min_duration_sample`, `log_statement`, or `auto_explain`) writes bound
parameters in full while `log_parameter_max_length` is `-1`, its default, and
`log_parameter_max_length_on_error` writes them for failed statements when it is
raised. The runtime role must therefore run with `log_parameter_max_length=0` and
`log_parameter_max_length_on_error=0`, or with statement logging off.
`scripts/reconcile-database-roles.sh` and `deploy/postgres-init/010-northstar-roles.sh`
set both on the runtime role right after `RESET ALL`. Only a superuser may set
`log_parameter_max_length`; a control role that cannot leaves the runtime role without
settings and prints a `WARNING` instead of failing the deployment, and the operator
then keeps statement logging off or has a superuser set both. Role attestation and
both role audits accept the runtime role with exactly these two settings or none, and
any setting on another workload role still fails them. The runtime role cannot raise
`log_parameter_max_length` itself. `auto_explain.log_parameter_max_length` is separate
and also defaults to `-1`; see [production operations](PRODUCTION_OPERATIONS.md).

What is still bound only to a caller-supplied actor or a readable digest after `0238`:

- The three REST administrator commands (TLS reload, panic disconnect and the
  registration switch, migrations `0153`, `0154` and `0156`) compare the bearer's
  digest in their admit, rekey and commit steps, but they belong to the `command`
  workload, which the runtime cannot execute.
- Entry points without a bearer are left as they are. The XEP-0133 runtime
  capabilities are already bound to the command session's claim token, but the
  command's actor JID comes from the stream. C2S operations (MUC owner and
  configuration in `0202`, bound to stream credentials by migration `0243`, below;
  MIX roles and participants in `0211`, `0214` and `0220`, bound by migration
  `0245`, below; PEP in `0206` and PubSub owners in `0215` and `0228`, bound by
  migration `0244`, below) identify the actor the stream authenticated, which the
  database cannot check. Abuse report and appeal creation in `0208` were listed here
  too, but they are reached only from REST; migration `0246`, below, binds them to the
  reporter's bearer.
  Internal workers (API operation claims, point of no return, authorization
  revocation and `northstar_muc_destroy_intent_record`) trust the actor recorded in
  the operation journal, which the caller supplied when it enqueued the operation
  (closed by migration `0241`, below).
  The follow-up is to give the stream a database-issued session credential (for
  example its live session lease token) and bind C2S and XEP-0133 actors to it the
  way `0236` binds REST actors, and to have a bearer-bound enqueue capability record
  the journal actor so that worker capabilities read it only from the journal row.

### Credentials the runtime can still issue

This section records the state after `0238`; migration `0239`, described at its end,
closes these paths.

The threat model of this boundary is a runtime login that can run arbitrary SQL,
without the process's own secrets. Under that model the runtime can still issue or
replace authentication material without any proof the database can check:

- `northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid)` (`0174`) stores
  whatever 32-byte token digest the caller chooses. The digest is a plain SHA-256 of
  the bearer, so the caller picks a bearer, hashes it and gets a working REST session
  for any enabled account; the account id and its `auth_generation` are readable from
  `users`. The call writes a `user.session.login` audit row, which looks like an
  ordinary login, and when the account already has 32 sessions it deletes the oldest.
- `northstar_fast_issue(uuid,uuid,uuid,text,bytea,bytea,int8,int4,int4,timestamptz,timestamptz)`
  (`0173`) stores whatever derivation nonce and token digest the caller chooses for any
  enabled account and device, and writes no audit row. A FAST token the server will
  accept is an HMAC of the nonce under the deployment's FAST master key, which is a
  process secret rather than a database value, so SQL alone gives rows that fail the
  integrity check at login. SQL alone can still replace a device's `new` slot and so
  drop the token a client was just given; with the master key it mints usable tokens.
- `northstar_user_change_password_stream(uuid,int8,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)`
  (`0108`) takes only the account id and its current generation and replaces the
  Argon2 hash and both SCRAM verifiers of any enabled account with values the caller
  computed from a password it chose. It advances the generation, revokes the
  account's FAST tokens, API sessions and resumable streams, and writes a
  `user.password.change` audit row with source `xmpp`. The attacker then owns the
  account and the owner is locked out.
- `northstar_user_apply_login(uuid,text,int8,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)`
  (`0108`) also replaces both SCRAM verifiers. It needs the current Argon2 hash and
  generation, which the runtime can read, keeps the Argon2 hash, does not advance the
  generation, revokes nothing and writes no audit row. Afterwards SCRAM logins accept
  the caller's password while PLAIN logins still accept the owner's.

Once the runtime holds a bearer it issued, every REST capability, including
`northstar_user_change_password_api`, passkey registration, OMEMO recovery and the
administrator capabilities of an administrator account, accepts it.

What `0236`–`0238` do guarantee:

- A REST capability runs only with a bearer whose SHA-256 digest matches an unexpired
  `api_sessions` row of the acting account, and only while that account is enabled
  (and an administrator where required). A runtime that only knows an account id, or
  only the digest it can read from `api_sessions`, is refused.
- The actor row and the session row stay locked until commit, so a concurrent logout,
  password change, session revocation, disable or demotion either wins or waits.
- To act as an account the runtime must first create a session for it, which leaves
  an `api_sessions` row and a `user.session.login` audit row, and may push out the
  account's oldest session. The binding therefore makes impersonation one audited
  step longer; it does not prevent it.

A credential issued to a stream by the runtime would have the same weakness. Closing
this needs the issuing capabilities above to move to a login the runtime cannot use,
the way XEP-0133 session issuance lives in `northstar_commands`, or to require a proof
the database verifies.

[Migration `0239`](../migrations/0239_auth_issuance_grants.sql) closes the four paths
above for a runtime login that runs SQL without the process's secrets:

- The new `northstar_auth` login (`LOGIN NOINHERIT`, connection limit 16, no relation
  privilege) is the only role that executes the `auth` partition of the canonical
  manifest: `northstar_auth_grant_issue(text,uuid,int8,bytea)` and
  `northstar_user_change_password_stream`, which leaves the runtime (`0256` calls it for a
  live stream of the account). The server opens it as a separate pool of at most four
  connections from `AUTH_DATABASE_URL_FILE` (secret `auth_database_url`) and attests it
  at startup like the command pool.
- `northstar_auth_grant_issue` stores a one-time grant bound to a purpose
  (`api_session`, `fast_token` or `scram_upgrade`), an enabled account, its current
  `auth_generation` and the SHA-256 digest of the exact material, valid for 60
  seconds, at most 64 live per account. `northstar_api_session_create`,
  `northstar_fast_issue` and `northstar_user_apply_login` gain a trailing grant id and
  delete a matching grant (`northstar_auth_grant_consume`, private) before they write;
  with no grant, a forged one, one for other material, another account, another
  generation or another purpose, or one already used, they write nothing. A SCRAM
  upgrade without a grant raises `28000`. The old signatures are dropped.
- The runtime has no privilege on `auth_issuance_grants`. Issuance reads `users`
  without a row lock and the table has no foreign key, so a runtime transaction that
  holds the account row `FOR UPDATE` never waits for the auth pool, or the auth pool
  for it; expired grants are deleted with `SKIP LOCKED`.

What this does not cover: the server process holds both URLs, so an attacker with the
process's secrets (the auth URL, or the FAST master key) can still issue material, the
same limit `northstar_commands` has. Passkey registration, OMEMO recovery and login
epochs stay with the runtime for the reasons in the design document; registration and
invitation redemption move behind a grant and the database's policy in migration `0242`. The database does not yet verify a SCRAM proof itself.

[Migration `0240`](../migrations/0240_stream_credentials.sql) adds stream credentials
and binds XEP-0133 to them:

- After resource binding or an XEP-0198 resume the server generates a random 64-character
  credential, and the auth pool records its SHA-256 digest with
  `northstar_stream_credential_issue(uuid,uuid,text,int8,bytea)` (`auth` partition) in
  `stream_credentials`, keyed by the stream's `deployment_session_leases` row
  (`ON DELETE CASCADE`) and recording its connection, full JID, account and generation.
  Issuance needs a live lease of exactly that connection, account and full JID. A
  replacement binding whose lease has not moved to the new connection yet gets its
  credential on first use instead. The credential stays in the connection's memory.
- A credential is live only while its lease exists and has not expired, still names the
  recorded connection and full JID, and the account is enabled at the recorded
  generation. It therefore ends when the lease expires or is released, when XEP-0198
  moves the lease to another connection, when the stream disconnects (the session
  cleanup calls the runtime's `northstar_stream_credential_revoke(uuid)`, which can
  only delete), and when a password change, disable or credential revocation advances
  or disables the account.
- `northstar_admin_command_create_session` takes the credential as a tenth argument and
  creates a command session only when the private
  `northstar_stream_credential_bind_actor` proves a live credential of the actor for
  the owner full JID; the session records the lease and the digest. The old signature
  is dropped.
- `northstar_admin_command_lock_claim`, which every runtime XEP-0133 capability and
  every other capability that takes an administrator claim calls, becomes a private
  definer and refuses a claim whose session's credential is no longer live. It
  share-locks the lease and credential rows, so a disconnect or lease release waits for
  a running command, and a command that starts after it finds no stream.

The C2S operations other than XEP-0133 and the background workers still take their actor
from the caller; the design document describes their follow-up.
Chapter 10 of the design document inventories the API operation journal and account
registration: the journal's enqueue and cancel capabilities are the only ones that take
a caller-supplied actor (the worker capabilities already read the actor from the row),
and registration takes the invitation requirement, the hourly limit and the invitation
digest from the caller. It plans a bearer-bound enqueue and cancel, a
`registration_policy` row that only the `northstar_auth` login sets, and a one-time
`registration` grant that binds the username, the account id and the verifiers.

[Migration `0241`](../migrations/0241_api_operation_actor_binding.sql) binds the API
operation journal's actor:

- `northstar_api_operation_enqueue` loses its generation argument and takes the
  administrator's bearer last. It proves the actor through the private
  `northstar_api_session_bind_actor` (an enabled administrator locked `FOR KEY SHARE`
  and its live session for that bearer locked `FOR SHARE` until commit), still requires
  the started idempotency reservation to belong to that actor, and writes the
  generation it reads from `users` into `actor_auth_generation`. Runtime reads every
  administrator's id, generation and session digest, but not a bearer, so it can no
  longer write a journal row in an administrator's name.
- `northstar_api_operation_cancel_pending` and `northstar_api_operation_cancel_request`
  take the canceling actor and its bearer in place of the caller-chosen
  `cancel_requested_by`, prove an enabled administrator the same way before locking the
  operation, and record the proven actor. Before, any caller could cancel any cancelable
  operation under any name.
- The worker capabilities keep their signatures: claim, lease renewal, the point of no
  return, success, failure, retry, cancel acknowledgement, authorization revocation,
  expiry and `northstar_muc_destroy_intent_record` read the actor and generation from
  the row, which only a proven enqueue (or the `command` partition's TLS reload and
  panic disconnect, migrations `0153` and `0154`) can write. The old signatures are
  dropped.

What this does not cover: operations enqueued before the migration keep the actor they
were given until their deadline (24 hours from the REST path); the targets a worker adds
with `northstar_api_operation_target_enqueue` and each kind's payload are still computed
by the runtime, so a compromised runtime can add targets to a proven operation. No
actorless (system) enqueue exists; chapter 10 of the design document says how one would
be represented.

[Migration `0242`](../migrations/0242_registration_authority.sql) takes the registration
decision away from the runtime login:

- `registration_policy` holds one row with the invitation requirement and the hourly
  public registration limit. The migration seeds it fail-closed (invitation required, 20
  an hour). Only `northstar_registration_policy_apply(bool,int4)` (`auth` partition)
  changes it; every node applies its configuration through the auth pool at startup, and
  each change writes a `registration.policy.apply` audit row. The runtime keeps `SELECT`
  for its early checks; the auth login has no table privilege.
- `auth_issuance_grants.purpose` gains `registration`.
  `northstar_auth_registration_grant_issue(uuid,text,bytea)` (`auth` partition) grants one
  registration of a new account id and username for the SHA-256 of the username, the
  password hash and the SCRAM verifiers (the private
  `northstar_registration_material_digest`, which Rust's `registration_digest`
  reproduces). It refuses a taken id or username and a closed registration with plain
  reads, as `0239` does, and keeps at most 256 live registration grants.
- `northstar_user_register` drops its `invitation_required` and
  `registration_rate_per_hour` arguments, takes the invitation itself instead of its
  digest (the runtime can read every `invitation_tokens.token_hash`) and hashes it, reads
  the policy row `FOR SHARE` after `registration_closed`, and consumes a matching grant
  (account id, generation 0, digest) after the closed, limit, invitation and username
  checks and before it takes account capacity; otherwise it returns `grant_rejected`. The
  old signature is dropped.

What this does not cover: a node's configuration still decides the policy it applies at
startup, so an attacker with the auth URL can change it, the same limit as `0239`; the
HTTP early checks still use the node's configuration and only decide whether to refuse
before the transaction. The bootstrap administrator is unchanged.

[Migration `0243`](../migrations/0243_muc_actor_stream_binding.sql) binds C2S MUC actors
to stream credentials, the first C2S slice of chapter 11 of the design document:

- `deployment_xmpp_domain` holds the hosted XMPP domain. `migrate` writes `XMPP_DOMAIN`
  there every time it runs (`record_hosted_domain` in `migrate_for_domain`); the runtime
  only reads it. Until a domain is recorded every MUC authorization fails closed.
- `northstar_muc_actor_authorize(uuid,text,text)` (`runtime` partition) proves the actor
  of one room for the rest of the transaction. A hosted full JID needs a live stream
  credential for exactly that JID, read through the private
  `northstar_stream_credential_actor` (lease, credential and account locked
  `FOR KEY SHARE`, then the room); a JID of another domain is recorded as a remote actor
  and must not carry a credential (S2S and component proofs are a later slice). The
  proof lives in `muc_transaction_authorities`, which a deferred constraint trigger
  empties at commit; the runtime has no privilege on it.
- The MUC mutators of `0202`–`0204` keep their signatures and refuse unless the
  transaction holds an authority that meets the XEP-0045 minimum for the change, judged
  from the recorded actor's durable affiliation (snapshotted at the first check, so an
  owner that demotes itself in a batch can finish it) and live occupancy: affiliation
  set, remove and nick changes, configuration, subject, destroy, retraction by a
  moderator, role changes and the journal's permission-changing operations. Refusals
  raise `42501`, so a batch never commits half its changes; the lock helpers return no
  row instead. A local room creator and a local join must be the proven stream itself.
- The lock helpers that already check a lifecycle predicate in the database (an expired
  initial configuration, an empty temporary room, an owner's configuration lock) record a
  system authority, and an administrator's locked destroy intent records an
  administrator authority; journal operations recorded as `system` or `admin_control`
  need one of these.
- `northstar_stream_credential_bind_actor` and `northstar_admin_command_lock_claim`
  (`0240`) now lock the lease and credential `FOR KEY SHARE`, so a lease renewal no longer
  waits for a running command; release, an XEP-0198 transfer, revocation and reissue
  still do.

Every C2S MUC change runs on the node that holds the stream, so the credential never
leaves that node and no cluster message carries it; `MucActorCredential` has no
`Serialize` and prints as `MucActorCredential(..)`.

What this does not cover: a remote actor is still the one the S2S layer reports, though
only for a domain that is not hosted and only with that remote JID's own affiliation and
role; PubSub, PEP, MIX and abuse report creation still trust the caller's actor (later
slices of chapter 11; PEP and PubSub are bound by `0244`, below).

[Migration `0244`](../migrations/0244_pubsub_pep_actor_stream_binding.sql) binds C2S PEP
and PubSub actors to stream credentials, the second C2S slice of chapter 11:

- The 24 PEP (`0206`, `0207`) and PubSub (`0215`, `0228`, `0235`) capabilities that change
  a node, its items, its affiliations or its subscriptions on a user's behalf drop their
  old signatures and take the actor's stream credential as a last `text` argument. Their
  bodies are otherwise unchanged; the old signatures no longer exist.
- A PEP owner change (create, configure, delete, publish, replace, purge, retract) needs
  the credential of a live stream of the owner's account (`northstar_pep_owner_require`).
  Delete, purge and retract did not check the owner at all before.
- A PEP subscription of a local subscriber needs that subscriber's own credential, for
  the same account and bare JID (`northstar_pep_subscriber_require`), so the old binding
  by localpart alone is no longer enough; a subscription without a local account must
  name a JID of another domain and carry no credential. Binding an older unbound row
  follows the same rule. Removing a subscription needs the owner's or the subscriber's
  credential, or a remote subscriber without one
  (`northstar_pep_subscription_actor_require`).
- A PubSub actor JID of the hosted domain (`deployment_xmpp_domain`, `0243`) needs a live
  stream credential of that bare JID (`northstar_stream_jid_require`); an actor of
  another domain must carry none. Until a domain is recorded every PubSub change fails
  closed.
- Refusals raise `42501`, so a batch never commits half its changes. The four helpers are
  `private`; the runtime cannot call them.

Delivery, replay, roster-driven cancellation, account release, the lock helpers and the
workers are not bound: they act for the server, not for a user's request (design 11.3).
Every C2S PEP and PubSub change runs on the node that holds the stream, so the credential
never leaves that node; `PubSubActorCredential` has no `Serialize` and prints as
`PubSubActorCredential(..)`.

What this does not cover: a JID of a subdomain such as a MUC or PubSub component counts
as remote, because only the hosted domain itself is recorded; S2S requests still name a
remote actor the database cannot check (a later slice); MIX and abuse report creation
still trust the caller's actor (MIX is bound by `0245` and report creation by `0246`,
below).

[Migration `0245`](../migrations/0245_mix_actor_stream_binding.sql) binds C2S MIX actors
to stream credentials, the third C2S slice of chapter 11:

- The 18 MIX capabilities (`0211`, `0214`, `0220`, `0233`) that create, configure,
  describe or destroy a channel, change its access lists, issue an invitation, join,
  leave, change a nickname, register one, change preferences or subscriptions, retract
  a message, or begin or bind a MIX-PAM membership drop their old signatures and take
  the actor's stream credential as a last `text` argument. Their bodies are otherwise
  unchanged; the old signatures no longer exist.
- An actor JID of the hosted domain needs a live stream credential of that bare JID
  (`northstar_stream_jid_require`, `0244`); an actor of another domain, a federated MIX
  request, must carry none.
- A preference or subscription change names only a participant id; it needs a stream of
  that participant's own bare JID (`northstar_mix_participant_require`).
- A MIX-PAM begin join, begin leave or local join names an account; it needs a live
  stream of that account, for the requester's bare JID where one is named
  (`northstar_stream_account_require`). `0233` compared the requester's localpart only.
- Removing PAM memberships before a destruction needs the owner's stream, so it can no
  longer be called alone with any owner JID.
- Refusals raise `42501`, so a batch never commits half its changes. The two new helpers
  are `private`.

Message and presence fan-out, delivery, the event store, derived projections, account
deletion freezes, invitation consumption, MUC mirror linking, PAM completion and rollback,
workers and locks are not bound (design 11.3). Every C2S MIX change runs on the node that
holds the stream, so the credential never leaves it; `MixActorCredential` is the MUC
credential type, with no `Serialize` and a redacted `Debug`. The client fetches it only
for `set` IQs and for retractions, so ordinary MIX messages never wait for it.

What this does not cover: a JID of a subdomain counts as remote, as for `0244`; federated
MIX actors are still trusted from the S2S layer; abuse report and appeal creation still
trust the caller's account (bound to the REST bearer by `0246`, below).

[Migration `0246`](../migrations/0246_abuse_report_bearer_binding.sql) binds abuse report
and appeal creation to the reporter's REST bearer, the last slice of chapter 11:

- `northstar_abuse_report_create` and `northstar_abuse_appeal_create` (`0208`) are reached
  only from `POST /api/v1/reports` and its appeals route; Northstar has no XEP-0377, so
  there is no C2S entry. `0236`–`0238` bound the other REST capabilities to the caller's
  bearer but left these two out, so runtime SQL could file a report, or appeal a resolved
  one, for any enabled account.
- Both drop their old signatures and take the bearer as a last `text` argument. The
  enabled-account check becomes `northstar_api_session_bind_actor(actor, bearer, FALSE)`
  (`0236`), which locks the account `FOR KEY SHARE` and the live session matching the
  bearer's SHA-256 `FOR SHARE` until commit; the REST transaction already holds both, so
  the lock order is unchanged. No bearer, a forged one, another account's, or an expired
  or revoked session returns `FALSE`, as a disabled account did.
- `northstar_abuse_report_evidence_lock_record` and `northstar_abuse_report_key_share`
  have no runtime caller: only the legal hold capabilities call them inside SQL. The
  manifest now lists them as `private`, so grant reconciliation withdraws the runtime's
  `EXECUTE`; their bodies do not change.

What this does not cover: the runtime still parses the archived stanza and checks that
the evidence belongs to the reported JID (see `0208`); a later XEP-0377 entry would bind
the reporter to its stream credential instead.

[Migration `0247`](../migrations/0247_hosted_domain_fold.sql) fixes how the hosted domain
is recognised, which `0243`–`0245` use to tell hosted actors (who need a stream credential)
from remote ones (who present none):

- `0243`'s `northstar_jid_is_hosted` compared the domain as a string, so a runtime could
  write a hosted account as `victim@EXAMPLE.COM`, with a full-width domain or with a final
  dot, have it taken for a remote actor that needs no credential, and join an open MUC
  room or MIX channel as a federated occupant that canonicalising clients show as the
  victim.
- The predicate is dropped and recreated with the same signature. It splits the JID as
  RFC 7622 does, folds the domain with `lower(normalize(domain, NFKC))`, reads `U+3002` as
  a label separator and removes one final separator; a fold equal to the hosted domain is
  hosted, so the actor needs a credential whose full JID is exactly the one named (another
  localpart case is refused too).
- Any other domain must visibly be in the form Rust stores (`prepare_domainpart`: IDNA
  UTS #46, lower-case U-labels, no final dot). The new private
  `northstar_xmpp_domain_canonical` accepts NFC, non-empty labels without `--` at
  positions 3-4 (no A-labels) and only code points listed by the private
  `northstar_xmpp_domain_code_points()`: those the `idna` crate in `Cargo.lock` keeps
  unchanged, within Unicode 15.0. IP literals are accepted only in PostgreSQL's canonical
  text, IPv6 zones not at all. Anything else returns `NULL`, which every caller refuses.
  The migration applies only to a `UTF8` database: in any other encoding PostgreSQL
  cannot read the `U+3002` literal in the predicate and the migration fails (the comment
  in the migration about non-`UTF8` databases describes a fallback that never runs).
- Every branch that admits a remote actor asks this predicate: `northstar_muc_actor_authorize`,
  the federated owner of `northstar_muc_room_reserve`, the federated occupancy of
  `northstar_cluster_muc_occupancy_join`, `northstar_stream_jid_require` (PubSub, PEP
  ownership and every MIX capability) and the two PEP subscription proofs.
  `room::hosted_domain_fold` checks that list and checks every listed code point against
  `prepare_domainpart`.

What this does not cover: a remote actor itself is still trusted from the S2S layer
(design 11.5); subdomains of the hosted domain still count as remote; characters newer
than Unicode 15.0 are refused until the list is regenerated.

[Migration `0248`](../migrations/0248_federation_peer_credentials.sql) stops trusting the
runtime for remote MUC actors (design: auth-authority chapter 12):

- Two new tables, owned by the migrator with no workload privileges:
  `federation_peer_leases` (one row per inbound S2S or component connection: kind, node,
  the SHA-256 digest of its credential, lease expiry) and `federation_peer_domains` (the
  domains the connection verified and how: `dialback`, `sasl_external`,
  `component_handshake`, `component_bind`).
- The `northstar_auth` login issues the credential after the connection verified its peer
  (`northstar_peer_credential_issue`) and records later domains on it
  (`northstar_peer_credential_add_domain`). A domain is admitted only if
  `northstar_jid_is_hosted(domain)` is `FALSE`, so no spelling of the hosted domain can
  ever be a peer domain. Re-issuing on a live lease needs the same kind, node and an
  already verified domain, and replaces the digest.
- The runtime can only shorten or end what auth issued: renew its own node's live leases
  (`northstar_peer_leases_renew`), release a connection or one domain
  (`northstar_peer_credential_release`, `northstar_peer_domain_release`) and reap expired
  leases (`northstar_peer_leases_reap`). The private `northstar_peer_credential_domains`
  and `northstar_remote_actor_connection` resolve a presented credential to the live
  connection whose verified domains include the actor's.
- `northstar_muc_actor_authorize`, `northstar_muc_room_reserve` and
  `northstar_cluster_muc_occupancy_join` keep their signatures. The credential argument
  is a stream credential for hosted actors and the peer credential for remote ones: a
  remote actor with no credential, a forged one, another connection's, one whose domain
  that connection never verified, a released or an expired one is refused, and a
  federated occupancy must arrive on the same connection whose credential proved it.

What this does not cover yet: PubSub, PEP and MIX remote branches still trust the runtime
(`northstar_stream_jid_require` and the two PEP proofs, next slice); the domain a
connection verified is still decided by the runtime's S2S layer, so a compromised node can
still claim any non-hosted domain for its own connections, but no longer for a hosted
account and no longer without the auth login.

[Migration `0249`](../migrations/0249_federation_peer_credentials_pubsub_mix.sql) finishes
the peer-domain credential for PubSub, PEP and MIX. It replaces the four private proofs
every capability of those contexts goes through, keeping all signatures:

- `northstar_stream_jid_require` (the PubSub capabilities, PEP ownership, the MIX
  capabilities and MIX-PAM removal for destroy) proves a remote actor only with the peer
  credential of a live connection that verified the actor's domain;
- `northstar_mix_participant_require` does the same for a known participant, and for an
  unknown one a presented credential must still prove a stream or a live peer connection;
- `northstar_pep_subscriber_require` and `northstar_pep_subscription_actor_require` prove a
  subscriber without a local account by the peer credential; a missing credential proves
  nothing.

The runtime presents the credential of the S2S or component connection the request
arrived on (federated PubSub IQs, federated PEP subscriptions, federated MIX IQs and
messages). With this, every capability that design 11.3 and 12.5 bind takes an actor the
database proved; the remaining trust is listed under `ARCH-DB-ROLE` in
[known issues](KNOWN_ISSUES.md).

[Migration `0250`](../migrations/0250_muc_groupchat_sequence.sql) numbers ordinary MUC
groupchat per room so a node can refill an envelope it lost (roadmap H, part two; see
[cluster reliability](architecture/cluster-reliability.zh-TW.md) 4.1). It adds two tables
no role can read or write directly, `muc_groupchat_sequences` (one counter per room) and
`muc_groupchat_ledger` (sequence and archive row id, no content), and five runtime
capabilities:

- `northstar_muc_groupchat_sequence_allocate` gives the next sequence inside the admission
  transaction. It accepts only a live room and, when a message is named, an archive row of
  that room and kind written by the same transaction, so the runtime cannot attach another
  message to a sequence; it trims the room's ledger to 10,000 rows;
- `northstar_muc_groupchat_sequence_observe` reads the room's sequence under a share lock in
  the join transaction, so the join's history and later captured audiences meet without a gap;
- `northstar_muc_groupchat_sequence_heads` reads at most 256 room heads at once;
- `northstar_muc_groupchat_repair_read` returns at most 256 sequences of one room and only the
  archived stanzas that were not retracted or moderated;
- `northstar_muc_groupchat_ledger_reap` deletes at most 5,000 ledger rows older than
  15 minutes per call.

[Migration `0251`](../migrations/0251_roster_reconcile_heads.sql) adds one runtime read for
the roster and subscription reconcile (design 4.2). `northstar_roster_reconcile_heads` takes at
most 512 accounts with the authentication generation their sessions run under, and returns for
each active account of that generation its roster version and the count and newest creation time
of its pending subscription requests (local and federated) that are at least 60 seconds old by the
database clock, with that cutoff. It returns no request content, and no table or grant changes.

[Migration `0252`](../migrations/0252_muc_private_outbox.sql) adds the bounded outbox of MUC
private messages, voice requests and declines to a route on another node (design 4.3). No role
can read or write its two tables, `cluster_muc_private_outbox` and `cluster_muc_private_receivers`,
directly; an index on `cluster_muc_occupancies(occupant_incarnation)` serves the route check. Five
runtime capabilities:

- `northstar_muc_private_outbox_enqueue` records a delivery only for an exact route that is a
  current occupancy of another node that renewed its receiver row, with at most 20,000 rows in
  all and 5,000 per target node, and returns that node; a row lives 120 seconds;
- `northstar_muc_private_outbox_ack` deletes at most 256 rows addressed to the calling node;
- `northstar_muc_private_outbox_claim` claims at most 256 due, unexpired rows with `SKIP LOCKED`
  and pushes their next attempt back 2, 4, 8, then 16 seconds;
- `northstar_muc_private_outbox_reap` deletes at most 5,000 expired rows per call;
- `northstar_muc_private_receiver_renew` marks the calling node as acknowledging for 90 seconds.

[Migration `0253`](../migrations/0253_presence_liveness.sql) adds one runtime read for ghost
presence (design 4.6). `northstar_session_leases_alive` takes at most 2,048 full JIDs and returns
those that hold an unexpired row in `deployment_session_leases`; it returns no account,
connection or time. No table or grant changes.

[Migration `0254`](../migrations/0254_sm_roster_version.sql) adds the column `roster_version` to
`sm_resume_sessions`, the roster version a resumable stream had received. The column has no
grant. `northstar_sm_record_roster_version` writes it for the exact stream and connection, in the
transaction of that stream's checkpoint, and `northstar_sm_claimed_roster_version` reads it for
the exact resume claim. No other table or grant changes.

[Migration `0255`](../migrations/0255_admin_password_reset.sql) adds
`northstar_user_reset_password_api`, the REST password reset of another account. The runtime
calls it with the administrator's own API session bearer, as for the capabilities of `0237`; it
refuses the account that authorizes the request, ends the sessions of the target account and
writes `admin.user.password.change`. No table or grant changes.

[Migration `0256`](../migrations/0256_own_password_change.sql) adds
`northstar_user_change_own_password`, the XEP-0077 password change. Since `0239` the runtime
could no longer execute `northstar_user_change_password_stream`, so a deployment with separated
logins refused every password change from an XMPP client. The runtime calls the new capability
with the credential of a live stream of the account (`0240`); without one it raises `42501`. No
table or grant changes, and the routine of `0108` stays with the authentication login.

[Migration `0257`](../migrations/0257_abandoned_session_leases.sql) adds
`northstar_session_end_abandoned_leases`, which ends the live leases of
`deployment_session_leases` and `sm_resume_sessions` and deletes no row, and
`northstar_cluster_muc_occupancy_end_abandoned`, which does the same for active occupants of
`cluster_muc_occupancies` whose stream cannot be resumed, and
`northstar_s2s_outbox_end_abandoned_claims`, which does it for claimed rows of `s2s_outbox`. A core process without a cluster calls them once
before it accepts connections, while an advisory lock on its control connection shows that no
other core process runs. No table or grant changes.

[Migration `0258`](../migrations/0258_muc_members_only_registration.sql) replaces
`northstar_muc_authority_require` (`0243`), with the same signature and grants. In a members-only
room, registration (`jabber:iq:register` sent to the room) is now allowed only to somebody who
already is a member, admin or owner; before, the room option alone decided, so a stranger could
become a member. No table or grant changes.

[Migration `0259`](../migrations/0259_remote_muc_room_limits.sql) limits the MUC rooms that
remote users can create. It replaces `northstar_muc_room_reserve`, with the same signature and
grants, and adds the column `muc_rooms.remote_creator_jid`. The
reservation records the bare JID of a remote creator, which the transaction proved (`0248`), and
refuses a new room with `P0001` (`... capacity exhausted for muc_room`, the wording of the `0090`
triggers) when the creator has `MAX_MUC_ROOMS_PER_OWNER` live rooms, all creators of the domain
have a tenth of `MAX_MUC_ROOMS_TOTAL` (at least the limit per owner), or all remote creators have
half of it. The runtime can read the column but not write it, and a later change of the owner
affiliations makes no place for the creator. Remote creations take turns on the advisory lock
`(1314079572, 5)`, before any capacity shard; local creations and joins of existing rooms never
take it. The function requires `READ COMMITTED` for a remote creator, because the counts must see
what was committed before the lock. See [DEPLOYMENT_CAPACITY.md](DEPLOYMENT_CAPACITY.md).

[Migration `0261`](../migrations/0261_account_enumeration_and_passkey_authority.sql) replaces three
runtime capabilities under the same signatures, owners and grants:

- `northstar_passkey_accept` (`0145`) stored whatever credential the caller passed, so runtime SQL
  could put its own public key into another account's passkey and then sign in with it. It now
  writes only the signature counter and the two backup flags into the stored credential, and
  refuses one that differs from the stored one in anything else (credential id, public key,
  algorithm, policy). The runtime can still store any state for a sign-in challenge. The server
  therefore verifies an assertion only with the credentials that this capability compares, not
  with a second copy in that state.
- `northstar_passkey_challenge` (`0145`, `0238`) keeps the newest 128 sign-in challenges of an
  account and the newest 4,096 of the deployment and replaces older ones, instead of refusing a
  start at four; it no longer takes the deployment-wide advisory lock. Challenges for adding a
  passkey are counted apart (four for an account, 4,096 for the deployment), under an advisory
  lock of the account that only a caller with a live bearer of it reaches.
- `northstar_user_register` (`0242`) judges the invitation before it looks at the username.

[Migration `0262`](../migrations/0262_pubsub_publisher_shares.sql) keeps one publisher, one other server and
one node owner from using up what all users of PubSub and PEP share:

- `northstar_pubsub_outbox_enqueue` (`0225`) also counts the publisher's share and the half of
  the PubSub service, in the new table `pubsub_event_outbox_publisher_capacity` (the runtime can
  only read it) and in new counter columns. The database derives the publisher from the node or
  the PEP account, not from the caller. It now locks the shard row before the stream row. See
  [PUBSUB_EVENT_OUTBOX.md](PUBSUB_EVENT_OUTBOX.md) for the limits.
- `northstar_pubsub_outbox_shards_lock` is new: a transaction that enqueues several deliveries
  first locks all their shard rows in ascending order. Without it two publishes to many recipients
  could deadlock. The delete trigger accounts for a statement's rows in the same order.
- `northstar_pubsub_subscriptions_owner_set` (`0244`) lets an owner approve, refuse, change and
  remove the subscriptions that exist, and add only JIDs of the owner. A request with any other
  new subscriber returns `FALSE` and changes nothing; before, an owner could subscribe people who
  had not asked.
- `northstar_pubsub_subscribe` (`0244`) and `northstar_pep_subscription_insert` (`0244`) refuse the
  2,501st subscription of one domain that is not the hosted one, a quarter of a node's places.
- `northstar_pubsub_affiliations_apply` (`0244`) keeps a node at 10,000 affiliations.

The replaced functions keep their signatures and grants. The three trigger functions of the outbox
are private `SECURITY DEFINER` functions now. What is above a new limit stays; only growth is
refused.

[Migration `0263`](../migrations/0263_mix_peer_controls.sql) closes three gaps of MIX channels:

- `northstar_mix_delivery_event_insert` (`0230`) takes the real bare JID of the participant who
  sent the message or presence and stores it in the new column `mix_delivery_events.sender_jid`;
  the old signature is dropped. `northstar_mix_delivery_dead_letter_move` and
  `northstar_mix_delivery_dead_letter_requeue` carry it along. The runtime compares it with the
  block list of the recipient (XEP-0191) and sends it to nobody. It is an argument of the caller,
  like the stanza.
- The new runtime capability `northstar_mix_disallowed_participants_remove` removes the
  participants whom a withdrawn entry of the allowed list let in and whom no other entry allows.
  It proves an owner or administrator with their stream credential, acts only in a channel with
  the `allowlist` access model and only after the entry is gone, and keeps owners and
  administrators.
- `northstar_mix_access_entry_put` (`0245`) answers `full` for a new entry when the list has
  10,000. `northstar_mix_invitation_issue` (`0245`) refuses when the channel has 1,000 open
  invitations, and `northstar_mix_invitation_consume` (`0211`) leaves an invitation unspent while
  the allowed list it would add to is full.

[Migration `0264`](../migrations/0264_roster_log_size.sql) limits the roster journal of one account
to less than 8 MiB of addresses, names and groups. The generated column
`roster_change_log.entry_bytes` holds the size of a version, and the row trigger
`northstar_roster_log_trim` removes the oldest versions after each insert, but never the one just
written. The trigger function is `SECURITY INVOKER`: it runs with the rights of the capability that
writes the journal, and nobody else can execute it. Grants do not change.

[Migration `0265`](../migrations/0265_pubsub_outbox_claim_once.sql) replaces the body of
`northstar_pubsub_outbox_claim` (`0225`), which could lease one delivery to two workers of a
cluster. Its signature, settings and grants do not change.

[Migration `0266`](../migrations/0266_stranger_shares.sql) keeps strangers from using up what others
need:

- The new runtime capability `northstar_offline_queue_admits` answers whether the offline queue of
  an account has room for a message. It applies the limits of the caller to all messages, and a
  quarter of them to those from senders of other servers with whom the account shares no presence,
  and another quarter to those from the rooms of this server; the private function
  `northstar_offline_queue_share` tells them apart. It changes nothing. The caller holds the
  advisory lock of the queue and stores the message in the same transaction.
- `northstar_pubsub_outbox_enqueue` (`0225`) takes one more argument, the address that caused the
  delivery when it was not the publisher; the old signature is dropped. The private function
  `northstar_pubsub_outbox_subscriber` turns it into the share of that account, or of its server
  when this one does not host it.
- `northstar_mix_invitation_issue` (`0245`) refuses a participant without a role who has 50 open
  invitations in the channel, or when such participants have 750 together.
  `northstar_mix_invitation_consume` (`0211`) refuses an invitation whose inviter is banned from
  the channel.

[Migration `0267`](../migrations/0267_stranger_share_corrections.sql) replaces the bodies of
`northstar_offline_queue_share` and `northstar_mix_invitation_issue`. A sender whose domain the
database cannot judge is a stranger, only the room and PubSub services of this server share the
part of its rooms, and the invitations of a banned inviter are deleted. Signatures and grants do
not change.

[Migration `0268`](../migrations/0268_replaced_and_suspended_streams.sql) replaces the body of
`northstar_sm_take_teardown`. Its new scope `replaced` selects the resumable streams of one full
JID whose place the connection in `requested_id` has taken; it selects nothing unless that
connection holds the session lease of the full JID. Signature and grants do not change. The new
runtime definer `northstar_sm_queue_append_resource` finds the resumable stream of one account and
full JID and appends to its queue through `northstar_sm_queue_append_suspended`, with the same
limits; when it gets a room, only for a stream that has sent presence to that room. A stranger of
another server fills at most a quarter of the queue, unless the stream has sent presence to that
address. The function answers `restricted` when the client has selected a privacy list that the
caller has not applied. Runtime still
has no privilege on `sm_resume_stanzas`. The body of `northstar_sm_queue_append_suspended` changes
too: a stream whose queue has no room for a stanza can no longer be resumed, its teardown is due at
once, and its lease on the full JID ends. The second new runtime definer `northstar_sm_account_streams` lists the resumable and
connected streams of the named local accounts with what a delivery has to know about them:
availability, priority, Carbons, requested lists, joined rooms and, when asked for, the last
presence. It returns neither queues nor tokens and changes nothing.

[Migration `0269`](../migrations/0269_suspended_room_occupants.sql) adds the runtime definer
`northstar_cluster_muc_occupancy_adopt_suspended`. It makes one node the owner of every local
suspended occupancy whose stream can still be resumed, renews the lease, and returns how many
there are. It is for a process that owns every client session, at its start. It changes no other
occupancy, and returns NULL for an invalid node ID or a lease outside 15 to 600 seconds. Other
grants do not change.

[Migration `0270`](../migrations/0270_account_streams_lookup.sql) replaces the body of
`northstar_sm_account_streams`, which now matches the known connections by hash. Its answer,
signature and grants do not change.

The [authentication authority design](architecture/auth-authority.zh-TW.md) lists every
capability that issues or changes authentication material and decides, for each, whether
it moves to a separate `northstar_auth` login, stays with the runtime, or must consume a
one-time grant that only that login can issue.
