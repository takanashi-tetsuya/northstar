# Northstar production operations

This runbook covers the single-node deployment target. It deliberately keeps
database credentials out of command-line arguments and treats PostgreSQL plus
the immutable upload store as one recoverable service state.

Read every verification statement at its evidence level:

- **Implemented** means the behavior exists in the current source and migration
  set.
- **Automated local evidence** means a repository test or isolated validation
  script exercises it; it is not a statement that every script passed against
  the final release artifact.
- **Manual client evidence** is recorded separately with its client, date and
  environment and must not be generalized to other releases.
- **Operator validation required** covers the real public DNS, certificates,
  CRLs, reverse proxy, hardware, network, backup destination and monitoring
  receiver. Repository fixtures cannot validate those deployment facts.

## Health model

- `/healthz` is a liveness probe. It answers while the HTTP process can serve.
- `/readyz` queries PostgreSQL and checks the supervised worker registry.
  Restartable workers are aborted and restarted when their heartbeat expires;
  a security-critical heartbeat expiry cancels the service instead of allowing
  established sessions to continue indefinitely with stale authority. A
  stopped, restarting or repeatedly failing worker makes the instance unready
  even when PostgreSQL still responds. It is an
  internal orchestration endpoint: the default Caddy route returns 404 for
  public `/readyz`. Internal duplicates share a two-second success/failure
  cache and one single-flight probe with a 200 ms queue wait and 1.5 second
  persistence deadline, so probe floods cannot each hold an application pool
  connection.
- `/metrics` is absent from the public `HTTP_BIND` router. It is served on
  `METRICS_BIND` (`127.0.0.1:9091` by default) and remains available when
  PostgreSQL is down. It exports
  `xmpp_database_up=0` and the measured database probe duration instead of
  failing the scrape.
- A non-loopback metrics listener requires a permission-checked
  `METRICS_BEARER_TOKEN_FILE`. Collection is single-flight, reuses a five-second
  cache and has a total database deadline. Compose mounts owner-specific,
  byte-identical copies of the same independent token into Northstar and
  Prometheus and scrapes `xmpp:9091`; Caddy still
  returns 404 for a public `/metrics` request as defense in depth.
- C2S, S2S, HTTP, and metrics listeners are separate tasks. If any listener exits, the
  process initiates shutdown rather than silently running a partial service.
- Every background-worker guardian and listener task is retained by the main
  process. Shutdown closes registration, cancels the shared token, and waits
  for both sets to finish within a bounded grace period; overdue tasks are
  aborted and reaped, and an incomplete drain is reported as a process error.
  Synchronous worker-factory panics, asynchronous attempt panics, and guardian
  failures are observable through readiness. Restartable workers are rebuilt
  with bounded backoff that resets after a healthy heartbeat or stable run;
  critical failures cancel the entire service.

The metrics registry also exports fixed-bucket duration histograms for
authentication, instrumented database service boundaries, message-routing
admission, durable-outbox delivery attempts, Redis control-plane operations and
HTTP Upload operations. Their names are
`xmpp_<operation>_duration_seconds_{bucket,sum,count}`. Bounds are compile-time
constants, every series is label-free, and JIDs, usernames, domains, node names,
request IDs and trace IDs are deliberately excluded. This keeps memory and
Prometheus cardinality bounded and avoids turning operational telemetry into an
identity side channel. The supplied Grafana dashboard graphs p95 values and the
Prometheus rules alert only when the corresponding counter has traffic; tune
thresholds against a measured deployment baseline rather than adding identity
labels. OpenMetrics exemplars are not emitted by the current text endpoint.

Do not use `/healthz` as the load-balancer readiness check. An internal load
balancer or container orchestrator should reach `/readyz` directly on the
private application network; never publish that database-backed path through
the public Caddy virtual host.

## HTTP request body admission

All ordinary `/api` and `/api/*` bodies are read before route extractors under
an absolute 15-second deadline and a 256 KiB ceiling. This includes unauthenticated
login, direct Axum JSON extractors such as Passkeys, empty-body commands, and
requests with chunked transfer encoding. Sending occasional bytes never
extends the absolute deadline, and after a 2-second grace period a body must keep up
with at least 1 KiB per second. Requests that declare no body (no or zero
`Content-Length` and not chunked) are not read and take no slot. The public and
administration listeners each have their own budget: at most 128 body reads and
8 per client, with no waiting queue. The administration listener verifies the
gateway token before it reads a body. Client identity uses the existing
trusted-proxy/X-Forwarded-For rules; ambiguous forwarding falls back to the
peer, IPv4-mapped addresses share the IPv4 slot and one IPv6 /64 counts as one
client. Inactive source entries are removed, so the admission map is also
bounded.

Timeout returns `408` / `request_timeout`; exhausted admission returns `429`
with `Retry-After: 1`. HTTP/1 rejections close the connection instead of draining
an unfinished body. Completion, transport failure, timeout, and cancellation
release the read permit before the handler executes. The deadline does not
cancel database mutations. Upload PUT has its own streaming limits and
15-minute attempt budget; BOSH keeps its configured body-read and long-poll
policies. Neither is buffered by the small REST-body middleware.

The shipped Caddy policy explicitly sets a 10-second header deadline, 64 KB
header ceiling, one-minute idle connection timeout, and a 20-second default
body deadline that also bounds unmatched routes. Ordinary REST reads retain
that deadline and a 256 KiB limit; only upload PUT extends it to 15 minutes
and BOSH body reads to 30 seconds, without applying a short response-write
deadline to long polling. Responses with status 408, 413, or 429 send
`Connection: close` on HTTP/1. Caddy usually closes at once, but its Go server
may first read up to 256 KiB of an unfinished declared body. That read ends
when the client closes or at the body deadline; after a rare race it has no
deadline and ends only when the client sends data or closes. The route-specific
`request_body read_timeout` option is supported by the Compose-pinned Caddy
2.11.4; it is experimental in that version, so image changes must rerun the
adapter and socket regression.
See the [pinned Caddy request-body implementation](https://github.com/caddyserver/caddy/blob/v2.11.4/modules/caddyhttp/requestbody/requestbody.go)
and [server timeout documentation](https://caddyserver.com/docs/caddyfile/options#timeouts).

`scripts/test-caddy-ingress.py` uses private loopback TLS listeners and the exact
Caddy binary extracted from the Compose image. CI verifies complete early error
delivery with `Connection: close`, Caddy's prompt close once the client closes,
fragmented REST/BOSH/upload bodies and the actual header deadline. The HTTP/2
probe verifies that an unfinished rejected stream closes and another request on
the same TLS connection still succeeds. Slow-upload, BOSH long-poll and WebSocket
fixtures outlive the ordinary body deadline. The protocol integration job also
repeats the eight-connection unauthenticated slow-body regression through TLS
Caddy against the real application, including the separate public and admin
budgets, the minimum-rate 408 and capacity recovery; there too the client closes after each complete 408 or
429 and requires Caddy's prompt close. These are bounded fixture checks, not
public deployment or HTTP/2/3 saturation qualification. Keep the backend private
and validate the same policies at any additional ingress; body-read admission
does not cap idle sockets before headers are received.

## Console log delivery

Core and standalone retain their existing text/JSON formatting, ANSI policy,
`RUST_LOG` filter and rolling-file output. Maintenance retains its JSON stdout
output and environment filter without loading the core configuration or keys.
Both console paths use one dedicated, lossy writer thread: at most 256 complete
formatted events of at most 64 KiB are queued (16 MiB of queued payload, plus
one event in the consumer). An oversized event is dropped whole, never emitted
as a partial JSON record. Formatting still takes place on the calling thread;
this boundary limits console buffering and device I/O, not the size of arbitrary
application values before formatting. The rolling-file sink's policy is unchanged.

The existing private metrics endpoints expose
`xmpp_console_log_dropped_events_total` with fixed reasons `queue_full_or_closed`
and `oversized`, plus the queue and event-size limits. These counts describe
console admission losses, not successful persistence at the output device.
For core/standalone, inspect the rolling-file sink when the console receiver
falls behind; maintenance has no rolling-file sink.

The process entrypoint owns every logging guard through service teardown. Each
flush runs in one shutdown helper and is given a total 2.5 seconds;
`xmpp_logging_shutdown_failures_total` records helper timeout or spawn failure
in process memory. Metrics endpoints may already be closed at this final stage,
so these final counts are not a guaranteed last scrape. A stalled OS write
cannot safely be cancelled: an overdue helper is released by process exit and
remaining console/file events may be lost. Logging teardown never waits indefinitely
for a stopped stdout/stderr consumer, including the logger library's own
shutdown diagnostic.

An entrypoint error keeps its nonzero exit status and original Debug diagnostic
through a separate final bounded stderr report, avoiding Rust Result termination
printing synchronously after logger teardown. This adds at most one final sink
and one further 2.5-second flush budget on the error path; no subscriber or
configuration is reinitialized. Oversized terminal diagnostics are replaced by
a fixed size-limit message, not a partial diagnostic. CLI help/version output
and arbitrary panic output are outside this tracing and final-error boundary.

## WebSocket reverse proxy

RFC 7395 authentication must run over WSS. The application HTTP listener is
plaintext, so a production proxy whose address is in `TRUSTED_PROXY_IPS` must
remove client forwarding headers and set exactly one
`X-Forwarded-Proto: https`. Northstar rejects a public/plaintext upgrade and
also rejects a loopback proxy that omits the HTTPS assertion when `PUBLIC_URL`
is a production HTTPS URL. Plain `ws://` remains available only for a direct
loopback development setup whose `PUBLIC_URL` is an HTTP loopback URL.

Native XMPP clients may omit `Origin`. Browser clients must use the normalized
origin of `PUBLIC_URL`; delegated or hosted clients must be explicitly listed
as exact origins in `WEBSOCKET_ALLOWED_ORIGINS`. Ambiguous, opaque, user-info,
invalid-port and non-HTTP(S) origins are rejected, and an HTTP origin is
accepted only for loopback development. This policy limits cross-site
WebSocket hijacking and browser-assisted login abuse even though the endpoint
does not use a cookie-authenticated XMPP session.
Both WebSocket frames and reassembled messages are capped at 1 MiB.
Native C2S TCP and WebSocket streams advertise and enforce XEP-0478's
first-level XML limit, 64 KiB before and 1 MiB after authentication, plus a
15-second pre-authentication and five-minute post-authentication byte-idle
window, set by
`C2S_NEGOTIATION_IDLE_TIMEOUT_SECONDS` and `C2S_IDLE_TIMEOUT_SECONDS`. Only
bytes received from the peer refresh that window; local delivery and timer work
do not. A stream that asked for the registration form is given up to 300 seconds
in all, because a person has to fill it in; that time starts with the first form
and asking again does not extend it. A TLS handshake, direct or after STARTTLS, must finish within
`C2S_TLS_HANDSHAKE_TIMEOUT_SECONDS` (15 by default). BOSH deliberately omits the
feature because its independently configurable HTTP request and XEP-0124
inactivity limits include body-envelope overhead and are authoritative.

At most 512 stanzas (BOSH: `BOSH_MAX_OUTPUT_STANZAS`) and 4 MiB wait in memory
for one client connection. A client with XEP-0198 stream management gets no
further queued stanzas while half of `SM_MAX_UNACKED_STANZAS` or
`SM_MAX_UNACKED_BYTES` is unacknowledged. On TCP and WebSocket it has five
minutes to acknowledge enough of them, whatever else it sends; then the stream
closes with `connection-timeout` and stays resumable.

## BOSH reverse proxy

XEP-0124/XEP-0206 is disabled by default. When it is required, set
`BOSH_ENABLED=true`, configure an HTTPS `PUBLIC_URL`, and put the HTTP listener
behind a reverse proxy whose address is present in `TRUSTED_PROXY_IPS`. The
proxy must remove any client-supplied forwarding headers and set
`X-Forwarded-Proto: https` itself. Do not publish the application's plaintext
HTTP listener as a BOSH endpoint: Northstar deliberately rejects BOSH requests
that do not arrive through a trusted HTTPS proxy.

The canonical endpoint is `/http-bind`; `/bosh` is an equivalent alias. CORS is
enabled only on those paths and admits the same browser origins as WebSocket:
the normalized origin of `PUBLIC_URL` and those in `WEBSOCKET_ALLOWED_ORIGINS`.
An admitted origin is named in `Access-Control-Allow-Origin`; a request from
any other origin is terminated with `policy-violation` and its preflight gets
403. Native clients that send no `Origin` are unaffected. Session count, concurrent request-body reads,
body-read time, request and response sizes, stanza counts, queued output, wait,
inactivity, polling and pause are all separately bounded with the `BOSH_*`
settings in `.env.example`. Monitor
`xmpp_bosh_sessions_active` and `xmpp_bosh_sessions_total`, and alert before the
active count approaches `BOSH_MAX_SESSIONS`. Host-meta advertises the endpoint
only when BOSH is enabled and `PUBLIC_URL` is HTTPS.

## Connection, cache and storage bounds

The single-node defaults reject new work rather than allowing unbounded memory
growth: 4,096 C2S connections globally, 512 from one IP (an IPv6 client is
counted by its /64, set by `CONNECTIONS_PER_IP_IPV6_PREFIX`, and an IPv4-mapped
address as its IPv4 address), 64 resources for one account, a 30-second unauthenticated deadline, and 512 total inbound/outbound S2S streams.
Entity-capability, pending push and DNS maps are bounded or periodically pruned.
Changing a password or disabling an account revokes API tokens and cancels live
and resumable XMPP sessions. Sensitive API responses are emitted with
`Cache-Control: no-store`.

Accounts, MUC rooms, live bindings and retained SM rows additionally use the
PostgreSQL-authoritative capacity snapshot described in
[DEPLOYMENT_CAPACITY.md](DEPLOYMENT_CAPACITY.md). Keep every node on the exact
same values at one `DEPLOYMENT_CAPACITY_EPOCH`; increment the epoch once for a
policy change. Startup refuses an inconsistent or unsafe reduction. Monitor the
`xmpp_capacity_*_{used,limit}` gauges, reservation rejections and lease losses.
Drain connections from pre-ledger binaries before a rolling upgrade.

One user of another server can create as many MUC rooms as an account
(`MAX_MUC_ROOMS_PER_OWNER`, 100 by default). All users of one other server
together can create a tenth of `MAX_MUC_ROOMS_TOTAL` (1,000 of 10,000) but at
least the limit per owner, and all remote users together half of it, so remote
users cannot keep local accounts from creating rooms. If a server you trust, or
a gateway component, needs more rooms, raise `MAX_MUC_ROOMS_TOTAL` with the next
capacity epoch.

Offline delivery is capped per account by count, total bytes and TTL. Personal
and MUC MAM and completed moderation evidence default to 365 days; undelivered
offline messages default to 30 days. `MAM_RETENTION_DAYS`,
`MUC_MAM_RETENTION_DAYS`, `MODERATION_RETENTION_DAYS`, and
`OFFLINE_MESSAGE_TTL_DAYS` accept `0` to disable their automated deletion. Zero
never means "delete immediately". XEP-0441 preferences decide what is archived;
retention places an independent upper bound on how long accepted messages stay.
`AUDIT_LOG_RETENTION_DAYS` is separate, defaults to 730, and must remain in the
finite 30-to-36,500-day range.

The retention worker runs every `RETENTION_CLEANUP_INTERVAL_SECONDS` and removes
at most `RETENTION_CLEANUP_BATCH_SIZE` rows from each enabled store per pass.
Every batch is a short, chronological `SKIP LOCKED` transaction backed by a
global `(created_at, id)` index, so concurrent workers and restarts are safe and
do not require an offset or persistent cursor. A failed store is logged and
retried on the next pass without preventing the other stores or listeners from
running. A separate bounded moderation batch deletes only terminal reports whose
latest appeal resolution is also older than `MODERATION_RETENTION_DAYS`; copied
evidence and appeals cascade. Submitted/reviewing reports or appeals are never
eligible. Optional user and room policies can only shorten these operator
ceilings; only an administrator can authorize an extension back toward the
ceiling. Audit rows are insert-only and are removed through their dedicated
bounded cleanup gate.

Typed exact-record and controlled-scope legal holds cover personal/MUC archive,
offline, and report evidence. Active holds are excluded in the candidate-lock
transaction. Account deletion and room destruction fail closed. Held offline
rows remain deliverable because deletion atomically preserves the exact
server-visible stanza in immutable hold storage. Create/list/export/release are
administrator-authorized, idempotent where applicable, and access-audited;
release cannot rewrite the target manifest. Export roots are SHA-256 chains,
not independent signatures: anchor/sign them with an organizational KMS/HSM and
retain them on access-controlled WORM storage. See
[DATA_LIFECYCLE.md](DATA_LIFECYCLE.md) before reducing policy values or handling
a deletion blocked by a hold.

### Upload directory and free disk space

These rules concern `UPLOAD_STORAGE_BACKEND=local`. An object store has its own
limits.

The upload directory and the database often lie on one volume; the Compose
deployment does this by default. PostgreSQL stops when that volume is full, so
Northstar keeps a reserve free: 5 % of the volume, but not more than 1 GiB. It
refuses an upload that would go below the reserve. A request for an upload slot
then gets the temporary XMPP error `resource-constraint`, and a PUT for a slot
that was given out earlier gets HTTP 503 and may be repeated later. Downloads,
deletions and chat go on. The free space is read at most every three seconds.
The log has one warning when uploads stop and one when they are accepted again.
Uploads that already run are not cut off, so on a volume of less than 20 GiB
many large uploads at the same moment can still use a part of the reserve.

The reserve only limits uploads. Watch the volume with the monitoring of the
host as well, because the database, its write-ahead log and other programs can
fill it too. Where the free space cannot be read, on Windows or after an error,
uploads are not limited by it; an error is logged.

The start does not depend on the number of files in the upload directory. Files
of interrupted uploads are removed in the background after the start; the log
tells how many. Late or failed upload maintenance does not stop the server
either. It is visible in the log, the metrics and the upload alerts.

`UPLOAD_STORAGE_MAX_RETAINED_FILES` is 1,000,000 by default, but
`UPLOAD_STORAGE_MAX_PENDING_JOBS` ends the admission much earlier: each kept
file reserves one later removal there, and new uploads stop at 75 % of the
value. With the highest possible value of 100,000 this is about 75,000 files.
Users then get the same temporary error until older files expire.

## Durable anti-abuse state and calibration

Actor windows, penalties, issue windows and one-use PoW challenges are durable
PostgreSQL state and use `clock_timestamp()` as the authority. Maintenance
deletes no more than 1,000 stale rows from each abuse table per minute. A normal
free message decision is one short transaction with batched actor insert/update;
the WSL debug integration gate accepted 1,000 independent durable actor decisions
in 1.89 seconds (528/s) on the validation host. This is evidence for the 1,000
session design, not a latency or production-capacity guarantee.

The default free bursts are: registration 1/IP, failed SASL/REST logins 5 for
each pair of address and account (see
[login limits](#login-limits-and-the-login-log)), password or account change
3/account, and messages 240/account/window. Every message stanza that a client
sends counts, typing notifications, reactions and read markers included. A
message counts once for each started 16 KiB, so a stanza of 1 MiB uses 64 of
the 240; it is accepted as long as one is left. Delivery receipts have a budget
of the same size of their own: clients send them by themselves, so a contact who
writes a lot could otherwise use up the budget of the recipient. Reports
and appeals require PoW immediately; appeal work has the stricter base and a
minimum 15-second wait. Authenticated shared-IP message/login activity is a
20:1 high-volume signal and cannot inherit account penalties or invalidate a
different NAT peer's challenge. After the free burst, step `n` uses `n²` times
the configured base; later steps introduce 2/10/30/120-second waits before
penalty multipliers and `ABUSE_MAX_WAIT_SECONDS` are applied.

Actor-state transactions use two contention boundaries. On one process, fixed
striped gates queue a shared NAT/account before the task acquires a PgPool
connection. Across processes, transaction-scoped advisory try-locks cover both
the first row insertion and later updates, followed by `FOR UPDATE NOWAIT` as a
rolling-upgrade guard. Cross-node contention therefore fails closed with a
retryable resource constraint instead of parking pool connections on one hot
row. Repeated contention is a capacity signal; it is not logged as a database
outage.

`POW_MAX_DEVICE_SECONDS=8` is an operator calibration target, not a wall-clock
guarantee. Benchmark the browser solver on representative mid-range phones,
then choose `POW_BASE_WORK_FACTOR`/`POW_MAX_WORK_FACTOR` without raising the
advertised target. Thermal throttling, browser engines and hardware vary. The
fixed maximum work factor is the actual enforced ceiling. Standards-only XMPP
clients use the 240-message burst and receive retryable `wait/resource-constraint`
after it, without a penalty: they can go on as the window moves. The PoW challenge is a Northstar-specific extension.

PoW intent v2 is the production default. It commits every capable challenge to
the method/XMPP action, canonical path and SHA-256 of the pow-less mutation
body; the challenge API receives only that digest. If an old client must be
drained, set `POW_V1_COMPATIBILITY_UNTIL` to a short canonical UTC RFC 3339
deadline. An unset or expired value rejects v1 issuance and consumption. Allow
at least the two-minute challenge lifetime between the last v1 issuance and
cutover, then remove the setting. The exact canonicalization and legacy XMPP
boundary are documented in [`POW_INTENT_V2.md`](POW_INTENT_V2.md).

Production must mount an independent `ABUSE_STATE_HMAC_KEY_FILE`; startup also
requires it whenever any listener is non-loopback or Redis is enabled. A random
process-local key is available only for a reserved development domain when all
listeners are loopback and `ABUSE_STATE_ALLOW_EPHEMERAL=true` is explicitly set.
Never reuse FAST or Dialback secrets.

Migration `0082` makes PostgreSQL authoritative for the deployment key
generation. It stores only a purpose-separated 96-bit identifier for each key,
never the mounted key material. `ABUSE_STATE_HMAC_KEY_EPOCH` starts at `1` and
must increase by exactly one whenever the current key changes. Every persistent
node reconciles this record before listeners start. A security-critical worker
then validates it every five seconds with a three-second database timeout;
an unrelated current/previous key, skipped epoch, unavailable authority or
prematurely retired key cancels the whole service and closes its listeners, not
only `/readyz`. The normal detection boundary is one poll interval plus the
query timeout (scheduler/OS stalls can add delay). `/readyz` independently
checks the same authority. The explicit ephemeral loopback development mode
skips this database authority so disposable tests are not blocked.

Use this three-phase rolling rotation; never replace the current secret in
place without retaining the old value:

1. Create the new secret. Configure `current=new`, `previous=old`, increment
   `ABUSE_STATE_HMAC_KEY_EPOCH` by one, and keep
   `ABUSE_STATE_HMAC_RETIRE_PREVIOUS=false`. Roll every node. The first new node
   atomically opens the PostgreSQL `overlap` phase. Both the old generation and
   the exact new current/previous pair pass validation. During this phase the
   dual-key nodes still issue challenges and create message/offline admissions
   with `previous=old` as the primary key, while mirroring actor state under
   both keys. This is what makes their new durable artifacts verifiable by an
   old-only node; the new key is not primary yet.
2. Confirm that every node has the new pair. Keep both files mounted, set
   `ABUSE_STATE_HMAC_RETIRE_PREVIOUS=true`, and roll every node again. The first
   node atomically changes the authority to `retiring`; dual-key nodes switch
   primary writes to `current=new`, and previous-generation processes are
   cancelled by their authority worker on its next bounded poll. This
   moment—not the start of phase 1—is the beginning of the enforced safety
   horizon.
3. Inspect `retire_not_before` in `abuse_key_deployments`. Until that database
   timestamp, keep both files and the retiring flag on every node. The horizon
   is the maximum of the abuse window, maximum wait plus challenge margin, full
   ten-level exponential cooldown decay, accepted message-admission TTL, and
   the fixed 30-day delivered-offline tombstone. The timestamp is only the
   earliest possible removal: finalization also fails closed while any live
   old-key challenge, abuse message admission, queued offline admission
   (including a `NULL` expiry), personal-message content identity, retraction
   identity, or unexpired offline tombstone remains. After the timestamp
   and only after the reference query below reports zero, remove the previous
   file, set `ABUSE_STATE_HMAC_RETIRE_PREVIOUS=false`, retain the same
   epoch/current key, and roll every node. The first node finalizes `stable`.

Inspect the retirement fence without exposing key material (replace the domain
literal):

```sql
SELECT d.xmpp_domain, d.phase, d.previous_key_id, d.retire_not_before,
       (SELECT count(*) FROM abuse_pow_challenges c
         WHERE c.key_id=d.previous_key_id
           AND c.expires_at > clock_timestamp()) AS active_challenges,
       (SELECT count(*) FROM abuse_message_admissions a
         WHERE a.key_id=d.previous_key_id
           AND a.expires_at > clock_timestamp()) AS active_message_admissions,
       (SELECT count(*) FROM offline_message_admissions o
         WHERE o.payload_key_id=d.previous_key_id
           AND (o.offline_message_id IS NOT NULL OR o.expires_at IS NULL
                OR o.expires_at > clock_timestamp())) AS active_offline_admissions,
       (SELECT count(*) FROM personal_message_admissions p
         WHERE p.payload_key_id=d.previous_key_id) AS active_personal_message_identities,
       (SELECT count(*) FROM personal_retraction_intents r
         WHERE r.semantic_key_id=d.previous_key_id
            OR r.c2s_projection_key_id=d.previous_key_id
            OR r.owner_projection_key_id=d.previous_key_id) AS active_retraction_identities
  FROM abuse_key_deployments d
 WHERE d.xmpp_domain='example.com';
```

Do not delete live rows to force rotation. Let challenges/admissions expire and
normal bounded cleanup remove them; deliver or expire linked offline content.
Personal-message identity rows remain live while any MAM/C2S/S2S projection
owns them and then for the configured replay grace. Retraction identities use a
fixed 30-day replay window. A retraction row already keyed by the retiring
generation remains immutable and therefore keeps that generation fenced until
ordinary retention removes the row; replay never silently rewrites accepted
operation identity. Migration `0104` cannot key old SHA-256 commitments without
recovering the stanza that it deliberately drops; those legacy commitments are
read-only compatibility evidence until an authorized exact replay upgrades
them to the deployment-authorized primary generation or ordinary retention
deletes them. No new
write uses the legacy shape.

Migration `0119` applies the same rule to retraction owner topology. It removes
the redundant peer JID from the replay projection table, writes new owner plans
only as a purpose-separated HMAC, and lazily upgrades an old SHA-256/SHA-512
owner commitment after an authorized exact replay. Previous-key retirement is
blocked by semantic, C2S-delivery, or owner-topology commitments. Migration
`0119` requires a coordinated binary rollout: drain binaries which predate the
migration before allowing the new binary to write keyed-only owner rows, because
the old binary assumes the three legacy owner fields are non-null.

Personal-retraction replay identity is account scoped across sender resources.
For outbound S2S, the first committed outbox row preserves the original full
recipient JID and exact routed stanza. For inbound S2S, the first committed
C2S/offline row likewise preserves the original full local target. A retry
addressed to another resource of the same recipient bare JID is classified as
the same account-level action and does not create, replace or wake a second
projection. Changing the recipient bare JID or domain is a conflict. Locally
authenticated C2S delivery is intentionally stricter: an explicitly selected
full recipient resource is included in its projection MAC, while an omitted
C2S `to` is internally equivalent to the sender's bare JID without rewriting
the delivered XML. Inbound S2S never receives that omission rule and fails
closed without an explicit `to`.
If offline retention is unlimited, a queued old-key message can intentionally
keep the previous secret required until it is delivered or administratively
removed through the ordinary message-retention workflow.

The database row must be backed up and restored with the secret files. Never
decrement or reuse an epoch after restore. A database administrator can inspect
`xmpp_domain`, `epoch`, `phase`, the short key IDs and retirement timestamps;
none of those values can be used as the HMAC secret. A readiness failure is not
permission to overwrite this row manually—restore the matching files or resume
the documented next phase.

Migrations `0077` and `0078` add database-enforced capacity for issued
challenges and crash-recoverable message admission. Admission keys and payload
comparisons are keyed digests; the anti-abuse tables do not retain the plaintext
stanza or an unkeyed content hash. A 64-shard capacity ledger, single-consumer
lease token and explicit pending/accepted state prevent two concurrent workers
from independently consuming the same retry identity. Capacity is released in
the same transaction as deletion, including account cascade. Alert on admission
capacity, cleanup failures and backend errors: fail-closed admission protects
correctness but can deny messages while PostgreSQL is unavailable.

### Room passwords

Wrong room passwords have a limit of their own: five a minute for one bare JID
and one room, and for occupants of other servers also 20 a minute for one domain
and one room. After that the join is refused with `wait/resource-constraint`,
even with the right password, until the minute is over. The counters live in
the memory of each process and do not survive a restart. Hashing for rooms, which
includes setting a room password, runs on two workers of its own and never takes
the place of a login.

### Messages from other servers

What other servers send to a local account is counted before it is stored, for
one hour from the first message on:

| Sender | Counted for | Limit in an hour |
|---|---|---|
| without a presence subscription in either direction | the recipient, all such senders together | 200 messages, 8 MiB |
| the same senders | their domain and the recipient | 150 messages, 6 MiB |
| the same senders | their domain, all recipients together | 2,000 messages |
| a contact, or an address that a client of the recipient has sent presence to | this sender and recipient | 3,600 messages, 64 MiB |
| PubSub services that are not contacts, with notifications that contain no text | their domain and the recipient | 3,600 messages, 16 MiB |
| the same services | the recipient, all services together | 7,200 messages, 32 MiB |
| archives that a client reads, page by page | their domain and the recipient | 36,000 messages, 64 MiB |
| the same archives, except those of contacts and of rooms that the client has joined | the recipient, all archives together | 144,000 messages, 256 MiB |

Ten receipts, chat states or errors count as one message, but their size counts
in full. A receipt or chat state with a `<store/>` hint is stored for a recipient
who is offline and counts as a whole message. A message over a limit is refused with `wait/resource-constraint`, and
the federation stream stays open. Group chat of a room that the client has joined
is not limited. In a cluster, the node with the federation stream does not know
the rooms of a client on another node; that group chat is limited to 36,000
messages and 64 MiB for one recipient and domain, and to four times as much for
all domains. Messages of components and errors that
this server creates itself are not counted.

The senders in the first row have at most a quarter of the recipient's offline
queue (`OFFLINE_MAX_MESSAGES_PER_ACCOUNT`, `OFFLINE_MAX_BYTES_PER_ACCOUNT`), so
that they cannot keep out the messages of contacts and of the accounts of this
server. Invitations from the rooms of this server have another quarter. A
component whose domain is below `XMPP_DOMAIN`, such as `gateway.example.com`,
can use the whole queue; one with another domain counts like another server,
unless the user has it as a contact.

A domain is counted by its full name. Somebody with several domains or
subdomains gets the part of one domain several times, but not more than all
strangers together.

The limits are fixed. The counters live in the memory of each process, do not
survive a restart, and each node of a cluster counts for itself.
`xmpp_federated_messages_refused_total` counts the refused messages, and at most
once a minute a log line names the domain of the last one. To stop such a server
altogether, block its domain with the federation rules.

### Login limits and the login log

Wrong passwords of one minute are counted three times:

| Counted for | Failures before further ones wait | Effect |
| --- | --- | --- |
| address and account together | 5 | this address must wait or solve work before it can try this account again |
| address, over all accounts | 20 | the same for this address; it stops one address that tries many accounts |
| account, over all addresses | 50 | the same for addresses that the account has not used; it slows down a distributed attack |

Only a password that was checked and wrong, within the limits of its address,
counts for the account. A request without a checked password, for example one
with an invalid proof of work, counts for the address and for the address and
account together. One address alone therefore cannot use up the count of an
account.

An XMPP login over a limit is refused with `temporary-auth-failure`, whether or
not the password is right, and has to wait. It does not make the wait longer.
The Web client and the REST API answer 429 instead, and a login that solves the
proof of work is accepted. The limits are looked at again after the password
was checked, so several guesses at once get no more tries than one after the
other.

The two shared counts do not apply to an XMPP login from an address from which
the account signed in with XMPP during the last 30 days, nor to a FAST token.
Two people behind the same public address share the first count for the same
account. The administration page on `127.0.0.1:8081` cannot solve work and does
not use the count of the account; the other two apply to it, for all of its
users together, because all of them connect through the host itself.

One limit remains: ten or more addresses together can use up the count of an
account. A new device, and the Web client on any device, then has to solve work,
and a new XMPP device has to wait. XMPP devices on a known address are not
affected.

The addresses are remembered in `abuse_actor_states` as an HMAC with
`ABUSE_STATE_HMAC_KEY`, never in plain text, and are deleted after 30 days
without a login. Without a mounted key, which is possible only in development,
they are lost at a restart.

Every refused login writes one line with the log target `northstar_login`:

```json
{"level":"WARN","fields":{"message":"login refused","client_ip":"203.0.113.7","account":"alice","mechanism":"SCRAM-SHA-256","reason":"not-authorized"},"target":"northstar_login"}
```

`client_ip` is the address behind a proxy only if the proxy is listed in
`TRUSTED_PROXY_IPS`. A `RUST_LOG` that names single targets must include
`northstar_login=warn`; the default `info` does.

fail2ban can read these lines from the system journal. The Compose files keep
the logs in Docker's own format, so send those of the server to the journal
with an override file and add it to `COMPOSE_FILE` in `.env`. Set
`LOG_FORMAT=json` there too, because the filter below expects the JSON form:

```yaml
services:
  xmpp:
    logging:
      driver: journald
```

Match only the two reasons below: an expired credential, for example, is not an
attack.

```ini
# /etc/fail2ban/filter.d/northstar.conf
[Definition]
failregex = "message":"login refused","client_ip":"<HOST>",.*"reason":"(?:not-authorized|rate-limited)"

# /etc/fail2ban/jail.d/northstar.conf
[northstar]
enabled = true
backend = systemd
journalmatch = CONTAINER_NAME=northstar-xmpp-1
maxretry = 20
findtime = 600
bantime = 3600
port = 80,443,5222,5223
chain = DOCKER-USER
```

Docker forwards published ports without passing the `INPUT` chain, so a ban
there has no effect. Check the container name with `docker compose ps`, and the
filter with `fail2ban-regex` before you rely on it.

## Online message acceptance and crash semantics

RFC 6120/6121 do not acknowledge application processing, but Northstar no
longer treats an in-memory enqueue as the only recoverable copy of a
storage-eligible ordinary direct message to a locally hosted account. Admission
commits the trusted XEP-0359 identity, enabled MAM rows and a transient recipient
spool row in one PostgreSQL transaction before local or Redis-backed queueing.
When XEP-0198 is negotiated, TCP, WebSocket and BOSH persist the exact spool
fence in the counted unacknowledged entry before transport output and delete it
only when client `h` advances, including during resume. Without SM,
TCP/WebSocket take or renew an exact short-lived claim immediately before the
bounded socket write and complete only that claim after a successful write. A
timeout or crash leaves it available after lease expiry. BOSH binds the fence to the
exact response RID before exposing the HTTP response and completes it only
after a later authenticated client response `ack`; duplicate RID replay returns
the byte-identical cached body. Disconnect, actor crash and lease expiry release
unacknowledged ownership for retry instead of deleting the spool row.

Each runtime also reserves one PostgreSQL connection, separate from the
configured application pool, for the supervised `sm-authority-listener`.
Migration `0127` publishes only `{schema, session_id, state_version}` on the
fixed `northstar_sm_authority_v1` channel after a durable SM row transaction
commits. The notification is a wake hint, never claim authority: after initial
subscription, reconnect, failover or any matching event, the C2S actor repeats
`northstar_sm_claim` and uses its exact Pending reason and `retry_at` boundary.
Each accepted notification advances a one-shot process-local sequence; the
payload version is used only to avoid an unnecessary second read when it
exactly matches the just-probed row. A stale or forged high version is consumed
once and cannot leave a waiter permanently ahead of PostgreSQL or mask a later
real edge.
There is no periodic resume-contention query. Size database connection limits
for this additional connection per Northstar process and treat a repeatedly
restarting listener as a readiness failure; its supervisor rebuilds the
dedicated listener without borrowing a request-pool connection.

Entity-capability processing has a separate in-memory authority model. Every
accepted available full JID owns one exact XEP-0115 observation; verified MIX
flags and the complete bounded `+notify` node list stay with that observation.
The raw disco response and cross-resource summary cache are optional
accelerators, so cache TTL/eviction can cause a new query or proxy miss but
cannot suppress OMEMO/PEP/MIX interest. Pending effect bits likewise remain on
the observation. The bounded dispatcher carries deduplicated wake hints only;
on hint saturation, task failure or worker restart it reconstructs due work
from those bits, alternating local and federated queues. Saturation and restart
set an immediate rescan event; failed effects retain an exact exponential
`retry_at`, and the worker sleeps until the earliest retry or pending-IQ expiry
instead of polling. These deadlines affect latency, not ownership or the number
of retained attempts.

Federated observation admission is enforced before routing the remote
presence: at most 8,192 remote resources globally and 2,048 per domain are
accepted by one process, with independent byte budgets for current summaries
and optional cache material. The current code budgets 64 MiB for
observation-owned summaries, 16 MiB for cached semantic summaries and 16 MiB
for optional raw disco XML (up to 4,096 cache keys). Over-budget remote
presence receives `resource-constraint`; summary pressure retains pending
verification rather
than recording a negative capability answer. Local observations are bounded by
the C2S connection admission. Monitor
`xmpp_caps_effect_queue_saturated_total`,
`xmpp_caps_effect_failures_total` and
`xmpp_caps_effect_latency_seconds`; sustained growth indicates scheduler,
transport, database or peer pressure even though a saturated hint is not a
lost semantic operation. A full exact local output queue disconnects that
transport, allowing normal XMPP recovery instead of reporting a successful
disco or PEP delivery that never entered the socket path.

An explicit XEP-0334 `no-store` message to a local recipient bypasses MAM,
transient spool and offline storage. Northstar attempts volatile local and
cross-node online delivery and returns `wait/service-unavailable` only if no
online route accepts it. A members-only direct MUC invitation still rejects the
hint because affiliation and invitation delivery require one durable state
transition. Cross-domain `no-store` requires an existing authenticated
S2S/bidirectional route, waits for its bounded socket write and never enters the
durable S2S outbox; absence, saturation or timeout fails closed with
`wait/service-unavailable`.

`xmpp_online_queue_durable_acceptances_total` counts messages crossing that
database-fenced queue path, including delivery performed by a cluster receiver.
`xmpp_online_queue_volatile_acceptances_total` counts local volatile queue paths
such as explicit `no-store`, headlines, Carbons and post-commit notifications.
These are path counters rather than persistence proofs. Cluster protocol v9
carries the exact durable fence and receiver-side payload binding explicitly;
unsafe volatile/durable combinations from legacy peers fail closed instead of
inferring ownership from a stanza ID. Both are cumulative acceptance counters,
not loss counters; correlate them with
unclean exits, replay volume, receipts and Stream Management acknowledgements.
Members-only direct and mediated MUC invitations use the same durable handoff:
affiliation and the pending local row, or affiliation and the federated outbox
row, commit together. A crash can duplicate the stable ID at least once, but
cannot deliver an invitation without its matching membership permission.

Retention and foreground TTL/capacity cleanup lock candidate offline rows and
skip every replay claim, SM sequence owner and BOSH response owner, including
an expired BOSH lease until replay performs its atomic handoff. The generic
offline-spool admin clear returns `409 Conflict` while such ownership exists;
end or recover the owning sessions and retry. Account deletion is a separate,
explicit destructive lifecycle and may cascade its owned delivery state.

Migration `0079` binds an offline queue row to a keyed XEP-0359/fallback
identity and payload MAC. While content is queued, its admission marker follows
the configured offline retention; after delivery, the database trigger replaces
that deadline with an exact 30-day replay-grace tombstone. This blocks an
ordinary client retry from creating a second offline row, but it does not turn
the later socket write, Carbon fanout or recipient processing into exactly-once
delivery. Clients should preserve `origin-id` and deduplicate where the user
experience requires it.

Migration `0080` extends that identity graph to the transient C2S spool. Its
foreign key and delete trigger ensure there is always either a pending row or a
completion tombstone; a crash cannot leave an accepted identity with neither
recovery route. Migration `0104` irreversibly drops the historical exact
payload column: a delivery-only tombstone now retains a purpose-separated HMAC
and non-secret key-generation ID for collision-resistant replay comparison. It
is purged after a fixed 30-day grace even when MAM/offline retention is
disabled. The remaining write-before-delete ambiguity can produce a duplicate
with the same stanza ID, never a newly minted identity.

Migration `0097` makes independently retained sender and recipient MAM copies
members of that same recovery graph. Expiring one account's archive now clears
only that projection; it cannot cascade-delete the admission while the other
MAM copy, transient C2S row or S2S outbox still exists. Every projection-ending
trigger refreshes `delivery_completed_at`, and admission cleanup requires all
four projection references to be `NULL`. Consequently only the bounded keyed
content identity is retained while a recovery owner exists and for the fixed
30-day replay grace after the final owner ends; plaintext is not copied into
the admission table, and the identity is not retained indefinitely after all
delivery/history state is gone.

Migration `0098` repairs and pins the legal-hold trigger boundary introduced
by `0087`. Permitted `UPDATE` operations now return PostgreSQL's `NEW` row
instead of silently replacing it with `OLD`; this is required for offline/SM/
BOSH delivery claims and every other mutable operational fence. Deletes still
return `OLD`, protected payload changes still fail with SQLSTATE `55000`, and
all legal-hold/retention and offline-admission trigger routines remain
`SECURITY INVOKER` while resolving application relations only through their
quoted installation schema. The migration changes neither routine ownership
nor ACLs.

Migration `0099` applies the same caller-independent rule to every
application-owned SQL/PL/pgSQL function present in the installation schema.
It excludes PostgreSQL system/extension objects, fails if an application
function is not migrator-owned, and verifies that `SECURITY DEFINER`, ACL,
owner and non-path configuration are unchanged after pinning. No current
Northstar function intentionally addresses a caller-selected or temporary
schema, so the release has no search-path exemption list. A future function
that lacks the fixed catalog/application/temporary order fails the isolated
migration catalog gate.

PubSub and PEP independently cap nodes and total persisted payload bytes per
owner. These defaults protect service availability; tune them only with
PostgreSQL and disk alerts in place. A retention change applies to existing data
on the next pass, so take and verify a backup before reducing retention days.

## Passkeys

The development branch adds optional Passkeys to the Web client. After applying
migration `0145` and reconciling grants, users can add a key in **Settings →
Passkeys** and use it on the login page. Password login remains available for
account recovery and other XMPP clients. Adding or removing a key requires the
current password. Removing one signs out all sessions; changing a password does
not remove registered Passkeys.

Set `PUBLIC_URL` to the exact HTTPS origin users visit and keep the hostname
stable: it is the WebAuthn RP ID. HTTP is supported only for localhost development.
Aliases and subdomains are not accepted as alternate origins. WebAuthn requires
user verification, such as a device PIN or biometric unlock. Credentials contain
public keys; authenticator private keys never reach Northstar.

Challenges expire after five minutes and can be submitted once. A cancelled or
interrupted ceremony must be started again. An account may have ten Passkeys.
Anybody can start a login for a name, so such a start is never refused for the
number of active challenges: the newest 128 of an account and 4,096 of the
deployment stay and older ones are replaced. Challenges for adding a key are
counted apart, four for an account and 4,096 for the deployment. Login and
key-management starts share the existing login abuse limits. A login start
for a name without an account or without Passkeys gets options of the same form,
with credential IDs derived from the name and the dummy-SCRAM secret; they
cannot sign in. Changing that secret changes them. Successful login
issues an API session and a device-bound FAST credential for XMPP. The browser
keeps both in memory and discards them at logout.

Passkeys protect against phishing through RP ID and Origin verification. They
do not expose a TLS exporter to JavaScript, replace HTTPS or prevent same-origin
script compromise. OMEMO device keys remain independent of login credentials.

### Forgotten passwords

An administrator sets a new password with the button on the administration page
or with `POST /api/v1/admin/users/{id}/password` and an `Idempotency-Key`. The
body is `{"password":"..."}` with 10 to 1,024 bytes; the response is `202` with
the operation that disconnects the sessions of the account. The change ends API
bearers, FAST tokens and resumable streams, and it is recorded as
`admin.user.password.change` without the password. Passkeys, encryption keys,
messages and contacts stay. Administrators cannot reset their own password this
way: they change it in their settings, which asks for the old one.

If nobody can sign in as administrator, run this on the host. It uses the
migrator credentials, like `admin promote`:

```sh
docker compose run --rm migrate admin reset-password USERNAME
xmpp-server admin reset-password USERNAME   # without Compose
```

It prints a new random password once, ends the sessions and records
`operator.user.password.reset`. Connected streams end within 20 seconds.
Disabled accounts and accounts being deleted are refused.

### Compromised accounts

Changing a password keeps the account's Passkeys and any OMEMO device transfer
that has not been consumed. Disabling an account blocks their use and keeps
them, so re-enabling restores them. When an account may be compromised, an
administrator calls `POST /api/v1/admin/users/{id}/revoke_credentials` with an
`Idempotency-Key`. [Migration
`0170`](../migrations/0170_account_compromise_revocation.sql) adds the
capability behind it. In one transaction it advances the account's credential
generation, which ends API bearers, FAST tokens and resumable streams as a
disable does, deletes every Passkey and pending Passkey ceremony, and revokes
every unconsumed OMEMO transfer, whose source poll capability then lasts at
most 24 hours. The response is `202` with the session-cleanup operation that
disconnects streams authenticated before the revocation. The password, the
enabled and administrator flags, consumed transfers and the consumed-generation
high-water mark do not change: [reset the password](#forgotten-passwords) or
disable the account separately. An administrator cannot name the account authorizing the request.
The audit log records `admin.user.credentials.revoke` with the number of
Passkeys and transfers removed.

## Authentication key separation

Normal and clustered deployments require two distinct owner-only authentication
key files. `FAST_TOKEN_SECRET_FILE` authenticates and encrypts XEP-0484 token
state. `DUMMY_SCRAM_SECRET_FILE` independently derives stable, account- and
mechanism-specific dummy salt/verifier material for unknown or unusable accounts,
so those clients complete the same SCRAM wire shape and work factor before the
uniform authentication failure. Dummy credentials can never authenticate.

Generate both with `scripts/create-production-secrets.sh` and mount the same
pair on every node serving one XMPP domain. Never copy, reuse, or derive either
file from the other, from a database password, or from another capability. The
generator and production preflight reject exact reuse. Rotating the FAST key
revokes issued FAST tokens. Rotating only the dummy-SCRAM key changes synthetic
failure transcripts and has no user credential or token migration effect.

There are separate explicit development-only ephemeral switches. Each is
accepted only without Redis, with every listener on loopback and a reserved
`localhost`, `*.localhost`, or `*.test` domain. Enabling one switch does not
authorize or generate the other capability. Do not use either ephemeral mode
for persistent or externally reachable deployments.

## Federation credentials

SASL EXTERNAL with PKIX domain verification is preferred. XEP-0220 Dialback is
an interoperability fallback and still requires TLS plus a fresh authoritative
callback. Generate `/etc/northstar/secrets/dialback_secret` (or the selected
external equivalent) with `scripts/create-production-secrets.sh` and mount the
same value on every node serving one XMPP domain. Rotating it can invalidate in-flight Dialback
verification, so rotate during a controlled reconnect window.

Federation discovery bounds every DNS lookup, SRV answer, address set and final
candidate list. Northstar preserves SRV priority/weight ordering, races IPv6 and
IPv4 addresses within the selected endpoint group with a 250 ms stagger, and
caps both per-worker and process-wide connection attempts. Authenticated inbound
streams have a five-minute idle-read deadline; negotiated XEP-0478 limits expose
that deadline and the enforced serialized-stanza limit. Before a peer has
authenticated, one of its XML elements may have 64 KiB at most. The features of
an encrypted stream that offers Dialback announce 1 MiB nevertheless, because a
peer that uses Dialback receives no other announcement. A peer stream error is
consumed and logged even on a unidirectional outbound stream, while a stanza sent
in the reverse direction without negotiated XEP-0288 terminates that stream.

`MAX_S2S_CONNECTIONS` counts inbound and outbound federation connections and
Dialback callbacks together. Inbound connections use at most three quarters of
it, and those from one IPv4 address or one IPv6 /64 network at most one eighth,
but at least four, so that outbound connections always find room. Further
connections are closed at once and logged at debug level. An inbound connection
that has not authenticated a domain ends after 60 seconds. A Dialback callback
ends after 30 seconds; at most 64 run at a time, eight of them for one address.

The PostgreSQL S2S outbox survives worker and process restart, preserves the
head-of-line order for each remote domain, and retries expired claims. At first
admission every message receives one server-authoritative XEP-0359 `stanza-id`
derived from its outbox UUID; the stored bytes, including that identity, are
reused unchanged on every retry. Northstar inbound admission suppresses exact
replay of this identity. RFC 6120 does not acknowledge application stanzas:
Northstar completes a row after its socket write succeeds, and a crash after
that write but before database completion can still deliver it again to an
arbitrary peer. This is deliberately at-least-once, not exactly-once. Make
downstream processing idempotent and monitor expiry/permanent-failure metrics;
no server-side ID proves that an unacknowledged peer processed a write.

Failed attempts are repeated after a growing pause of up to
`S2S_OUTBOX_RETRY_MAX_SECONDS`. When the remote domain authenticates a
connection to this server meanwhile, its oldest row is tried at once. Members of
a room that belong to another server keep their place while no connection to that
server exists. They lose it when a row for that domain failed nine times, about
15 minutes with the defaults, and are told with status 333 when their server can
be reached again. Failures of this server itself, such as an exhausted
`MAX_S2S_CONNECTIONS` or a shutdown, are repeated too but do not count.

A domain that does not exist is not waited for. When DNS answers three attempts
in a row with NXDOMAIN, for both SRV names and for the domain itself, its waiting
stanzas return to their senders with `remote-server-not-found`. A time-out, a
failing name server or a domain without records is not such an answer.

### DNSSEC and DANE

`FEDERATION_DANE_MODE` accepts `off` (the default), `opportunistic` or
`required`. Northstar's Hickory resolver performs local DNSSEC validation; it
does not trust an upstream AD bit. A DANE policy is bound to the exact secure
SRV relationship, terminal A/AAAA address selected for the socket and TLSA
owner at the selected target and port. Only DNSSEC-secure TLSA usage 1
(PKIX-EE) and usage 3 (DANE-EE), with full-certificate or SPKI selection and
exact/SHA-256/SHA-512 matching, enter the implemented RFC 7712 profile.

Usage 1 retains ordinary PKIX path, time, EKU and XMPP reference-identity
validation in addition to the TLSA match. Usage 3 uses the secure TLSA record as
the identity and validity authority, but still rejects malformed or weak leaf
keys and requires a successful TLS `CertificateVerify` signature. A secure
positive TLSA RRset containing only unsupported usage/selector/matching data is
an error rather than a silent PKIX downgrade. `required` rejects insecure or
missing SRV/address/TLSA proof and cannot be combined with test address
overrides or XEP-0487 endpoint discovery.

The repository contains deterministic policy/unit fixtures. That is automated
local evidence only. Before enabling `required`, run
`scripts/federation-external-preflight.sh` from an independent network and
verify the authoritative DNSSEC chain, both XMPP SRV services, every TLSA owner,
served certificate and IPv4/IPv6 path. Do not enable it on the strength of a
local resolver cache or a hosts-file test.

### Certificate revocation

`TLS_OCSP_RESPONSE_PATH` optionally staples an operator-supplied DER OCSP
response for Northstar's own server certificate on C2S and inbound S2S TLS
listeners. The configured chain must include the leaf's issuer. Loading checks
the responder's signature and authority against that issuer, the exact leaf
identity, `good` status, `thisUpdate`, `nextUpdate`, and a maximum seven-day
validity interval. An invalid file fails startup or reload; a rejected reload
keeps the previous TLS snapshot. Once its staple expires, that snapshot refuses
new handshakes until a valid response is loaded. TLS session resumption is
disabled while this strict profile is active so it cannot bypass the expiry
check. Renew the local response before `nextUpdate`, then use the authenticated
TLS reload. For Compose, put the response in `certs/trust/server.ocsp.der` and
set `TLS_OCSP_RESPONSE_PATH=certs/trust/server.ocsp.der`; that directory is
mounted read-only in the container.
Northstar does not fetch OCSP responses or certificate-supplied AIA URLs.
This setting does not control remote S2S peers. Set
`FEDERATION_OCSP_STAPLE_REQUIRED=true` to require a fresh, verified staple for
outbound PKIX-authenticated S2S connections. Missing, stale, revoked, malformed
or wrong-leaf responses fail the handshake. The peer must send its leaf issuer
certificate in the TLS chain; no online issuer or responder lookup occurs.
This setting also prevents an XEP-0487 key pin from bypassing PKIX revocation.
DNSSEC-authenticated DANE-EE retains its independent trust policy and does not
inherit CA revocation checks. The default is `false` for interoperability with
peers that do not staple.

`FEDERATION_CRL_PATH` applies one bounded local PEM CRL bundle to outbound S2S,
inbound S2S client-certificate verification and XEP-0487 HTTPS. The separate
`C2S_CLIENT_CRL_PATH` protects SASL EXTERNAL client certificates and requires
`C2S_CLIENT_TRUST_ROOT_CERT_PATH`. For each concrete presented chain, every
non-root certificate must have a known, correctly signed and unexpired
authoritative CRL; incomplete coverage, a bad signature or stale applicable CRL
fails that chain closed. Malformed, duplicate, same-issuer ambiguous or oversized
PEM/DER is rejected at load: publish exactly one current full CRL per issuer.
The bundle is limited to 64 CRLs and an 8 MiB file.

Northstar never downloads a certificate-supplied CRL or AIA URL. Replace CRLs as protected regular files and invoke the
same authenticated atomic TLS reload used for certificate rotation. A rejected
reload leaves the complete prior TLS/CRL snapshot active; an accepted reload
increments a process-local monotonic TLS generation and gives all new handshakes
the new snapshot. It also re-evaluates the complete DER chain retained for each
live C2S SASL EXTERNAL, inbound S2S SASL EXTERNAL and outbound S2S SASL EXTERNAL
session. Only the exact `webpki::Error::CertRevoked` classification from the
new applicable CRL policy cancels that connection. Certificate expiry, normal
renewal, changed roots, missing/inapplicable CRLs and every other validation
failure do not cause a blanket kick. A C2S password/SCRAM/FAST session and an
S2S Dialback session are not added to the registry merely because a certificate
was presented during TLS.

The material-swap/registration edge is serialized. An EXTERNAL authentication
which completes after activation evaluates the new snapshot before it can enter
the registry; the reload sweep therefore handles only entries which were live
at activation. Chain verification runs outside the registry mutex so a large
sweep does not block unrelated connection teardown.

The CRL parser validates bounded RFC 5280 structure at load. Signature,
authority, freshness, chain and EKU are validated when an applicable peer chain
is checked; do not describe reload as globally proving every CRL against every
possible issuer. XEP-0487 SPKI pins cannot override a configured federation CRL
failure. RFC 7673 DANE-EE deliberately replaces PKIX, so a pure DANE-EE chain
does not acquire CA-CRL semantics; PKIX-EE continues through the CRL-aware PKIX
path. Test renewal and explicit revocation with the deployment CA before relying
on it—generated fixtures do not prove that an operator's CRL publication or
rotation works.

Per-drain audit fields identify the peer leaf certificate retained for that
connection. Because the configured policy checks the complete non-root chain,
an explicit `CertRevoked` can instead refer to an intermediate; webpki does not
expose which chain member caused that classification. Use the CA's CRL and the
retained leaf issuer/serial/fingerprint correlation rather than interpreting
the logged leaf serial as proof that the leaf itself was listed.

XEP-0487 host metadata remains experimental even though candidates are fetched
over bounded HTTPS and selected only after IP/SNI/pin, certificate and
XMPP-stream validation. Remaining federation assurance boundaries include
broad independent-server interoperability, live public IPv6, OCSP/AIA and
general multi-domain stream multiplexing.

## Experimental Redis control plane

Redis is optional and is not part of the single-node trust base. Configure
exactly one of `REDIS_URL` and `REDIS_URL_FILE`; the file-backed form avoids
placing credentials in ordinary environment configuration. Plain `redis://` is
accepted only for loopback. Any remote Redis endpoint must use `rediss://` with
hostname verification. `REDIS_TLS_CA_CERT_PATH` installs a bounded private CA;
`REDIS_TLS_CLIENT_CERT_PATH` and `REDIS_TLS_CLIENT_KEY_PATH` must be supplied as
a pair when mTLS is required. URL fragments, insecure remote schemes and TLS
files paired with a non-TLS URL are rejected at startup.

Grant the Redis application ACL `+role` as well as the namespaced command set.
The connection pool checks `ROLE` on every checkout and rejects a reachable
replica. This check does not select a new primary; the endpoint remains the
configured `REDIS_URL`, and a split-brain old primary can still report itself
as writable. Keep cluster mode experimental until the failover gate is proven.

TLS authenticates and encrypts the Redis connection; it does not authenticate
the process which authored a Pub/Sub value and does not make Pub/Sub durable.
Redis mode therefore also requires a stable `CLUSTER_NODE_ID`, a protected
file-only Ed25519 private key and an exact peer public-key/command ACL. Protocol
v8 signs the namespace, source/destination/channel, command kind, IDs, time
window, payload digest, key generation and the independent process-instance
fence. PostgreSQL authorizes current/previous keys and the single live
key-bound UUID/instance epoch. A Redis-only publisher cannot inject a command.
See [CLUSTERING.md](CLUSTERING.md) for configuration and the mandatory
prepare/activate/retire key rotation.

Choose `CLUSTER_FAILURE_POLICY=fail_closed` or `durable_direct_only`. Both make
readiness fail and reject bind/resume, MUC/admin mutation and transient traffic
after a control-plane failure. `fail_closed` rejects every new cluster
operation and requests supervised shutdown after the bounded safety lease.
`durable_direct_only` may continue only bounded PostgreSQL-spooled ordinary
direct admission while PostgreSQL key/instance authority remains healthy; it
does not exit merely because a Redis outage outlasts the safety lease.
PostgreSQL authority loss is an immediate fail-fast condition for either
policy. Redis recovery is insufficient by itself: peer authority, node lease,
full-JID ownership, MUC occupant epochs and a newer listener generation must
reconcile in order before readiness returns.

Classify failure behavior before setting an availability objective:

- storage-eligible ordinary direct messages have a PostgreSQL recipient
  spool/offline fallback; the remote node reconstructs the durable fence before
  its socket write;
- explicit `no-store`, signal-only messages, MUC messages/presence, ordinary
  presence and Carbons use volatile cross-node delivery and can fail, be lost,
  or converge only after later state;
- mutation-caused PubSub/PEP notifications use the PostgreSQL recipient-snapshot
  outbox; PubSub digests and S2S/component deliveries retain their own durable
  projections;
- Generic PubSub routes same-domain remote-node subscribers through Redis and
  remote-domain subscribers through authenticated S2S. Redis is not the
  federation transport.

Alert on every non-healthy cluster state and signed-envelope authentication or
replay rejection. During clean shutdown Northstar stops and drains signed
publication before expiring its exact database instance lease. If draining
times out, it leaves the lease to expire naturally rather than release a fence
under a possibly in-flight command. The feature remains Experimental until the
target Redis/PostgreSQL topology passes asymmetric partition, managed failover,
rolling-version and capacity qualification.

## External components

External components are disabled by default and bind to `127.0.0.1:5347` when
enabled. Copy `deploy/components.example.json` to the ignored
`deploy/components.json`, assign each component an exact domain/alias list, and
set exactly one of `secret_file` or `secret`. The configuration and mounted
secret must both be non-symlink regular files, owned by the Northstar process,
with mode `0400` or `0600`; `secret_file` is the production choice and must
contain 32–4096 random bytes. An inline secret is accepted for protected local
or test configuration and is retained only in zeroizing memory. Configure
`COMPONENTS_CONFIG_FILE` and then set `COMPONENTS_ENABLED=true`. Restart
Northstar to activate secret rotation.

Prefer the TLS-required XEP-0225 compatibility profile only when the component
actually supports it, and remember that XEP-0225 is Deferred and not a
recommended production replacement. XEP-0114 has no transport encryption: keep
its accept listener on loopback or carry it over a separate mutually
authenticated private transport. Connect mode is also XEP-0114; use a trusted
private endpoint. Public resolved addresses are rejected unless that profile
sets `allow_public_connect=true`, which is an explicit operator risk decision.
Never publish port 5347 directly.
Duplicate domains, unconfigured aliases, forged stanza origins, oversized XML
and excessive connections are rejected rather than forwarded. Component-bound
stanzas enter the same bounded PostgreSQL outbox as federation traffic before
the client operation is accepted. The node owning a component socket claims
only that socket's bound domains, in per-domain order; an offline component, a
full wake queue, process termination or component disconnect therefore leaves
the row available for retry until its configured expiry. The maintained
`component-runtime-wsl` suite kills Northstar after admission, restarts it on
the same schema, and drains through both XEP-0114 and XEP-0225.

Neither component protocol provides an application-stanza acknowledgement.
Northstar completes a row after the socket write succeeds. A failed write
releases the current and remaining claimed rows for retry, but a process or
network failure around a successful write is inherently ambiguous and can
duplicate delivery. Message rows keep one server-authoritative XEP-0359 ID on
every retry. This is not an end-to-end exactly-once or acknowledged delivery
guarantee. Monitor outbox expiry/permanent-failure counters and make component
handlers deduplicate that stable ID.
Client-originated routes to configured component domains remain available when
Internet federation is disabled, but component credentials never grant an
inbound S2S peer authority for that domain.

## TLS certificate and reload operations

For local development only, `scripts/generate-development-certificate.sh`
creates a 30-day, visibly development-only self-signed localhost certificate at
the application's default certificate paths. A public deployment must use a
non-self-signed certificate for the real XMPP domain. On WSL paths under
`/mnt/c`, `stat` can report permissive modes because DrvFS maps Windows ACLs;
that is not acceptable evidence for a Linux production host. The production
preflight requires a native Linux key file with mode `0400` or `0600`.

Northstar enables TLS 1.2 and TLS 1.3 using rustls' AEAD/forward-secret suites.
TLS 1.2 requires Extended Master Secret on both client and server connections;
legacy peers without EMS cannot connect. rustls does not support TLS
renegotiation. At startup and reload Northstar bounds and strictly parses
the PEM files, rejects symlinks, multiple/private PEM objects in the wrong file,
duplicate or oversized chains, expired/not-yet-valid certificates, CA leaves,
wrong key usage or EKU, missing/wrong SANs, weak RSA/EC keys, weak signatures,
key mismatch, and an untrusted public-domain chain. RSA, supported ECDSA and
Ed25519 leaf keys are accepted after the same chain/profile validation. Trust
validation is deliberately independent from channel-binding capability: when
the certificate signature has no single RFC 5929 digest (for example
Ed25519), Northstar omits `tls-server-end-point` and advertises only the live
connection's `tls-exporter` when rustls successfully derives it. SCRAM-PLUS and
FAST never advertise or substitute a binding which is unavailable.

Self-signed trust is confined to IANA-reserved development names (`localhost`,
`*.test`, `*.invalid`, and example names). Production uses the WebPKI root set;
an explicitly configured `FEDERATION_EXTRA_ROOT_CERT_PATH` is loaded into the
same atomic TLS snapshot for controlled private-PKI federation. Its certificates
must be currently valid CA certificates with certificate-signing key usage.

On a Compose host, `sudo sh scripts/install-certificate.sh FULLCHAIN KEY` does
everything in this section: it verifies the certificate, writes it into the two
mounted files and signals the server. It also works as a certbot deploy hook;
see [installation](INSTALL.md#4-certificate). The rest of this section explains
the reload and is needed for other deployments.

Certificate reload is fail-safe and atomic across C2S STARTTLS, C2S Direct TLS,
S2S STARTTLS, S2S Direct TLS, outbound S2S client authentication, federation
trust roots, and RFC 5929 channel-binding data. Build the new full chain and key
as protected regular temporary files, validate them with:

```sh
sh scripts/verify-production-certificate.sh /secure/new-fullchain.pem /secure/new-key.pem example.org
```

Then replace the configured regular files with same-filesystem renames and send
`SIGHUP` to the server process, or call the authenticated
`POST /api/v1/admin/tls/reload` endpoint. The files of a container that mounts
them one by one must be overwritten in place: after a rename the container still
sees the old file. In a container send the signal with
`docker compose exec -T xmpp sh -c 'kill -HUP 1'`: after `docker kill` or
`docker compose kill`, whatever the signal, Docker treats the container as
stopped by hand and does not start it again after a reboot. The server logs
`loaded the TLS certificate again after SIGHUP`, or the reason why it kept the previous one. Concurrent reloads are serialized. A read race, mismatch, or validation failure increments
`xmpp_tls_reload_failures_total` and leaves the complete previous in-memory
identity active. Monitor `xmpp_tls_certificate_seconds_until_expiry`; the
included alert fires at 14 days. Existing connections keep the cryptographic
keys negotiated at their handshake. Reload does not attempt an impossible
in-place TLS rekey, but it does close the exact registered SASL EXTERNAL
connection when the new applicable CRL explicitly revokes its retained peer
chain. The durable operation target result records previous/current generation,
number checked and per-direction drain counts; structured security logs add the
connection UUID, leaf issuer, serial, SHA-256 fingerprint and handshake
generation for each drain.

The verifier uses the host trust store and requires at least 30 days remaining.
It never accepts encrypted key files (which could open an interactive prompt),
never includes key bytes in diagnostics, and is covered by generated bad-chain,
wrong-domain, weak-key, mismatch, permission and symlink regression cases.
For the supplied Compose deployment, install the private key as a regular file
owned by `10001:10001` with mode `0400` or `0600`; file-backed Compose secrets
and bind mounts cannot remap a host file's ownership. The certificate chain may
be root-owned and readable, but must not be group/world writable.

## Metrics and alerts

The base counters cover connection totals, active client resources, stanza
traffic, authentication failures, routing, federation, abuse controls,
moderation, and PEP item activity. Runtime gauges additionally expose:

- PostgreSQL availability, probe duration, pool size, idle connections, and
  configured maximum;
- resumable Stream Management sessions and current MUC occupants;
- active inbound federation streams and outbound federation workers;
- current TLS generation and active certificate-authenticated sessions split
  across C2S, inbound S2S and outbound S2S, plus cumulative CRL rechecks and
  exact revoked-session drains. A non-zero
  `xmpp_tls_revocation_recheck_inconclusive_total` means the new snapshot could
  not prove an active chain revoked or valid (for example, changed trust or a
  bad/inapplicable CRL); that stream is deliberately retained, while new
  handshakes continue to fail closed under the configured policy;
- durable federation/component outbox rows, bytes, due heads, leases, oldest
  age, configured capacity, retry/loss counters, and component backlog;
- challenge and message-admission capacity, cleanup/backend failures, accepted
  offline retry identities, durable and volatile online queue acceptances, and
  slow-client disconnects caused by durable outbound queue saturation;
- PubSub/PEP event-outbox rows/bytes, retries, lease loss, dead letters and
  capacity rejections. Any dead letter or capacity rejection is release- and
  operations-significant; see `PUBSUB_EVENT_OUTBOX.md`;
- shared-upload promotion, stage deletion, object deletion and terminal
  cleanup outcomes; credential-refresh, manifest-scrub and integrity failures;
  and the durable storage/cleanup queue depths, dead-letter count, persistent
  scrub-failure count, capped due cleanup/scrub obligations and their oldest
  overdue age. These gauges are
  refreshed by the supervised worker rather than by `/metrics`. Any integrity
  failure is critical: preserve the PostgreSQL locator and immutable object
  evidence, stop promotion for the affected namespace and investigate before
  retrying or deleting anything. A nonzero dead-letter or persistent scrub
  failure requires fenced reconciliation rather than a blind queue reset. It
  raises an alert but does not change readiness;
- pending reports, appeals and invitations, including stricter appeal abuse
  decisions, so moderation queues and deliberately delayed work are visible;
- Redis connection/maintenance failures and legacy cross-node payload use when
  the experimental control plane is enabled;
- pending, running, and indeterminate administrator operations plus the age of
  the oldest active operation. An indeterminate operation has crossed its point
  of no return and then either lost its worker lease or received an executor
  error whose post-effect outcome could not be proved. It must be reconciled
  from external evidence, never blindly retried or reported as a definite
  failure;
- process uptime and background-maintenance failures;
- rows deleted from personal MAM, MUC MAM, and offline queues, plus dedicated
  retention-cleanup failures;
- TLS certificate expiry and rejected atomic reloads.

Start the optional local monitoring stack with:

```sh
sudo install -d -o root -g root -m 0700 /etc/northstar
sudo env NORTHSTAR_SECRET_DIR=/etc/northstar/secrets \
  sh scripts/create-production-secrets.sh
sudo docker compose --profile monitoring up -d
```

The root-only generator is deliberate. Its pre-created parent and every
ancestor must be non-symlink, root-owned and non-replaceable; it locks the
parent before creating or validating anything below it. Compose uses bind mounts for file-backed
secrets and cannot remap ownership, so it installs each mode-`0600` secret with
the numeric owner of its pinned consumer image: Northstar `10001:10001`,
PostgreSQL `70:70`, and Grafana `472:0`. Review those identities whenever an
image digest changes. Do not relax the files to `0644` to make a container start.

Prometheus and Grafana bind only to host loopback by default. Publishing either
UI through Caddy requires a separate authentication and authorization decision.
The included Prometheus rules have no receiver; configure Alertmanager or a
managed alert receiver before relying on them.

## Release artifacts and Compose image selection

Linux AMD64 is the supported production baseline. The tag workflow prepares a
complete `northstar-0.3.0-linux-amd64.tar.gz` distribution and a raw
`northstar-0.3.0-linux-amd64` ELF binary. It also prepares a complete
`northstar-0.3.0-windows-amd64.zip` and raw
`northstar-0.3.0-windows-amd64.exe`, but Windows is a development/evaluation
target, not a production baseline. A raw binary lacks the matching Web client,
Swagger UI, configuration example and license notices; operate from a complete
archive or place those matching-tag files beside it.

A successful version-tag run publishes the three GHCR images, generates
`SHA256SUMS`, GitHub build provenance and `IMAGE_DIGESTS`, then creates or
updates a **draft** GitHub Release. Pushing the tag is therefore
publication-sensitive even though the GitHub Release remains private. Do not
treat an unreviewed draft, a dry-run artifact, or a hash from a different run as
release evidence. The exact values exist only after the tag workflow succeeds.

For a source build, set `NORTHSTAR_VERSION=0.3.0` and set
`NORTHSTAR_VCS_REF` to the exact release commit in the ignored `.env` before
invoking the base Compose file. The build installs OCI
source/revision/version/license labels and copies `LICENSE` plus
`THIRD_PARTY_NOTICES.md` into every Northstar image. The default `unknown`
revision is development-only and must fail the operator's artifact review.

For registry deployment, use Docker Compose `2.24.4` or newer and merge
`deploy/docker-compose.release.yml`. It removes the local `build:` definitions
with `!reset` and maps five services to three Linux AMD64 GHCR images:

| Services | Version-tag reference |
|---|---|
| `migrate`, `xmpp` | `ghcr.io/takanashi-tetsuya/northstar:0.3.0` |
| `database-grants` | `ghcr.io/takanashi-tetsuya/northstar-database-grants:0.3.0` |
| `backup`, `restore` | `ghcr.io/takanashi-tetsuya/northstar-backup:0.3.0` |

Tags select a version but are registry references, not retained deployment
evidence. After reviewing the successful tag run, copy the three exact
`name@sha256:digest` lines from `IMAGE_DIGESTS` into the corresponding
`NORTHSTAR_SERVER_IMAGE_REF`, `NORTHSTAR_DATABASE_GRANTS_IMAGE_REF`, and
`NORTHSTAR_BACKUP_IMAGE_REF` values in the protected deployment `.env`.

```sh
docker compose -f docker-compose.yml -f deploy/docker-compose.release.yml \
  --profile backup --profile restore config --quiet
docker compose -f docker-compose.yml -f deploy/docker-compose.release.yml \
  --profile backup --profile restore pull
docker compose -f docker-compose.yml -f deploy/docker-compose.release.yml up -d
```

Inspect the rendered configuration before pulling: every Northstar service must
have the reviewed digest reference and no `build:` key. Re-run the render after
any `.env`, Compose or digest change.

## PostgreSQL privilege separation

The production Compose topology never runs the application as the PostgreSQL
image superuser:

| Identity | Lifetime and capability |
|---|---|
| `northstar_bootstrap` | PostgreSQL-container trust boundary only; the sole Northstar superuser. It creates/reconciles workload roles and is never mounted into `migrate`, `xmpp`, `backup`, or `restore`. |
| `northstar_migrator` | One-shot schema owner. It is `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOREPLICATION`, and `NOBYPASSRLS`; only `xmpp-server migrate` and an explicitly stopped restore receive its URL. |
| `northstar_runtime` | Long-lived, non-owner application identity. It has no database/schema `CREATE`, cannot alter ownership or disable triggers, and has SELECT-only access to `users`; all account-authority writes use the exact migration-0108 command allowlist. It starts only after a read-only migration/checksum, RFC 7622 marker, role and ACL attestation. |
| `northstar_storage` | Dedicated `CONNECTION LIMIT 16` login for upload lifecycle and reconciliation. It has no direct table or sequence privileges and executes only reviewed owner-held upload routines. Disabled-upload mode opens no storage pool. |
| `northstar_commands` | Long-lived, non-owner command identity with `CONNECTION LIMIT 8`. It has no relation or sequence privileges and may execute only the canonical owner-held XEP-0133 command-session functions. The server gives it an isolated four-connection pool so command work cannot consume the runtime pool. |
| `northstar_backup` | Read-only logical-backup identity. It can connect and select tables/sequences, but cannot write, allocate sequences, execute application routines, create objects, change roles, or terminate sessions. |

On an empty `postgres-data` volume, the official image executes
`deploy/postgres-init/010-northstar-roles.sh`. The script reads independent
password files, transfers database/schema ownership to the migrator, and enters
the empty-database `bootstrap` phase: `PUBLIC` and every workload have zero
capability, and global plus schema-local future-object defaults are owner-only.
The one-shot Compose `migrate` service then applies SQLx and RFC 7622 migrations.
For this release the exact manifest contains 163 files from `0001` through
`0164`, with `0021` as the sole intentional numbering gap. `0114` and `0115`
remain the stopped-upgrade privilege-separation boundary, but they are not the
end of the accepted ledger: `database-grants` requires every checked-in row
through `0164`, with the exact SQLx description and SHA-384 checksum, before it
grants reviewed current objects. The `xmpp` service receives independent
`runtime_database_url`, `storage_database_url`, and `command_database_url`
secrets; none of these identities may attempt DDL. Pending, failed, unknown,
duplicated, missing or checksum-drifted
migrations and incomplete identity canonicalization all stop startup before
listeners open.

Migration `0146` adds the disabled-upload state probe without granting runtime
access to upload tables. Migration `0147` completes the storage-role cutover.
Migration `0148` extends the cluster MUC operation ledger for administrative
batches and the existing subject operation. Deploy it before enabling batch
writers so every node can render their events. Migration `0149` records upload
storage migration runs, object attempts and the restore outcome marker used by
offline storage cutovers and crash recovery.
Migration `0150` adds a generation-checked account row-lock capability for
runtime C2S bind and message admission. Reconcile its EXECUTE grant before
starting the new binary; runtime still has no direct account UPDATE grant.
Migration `0151` adds an exact enabled-account name check under a row lock for
MUC and durable delivery. Reconcile its EXECUTE grant before starting the new
binary; runtime still has no direct `users` UPDATE grant.
Migration `0152` indexes the MIX MAM page order by creation time and
authoritative stanza ID. Apply it before serving pages with the updated binary.
Migration `0153` adds three fixed REST TLS reload functions for the table-free
command role. Apply the migration and reconcile its exact grants before
starting the updated server.
Migration `0154` adds three fixed REST panic-disconnect functions for the same
role. Reconcile their exact grants before starting the updated server; the
command role still has no direct table or sequence rights.
Migration `0155` adds committed direct-spool wake records for cluster nodes.
Apply it and reconcile the scoped runtime function grants before starting the
updated server. Deploy all nodes together: older binaries do not have this
recovery path or accept the new exact migration ledger. This path accepts at
most 256 live cluster nodes; a larger node set rejects direct-spool admission
and must be treated as a capacity/configuration error.
Migration `0156` moves the REST registration toggle to three fixed command-role
functions. Reconcile their EXECUTE grants before starting the updated server;
the setting, audit and encrypted 200 replay commit together under the current
administrator bearer and generation.
[Migration `0157`](../migrations/0157_sm_recovery_retention.sql) retains only the
exact existing live-session binding and capacity allocation while authoritative
SM recovery remains eligible. It is a stopped-writer boundary: stop claim
writers and old startup binaries, and resolve every legacy claim pair through
its existing owner before the migration authority gate. Expired legacy claims
are not silently cleared or relabeled by the migration. Resume and Teardown
purpose remain distinct; retention does not renew or reacquire an expired lease.
[Migration `0158`](../migrations/0158_sm_cleanup_claim_alias.sql) corrects a
PL/pgSQL record/table-alias collision in the cleanup function's expired binding
claim subquery. It preserves the published `0157` checksum and all retention,
locking and bounded-deletion policy. Apply both migrations and reconcile exact
grants before starting the matching binary. Retention SQL/clock/rollout and
restart/resume qualification remain separate release checks.
[Migration `0159`](../migrations/0159_mix_source_retractions.sql) makes
personal archive copies of a MIX message converge to the channel's retraction:
readers project a bodyless tombstone from the source fact while the stored
copies, and their governed export, stay unchanged. The fact table grows by one
row per retraction and is never pruned; watch its size and the advisory-lock
waits of channel retraction and archive admission. It is a stopped cutover:
stop every server process, migrate, reconcile exact grants and start only
updated binaries. An old reader would show the original body after a
retraction and an old writer would skip the source fence, so there is no
mixed-version period or rolling rollback. The guarantee is forward-only:
retractions committed before the cutover are not backfilled, except that an
exact verified reflection replay records its missing fact.
[Migration `0160`](../migrations/0160_s2s_outbox_enqueue_generation.sql) fences
S2S outbox quota admission with an in-transaction generation row, so concurrent
federated MAM streams for different rooms can no longer together exceed the
global row, byte or per-domain limit. It is a stopped-writer boundary: stop
every process that enqueues S2S outbox rows, migrate, reconcile exact grants
and start only updated binaries. An old writer bypasses the fence, so neither a
mixed-version period nor a rolling rollback to an older binary is safe.
[Migration `0161`](../migrations/0161_archive_display_overlays.sql) lets a
retraction or moderation of a row under legal hold succeed: online history
shows the ordinary tombstone through a display overlay while the held original
stays untouched, and a legal-hold export returns the original together with its
display change (`northstar-legal-hold-chain-v3`). It is a stopped cutover: stop
every server process, let in-flight export requests finish, migrate, reconcile
exact grants, attest the runtime role and start only updated binaries. An old
writer would still fail held retractions and an old reader would show the held
original, so there is no mixed-version period or rolling rollback. Export
leases opened before the cutover continue in V2 and exact replays return their
stored responses; every new export is V3. Back up overlays, source facts,
export cutoffs and the sequence together; releasing a hold restores nothing,
and ordinary retention later deletes the original and its overlay together.
[Migration `0162`](../migrations/0162_user_row_lock_capabilities.sql) fixes
runtime account row locks. Before it, every runtime statement that locked
`users` directly failed with SQLSTATE `42501` under the reconciled runtime
role, because PostgreSQL requires `UPDATE` for a row lock: login and Bind 2,
FAST tokens, API sessions and password changes, OMEMO recovery, roster,
privacy, blocking, presence subscriptions, PEP, private XML, profile, SM
resumption, offline recovery replay, account deletion, administrator and
operation authorization, retention policy and legal-hold account scopes. The
migration only adds functions and changes no data, but the older binary's
exact attestation does not accept the new catalog: stop every server process,
migrate, reconcile exact grants, attest the runtime role and start only
updated binaries. There is no mixed-version period or rolling rollback.
[Migration `0163`](../migrations/0163_mix_delivery_recipient_account.sql)
binds each local MIX delivery recipient to the account UUID that owned its
address when the row was projected; a claimed row whose account is missing,
disabled or replaced is dead-lettered as `account-unavailable` before archive
or routing. The backfill binds existing rows to the account present **at
migration time**; historical dead letters keep `NULL` and requeue never binds
them to a new account. Both `ALTER TABLE` statements hold `ACCESS EXCLUSIVE`
until commit and the backfill rewrites every matched recipient row, so its
duration grows with the queue. Quiesce MIX delivery on every node, migrate,
and start only updated binaries: an older worker skips the account check.
[Migration `0164`](../migrations/0164_retraction_intent_account_incarnation.sql)
scopes a local personal retraction's replay identity to the sender's account
UUID instead of the bare address: an account deleted and recreated under the
same name starts with a fresh action-ID space, and the old account's intents
are deleted with it. The backfill binds an existing intent only when retained
owner evidence proves a local sender (an outbound request, or an owner archive
or spool row whose peer differs from the sender) and exactly one account
matches; every other row stays address-scoped until it expires. The migration
drops the address-only identity index that older binaries name as their
conflict target, so stop every old server process before migrating and start
only updated binaries.
[Migration `0165`](../migrations/0165_blocklist_revisions.sql) adds a
per-account blocklist revision and a change journal that keeps the latest
10,000 revisions per account. Existing blocklists start at revision zero, and
deleting an account removes its journal. Drain every old blocklist writer
before starting updated binaries: an older process changes `blocked_jids`
without advancing the revision, so connected resources would not see the
change until their next full blocklist request.
[Migration `0166`](../migrations/0166_account_lifecycle_floors.sql) makes
account deletion irreversible once it starts: REST returns 409 and XEP-0133
refuses to re-enable an account with a pending deletion. Intents left on
accounts that were re-enabled before the upgrade are removed, so disabling
those accounts later does not delete them. The last enabled administrator can
no longer delete its own account; promote another administrator first. If no
usable administrator remains, run `xmpp-server admin promote USERNAME` with
`MIGRATOR_DATABASE_URL_FILE` (or `MIGRATOR_DATABASE_URL`) and `XMPP_DOMAIN`.
It promotes an enabled account under the administrator lock, revokes that
account's sessions so it signs in again, and records `operator.user.promote`
in the audit log with no actor. Disabled accounts and accounts being deleted
are refused. If the administrator forgot the password, see
[forgotten passwords](#forgotten-passwords).
[Migration `0167`](../migrations/0167_mix_role_account_incarnation.sql) binds
each hosted MIX owner or administrator role of a local address to that exact
account. Deleting the account removes its roles, and a new account registered
at the same address starts with none. Remote principals keep address-scoped
roles, and ban and allow lists stay address-scoped. Owner and administrator
lists that name a local address without an account are rejected. A channel
whose last owner account is deleted is frozen: it admits no new participant,
message, allow-list entry, information or avatar change. Participants can
still leave and read the archive, and administrators can still ban and
retract avatars. An enabled local server administrator assigns new owners by
submitting the channel's configuration form with an owner list, which clears
the freeze without making the administrator an owner. The migration keeps a
local role only when the account at that address was created no later than
the role's last change. It drops other local roles and freezes a channel left
without owners.
[Migration `0168`](../migrations/0168_pep_subscription_account_incarnation.sql)
binds each explicit PEP subscription a local account makes to that account.
Deleting the account removes its subscriptions to other accounts' nodes, so a
new account at the same address inherits no subscription, subid or last-item
replay. Federated subscribers stay address-scoped. Existing rows are left
unbound; an unbound row of a local address counts only while the account at
that address was created no later than the subscription, and the new account
replaces it when it subscribes.
S50 cluster nodes send personal message payloads as exact delivery contract
version 14, which carries the captured route (account UUID, authentication
generation, connection UUID) and the initial spool reservation. A version 13
node rejects those payloads without enqueueing them, so a mixed-version
cluster delivers cross-node messages by same-account replay and counts remote
Carbons as failed until every node is upgraded; upgrade all nodes together.
Updated nodes also write guarded Redis `session_presence:{full_jid}` records
for cluster-wide priority ranking of bare primary messages. They use the
existing runtime Redis ACL; no ACL change is needed, and resources on
old nodes rank as presence unknown.
S51 nodes send roster pushes, blocklist and privacy pushes and presence
controls as exact control contract version 15, which names the account UUID,
authentication generation and connection UUID of every recipient route.
Version 13 and 14 nodes reject version 15 controls, and updated listeners
reject the older flag-only forms with no bare-JID fallback, so a
mixed-version cluster loses cross-node roster, policy and presence updates
until clients recover through a roster or blocklist request, the 30-second
blocklist reconciliation or the next presence refresh; upgrade all nodes
together. Policy reads no longer extend expired privacy active-list
selections; the elected capacity lease reaper deletes them.
[Migration `0171`](../migrations/0171_session_live_binding_fence.sql) adds
the read-only capability `northstar_session_check_live_binding`, which
privacy-list selection now uses as its liveness fence instead of the binding
publication capability. It only adds a function: migrate and reconcile exact
grants, and processes that predate it keep fencing through the publication
capability until they are replaced.
[Migration `0172`](../migrations/0172_upload_owner_active_admission.sql)
replaces `northstar_upload_reserve_slot` and `northstar_upload_claim_slot`.
Reservation refuses a disabled owner, including one quiesced for deletion,
with the typed error `northstar_upload_reserve_owner_inactive`, and reports a
NOWAIT owner-row or ledger collision as SQLSTATE `55P03` instead of the quota
answer. Claim rejects a new write into a disabled owner's slot; a replay of a
committed upload is unchanged. Upgrade every node together: an older process
reads the typed refusal and `55P03` as reservation errors and answers
`internal-server-error` instead of `forbidden` or `resource-constraint`.
[Migration `0173`](../migrations/0173_fast_token_capabilities.sql) moves every
FAST token write behind typed capabilities, and exact grant reconciliation
then revokes runtime's `fast_tokens` privileges. Upgrade every node together:
an older process still reads and writes the table directly, so after grant
reconciliation its FAST authentication, rotation and cleanup fail with
`insufficient_privilege` until it is replaced. Password, SCRAM and passkey
logins are unaffected.
[Migration `0174`](../migrations/0174_api_session_capabilities.sql) moves every
REST API session write and row lock behind typed capabilities, and exact grant
reconciliation then leaves runtime only `SELECT` on `api_sessions`. Upgrade
every node together: after grant reconciliation an older process fails REST
login, logout, password change and bearer-authorized mutations with
`insufficient_privilege` until it is replaced. Every session creation now
writes a `user.session.login` audit row, passkey logins included.
[Migration `0175`](../migrations/0175_login_epoch_capabilities.sql) moves
XEP-0388 login epoch staging, publication and stage cleanup behind typed
capabilities, and exact grant reconciliation then leaves runtime only
`SELECT` on `user_agent_login_epochs`. Upgrade every node together: after
grant reconciliation an older process fails SASL2 logins that carry a
user-agent id, and its housekeeping fails stage cleanup, with
`insufficient_privilege` until it is replaced.
[Migration `0176`](../migrations/0176_account_deletion_lease_capabilities.sql)
moves account-deletion finalization leases behind typed capabilities, and
exact grant reconciliation then leaves runtime only `SELECT` on
`account_deletion_requests`. A failed finalization is retried after
`2^attempts` seconds, at most 1024, derived in the database. Upgrade every
node together: after grant reconciliation an older process's deletion
finalizer fails with `insufficient_privilege` until it is replaced, and the
pending requests stay durable for the upgraded nodes to finish.
[Migration `0177`](../migrations/0177_invitation_capabilities.sql) moves
invitation creation, revocation and replay holds behind typed capabilities,
and exact grant reconciliation then leaves runtime only `SELECT` on
`invitation_tokens`. Upgrade every node together: after grant reconciliation
an older process fails invitation creation and revocation with
`insufficient_privilege` until it is replaced; registrations with existing
invitations are unaffected.
[Migration `0178`](../migrations/0178_omemo_recovery_capabilities.sql) moves
OMEMO device transfer preparation, sealing, consumption, revocation and
cleanup behind typed capabilities, and exact grant reconciliation then leaves
runtime only `SELECT` on the three recovery tables. Upgrade every node
together: after grant reconciliation an older process fails OMEMO recovery
requests and the recovery step of retention cleanup with
`insufficient_privilege` until it is replaced; the source poll keeps working.

[Migration `0179`](../migrations/0179_push_capabilities.sql) moves push
registration, claim and settlement behind typed capabilities, and exact grant
reconciliation then leaves runtime only `SELECT` on `push_subscriptions` and
`push_delivery_attempts` and nothing on `push_enable_rate_limits`. Upgrade
every node together: after grant reconciliation an older process fails push
enables, disables, claims and responses with `insufficient_privilege` until it
is replaced.

[Migration `0180`](../migrations/0180_mam_preference_capabilities.sql) moves
XEP-0313 preference replacement behind a typed capability, and exact grant
reconciliation then leaves runtime only `SELECT` on `mam_preferences` and
`mam_preference_jids`. An older process already fails every preference change
under reconciled grants, because it locks the account row itself; upgrade
every node together.

[Migration `0181`](../migrations/0181_offline_replay_lease_capabilities.sql)
moves offline replay leases behind typed capabilities, and exact grant
reconciliation then leaves runtime no privilege on `offline_replay_leases`.
Upgrade every node together: after grant reconciliation an older process fails
every offline replay with `insufficient_privilege` until it is replaced, and
undelivered messages stay spooled for the replacement.

[Migration `0182`](../migrations/0182_sm_resume_queue_capabilities.sql) moves
XEP-0198 queue appends and replacements behind typed capabilities, and exact
grant reconciliation then leaves runtime only `SELECT` on
`sm_resume_stanzas`. Upgrade every node together: after grant reconciliation
an older process fails stream management enablement, checkpoints, suspension
and resumption with `insufficient_privilege` until it is replaced.

[Migration `0183`](../migrations/0183_bosh_delivery_fence_capabilities.sql)
moves BOSH response fences over spooled messages behind typed capabilities,
and exact grant reconciliation then leaves runtime only `SELECT` on
`bosh_delivery_fences`. Upgrade every node together: after grant
reconciliation an older process fails BOSH delivery, renewal, acknowledgement
and release of spooled messages with `insufficient_privilege` until it is
replaced; unacknowledged messages stay spooled and replay once their fences
expire.

[Migration `0184`](../migrations/0184_admission_ledger_trigger_definers.sql)
runs the admission ledger triggers as private definers. It needs no grant
change and no coordinated restart; startup attestation then requires those
five functions to stay owner-only.

[Migration `0185`](../migrations/0185_offline_message_admission_capabilities.sql)
moves offline message identity admissions behind typed capabilities, and exact
grant reconciliation then leaves runtime only `SELECT` on
`offline_message_admissions` and no privilege on
`offline_message_admission_capacity`. Upgrade every node together: after grant
reconciliation an older process fails to spool a message that carries an
identity, and its admission cleanup fails, with `insufficient_privilege` until
it is replaced.

[Migration `0186`](../migrations/0186_offline_replay_lease_renew_instant.sql)
only replaces the offline replay lease renewal body; it needs no grant change
and no coordinated restart.

[Migration `0187`](../migrations/0187_personal_message_admission_capabilities.sql)
moves personal message identity admissions behind typed capabilities, and
exact grant reconciliation then leaves runtime only `SELECT` on
`personal_message_admissions`. Upgrade every node together: after grant
reconciliation an older process fails to accept a chat message that carries
an identity, to delete an account and to expire delivery tombstones, with
`insufficient_privilege` until it is replaced.

[Migration `0188`](../migrations/0188_admin_service_message_delivery_capabilities.sql)
moves service message deliveries behind typed capabilities, and exact grant
reconciliation then leaves runtime only `SELECT` on
`admin_service_message_deliveries`. Upgrade every node together: after grant
reconciliation an older process logs `insufficient_privilege` and stops
delivering the welcome message and the message of the day until it is
replaced.

[Migration `0189`](../migrations/0189_admin_service_message_claim_purge_index.sql)
replaces the service message claim with the same identity and grants: its
purge of old message-of-the-day deliveries now uses a partial index instead
of scanning the delivery ledger on every initial presence.
[Migration `0190`](../migrations/0190_foreign_key_referencing_indexes.sql)
adds indexes on five foreign keys' referencing columns. Both build their
indexes inside the migration transaction, which blocks writes to each
indexed table while its index builds.
[Migration `0191`](../migrations/0191_drop_redundant_message_indexes.sql)
drops six indexes on `message_archive`, `muc_messages` and `offline_messages`
that repeat the leading columns of another index. Each drop waits for running
statements on its table and then returns at once.
[Migration `0192`](../migrations/0192_pep_subscriber_bare_index.sql)
indexes the bare subscriber JID of `pep_subscriptions`, which the PEP
subscription quota counts by. Its build blocks writes to that table while it
runs.
[Migration `0193`](../migrations/0193_s2s_outbox_usage_counters.sql)
keeps S2S outbox usage in counters that the enqueue path reads instead of the
whole outbox. It locks `s2s_outbox` against writes while it counts the stored
rows once. A new node needs exact grants reconciled after the migration so
runtime can execute the usage function; an older node keeps counting the whole
outbox under the same lock, so both can run during a rolling upgrade.
[Migration `0194`](../migrations/0194_personal_retraction_capabilities.sql)
adds functions only. Once exact grants are reconciled, runtime can no longer
write the personal retraction tables directly, so an older node fails every
personal retraction: upgrade every node together.
[Migration `0195`](../migrations/0195_muc_nick_comparison_keys.sql)
adds a nickname comparison key to `muc_affiliations`,
`muc_external_affiliations` and `cluster_muc_occupancies`, with a unique index
per room on each. Its index builds block writes to those tables while they
run. After the SQL migrations, `migrate` fills the key of existing rows; a row
whose nickname already collides with a keyed row stays unkeyed and is still
compared by the server. An older node writes no key, so upgrade every node
together.
[Migration `0196`](../migrations/0196_mix_delivery_recipient_capabilities.sql)
adds functions only. Once exact grants are reconciled, runtime can no longer
write `mix_delivery_recipients` or `mix_bosh_delivery_fences` directly, so an
older node fails every MIX delivery: upgrade every node together.
[Migration `0197`](../migrations/0197_offline_message_capabilities.sql)
adds functions only. Once exact grants are reconciled, runtime can no longer
write or lock `offline_messages` directly, so an older node fails offline
delivery, replay, retraction and retention: upgrade every node together.
[Migration `0198`](../migrations/0198_personal_archive_capabilities.sql)
adds functions only. Once exact grants are reconciled, runtime can no longer
write or lock `message_archive` directly, so an older node fails message
archiving, retraction, reports and retention: upgrade every node together.
[Migration `0199`](../migrations/0199_sm_suspended_helpers_private.sql)
changes no data. Run exact grant reconciliation right after it: until then
the session catalog reports the runtime grants on the three suspended-session
helpers as drift. An older node expects those grants and fails its role
check afterwards, so upgrade every node together.
[Migration `0200`](../migrations/0200_table_lock_capabilities.sql)
adds functions only. Apply it together with `0197` and `0198` and reconcile
exact grants: without it, legal holds, held-record and audit exports,
retraction, offline queue clearing and archive display changes fail with
`42501` under the runtime login. Upgrade every node together.
[Migration `0201`](../migrations/0201_message_capability_tightening.sql)
changes no data. It drops the offline clear and `SHARE` barrier functions
without an acting account and the two personal display write functions, and
removes the runtime's `INSERT` on `personal_archive_display_changes`. Run
exact grant reconciliation right after it. An older node calls the dropped
functions and fails offline queue clearing, legal holds, exports and display
changes, so upgrade every node together. Offline queue clearing now needs an
enabled administrator; a retention sweep never removes rows from the last day,
whatever cutoff it is given.
[Migration `0202`](../migrations/0202_muc_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on the eight MUC tables it covers, so
an older node fails room creation, configuration, affiliation changes, MUC
message storage and room destruction with `42501`. Upgrade every node together.
A disabled administrator can no longer change a room's retention policy.
[Migration `0203`](../migrations/0203_cluster_muc_outbox_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on the cluster MUC operation journal,
outbox, delivery items, dead letters and their three capacity ledgers, so an
older node fails clustered room operations, outbox claims and settlement, and
dead-letter maintenance with `42501`. Upgrade every node together.
[Migration `0204`](../migrations/0204_cluster_muc_occupancy_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `cluster_muc_occupancies`, so an
older node fails clustered room joins, lease renewal, session transitions,
nickname changes, moderation and occupancy expiry with `42501`. Upgrade every
node together.
[Migration `0205`](../migrations/0205_cluster_muc_occupancy_fixes.sql)
changes no data and replaces two of those functions with the same identities
and grants; exact grant reconciliation needs no change.
[Migration `0206`](../migrations/0206_pep_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `pep_nodes`, `pep_items` and
`pep_subscriptions`, so an older node fails PEP publishing, node
configuration, purge, retraction, subscriptions and roster-driven
cancellation with `42501`. Upgrade every node together.
[Migration `0207`](../migrations/0207_pep_subscription_fixes.sql)
changes no data and replaces one of those functions with the same identity
and grant; exact grant reconciliation needs no change.
[Migration `0208`](../migrations/0208_abuse_report_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `abuse_reports`,
`abuse_report_evidence` and `abuse_appeals`, so an older node fails abuse
reports, appeals, moderation, moderation purge, legal holds on reports and
held-record exports with `42501`. Upgrade every node together.
[Migration `0218`](../migrations/0218_abuse_challenge_capabilities.sql)
changes no data, adds functions and replaces two `0208` purge functions with
the same identities and grants. Run exact grant reconciliation right after
it: it removes the runtime's writes on `abuse_actor_states`,
`abuse_pow_challenges` and `abuse_challenge_issue_windows`, so an older node
fails proof-of-work challenges, anti-abuse decisions and their cleanup with
`42501`. Upgrade every node together. Set `MODERATION_RETENTION_DAYS` to 0 or
at least 30 before upgrading: a value from 1 to 29 makes the moderation purge
fail with an error.
[Migration `0222`](../migrations/0222_abuse_message_admission_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `abuse_message_admissions` and
`abuse_message_admission_capacity`, so an older node fails rated message
admission and its cleanup with `42501`. Upgrade every node together.
[Migration `0223`](../migrations/0223_abuse_key_deployment_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `abuse_key_deployments` and
`abuse_key_deployment_history`, so an older node fails its anti-abuse key
reconciliation at startup with `42501`. Upgrade every node together.
[Migration `0224`](../migrations/0224_audit_log_capabilities.sql)
changes no data and adds one function only. Run exact grant reconciliation
right after it: it removes the runtime's `INSERT` on `audit_log`, so an older
node fails every administrative or account action that writes an audit row
with `42501`. Upgrade every node together.
[Migration `0209`](../migrations/0209_legal_hold_retention_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `user_retention_policies`,
`legal_holds` and the six legal hold target tables, so an older node fails
legal hold creation and account retention policy changes with `42501`.
Upgrade every node together.
[Migration `0210`](../migrations/0210_governance_export_lease_capabilities.sql)
changes no data, adds functions and replaces
`northstar_user_retention_policy_apply` in place. Run exact grant
reconciliation right after it: it removes the runtime's writes on
`governance_export_leases` and `legal_hold_export_display_cutoffs`, so an
older node fails paginated audit and legal hold exports with `42501`. Upgrade
every node together.

[Migration `0211`](../migrations/0211_mix_channel_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `mix_channels`,
`mix_channel_roles`, `mix_allowed`, `mix_banned`, `mix_invitations` and
`mix_muc_mirrors`, so an older node fails MIX channel creation, information
and configuration changes, destruction, access lists, invitations, MUC
mirroring and account-deletion freezing with `42501`. Upgrade every node
together.
[Migration `0212`](../migrations/0212_roster_presence_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `roster_items`,
`roster_change_log`, `pending_presence_subscriptions` and
`federated_presence_pending`, so an older node fails roster changes,
subscription requests and their answers, MIX channel roster entries and
account deletion with `42501`. Upgrade every node together.

[Migration `0217`](../migrations/0217_blocklist_capabilities.sql) changes no
data and adds functions only. Run exact grant reconciliation right after it:
it removes the runtime's writes on `blocked_jids`, `blocklist_revisions` and
`blocklist_change_log`, so an older node fails XEP-0191 block and unblock
requests and the PEP and PubSub notification paths that lock blocklists with
`42501`. Upgrade every node together.

[Migration `0219`](../migrations/0219_privacy_capabilities.sql) changes no
data and adds functions only. Run exact grant reconciliation right after it:
it removes the runtime's writes on `privacy_lists`, `privacy_list_items`,
`privacy_default_lists` and `privacy_active_sessions`, so an older node fails
XEP-0016 list, default and active changes, active selection renewal and the
privacy, notification and replay paths that lock those tables with `42501`.
Upgrade every node together.

[Migration `0221`](../migrations/0221_profile_storage_capabilities.sql) changes no
data and adds functions only. Run exact grant reconciliation right after it:
it removes the runtime's writes on `vcards` and `private_xml`, so an older node
fails vCard updates, avatar publication with its vCard projection and XEP-0049
private storage and bookmark writes with `42501`. Upgrade every node together.

[Migration `0225`](../migrations/0225_pubsub_outbox_capabilities.sql) changes no
data and adds functions only. Run exact grant reconciliation right after it:
it removes the runtime's writes on the PubSub event outbox, its streams,
capacity counters and dead letters, so an older node fails every PubSub and
PEP mutation that notifies and its outbox worker with `42501`. Upgrade every
node together.

[Migration `0220`](../migrations/0220_mix_event_capabilities.sql)
changes no data, adds functions and replaces
`northstar_mix_participant_set_nick`. Run exact grant reconciliation right
after it: it removes the runtime's writes on `mix_events`, so an older node
fails MIX publishing, presence, retraction, participant and access list item
changes and presence expiry with `42501`. Upgrade every node together.

[Migration `0226`](../migrations/0226_s2s_outbox_capabilities.sql) changes no
data and adds functions only. Run exact grant reconciliation right after it:
it removes the runtime's writes on `s2s_outbox` and
`s2s_outbox_enqueue_generation`, so an older node fails every federated or
component send and its outbox worker with `42501`. Upgrade every node
together.

[Migration `0230`](../migrations/0230_mix_delivery_capabilities.sql) changes no
data and adds functions only. Run exact grant reconciliation right after it:
it removes the runtime's writes on `mix_delivery_events`,
`mix_delivery_recipient_sequences`, `mix_delivery_capacity`,
`mix_delivery_dead_letters` and `mix_cluster_delivery_fences`, so an older
node fails MIX fan-out, dead-letter moves and requeues, delivery and sequence
retention and remote-node hand-off with `42501`. Upgrade every node together.

[Migration `0231`](../migrations/0231_mix_replay_capabilities.sql) changes no
data and adds functions only. Run exact grant reconciliation right after it:
it removes the runtime's writes on `mix_business_intents`,
`mix_federated_iq_results` and `mix_source_retractions`, so an older node
fails MIX message and retraction replay admission, federated MIX mutation
replay and result journaling, MIX source retractions and the cleanup of
expired replay rows with `42501`. Upgrade every node together.

[Migration `0233`](../migrations/0233_mix_pam_membership_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `mix_pam_memberships` and
`mix_pam_subscriptions`, so an older node fails MIX PAM joins, leaves, their
completion and rollback, hosted nick and subscription mirrors and the PAM
cleanup of departed participants and destroyed channels with `42501`.
Upgrade every node together.

[Migration `0234`](../migrations/0234_mix_pam_operation_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's `UPDATE` on `mix_pam_operations`, so an
older node fails MIX PAM completion, timeout reconciliation and result
delivery with `42501`. Upgrade every node together.

[Migration `0236`](../migrations/0236_admin_session_bearer_binding.sql)
changes no data. It drops the actor-only signatures of ten REST administrator
and owner capabilities and recreates each with a trailing bearer argument.
Run exact grant reconciliation right after it so the runtime can execute the
new signatures. An older node calls the dropped signatures and fails legal
hold creation and release, governance exports, offline queue clearing and
retention policy changes with `42883`. Upgrade every node together.

[Migration `0237`](../migrations/0237_admin_session_bearer_binding_rest.sql)
changes no data. It drops nine REST administrator capabilities and recreates
each with the caller's API session bearer: six gain a trailing bearer
argument, and three take the bearer in place of its digest. Run exact grant
reconciliation right after it so the runtime can execute the new signatures;
the same run removes the runtime's `EXECUTE` on the five administrator
`SHARE` barriers, which the manifest now lists as private. An older node
calls the dropped signatures and fails invitations, moderation, island mode,
manual reconciliation, account status changes, credential revocation and
upload dead-letter retry with `42883`. Upgrade every node together.

[Migration `0238`](../migrations/0238_owner_session_bearer_binding.sql)
changes no data. It drops ten capabilities that the account owner's REST
requests reach, and the session hold every REST mutation takes, and recreates
each with the caller's API session bearer in place of its digest. Run exact
grant reconciliation right after it so the runtime can execute the new
signatures. An older node calls the dropped signatures and fails every REST
mutation that checks the caller's session, among them password changes,
passkey registration and removal and OMEMO recovery, with `42883`. Upgrade
every node together. Then run `scripts/reconcile-database-roles.sh --apply`
once, after no older node is left: it sets the runtime role's two parameter
logging limits below, and an older node's role attestation rejects any runtime
role setting.

[Migration `0239`](../migrations/0239_auth_issuance_grants.sql)
changes no data. It adds `auth_issuance_grants`, the grant capabilities and
the `northstar_auth` workload, and recreates API session creation, FAST
issuance and the login SCRAM upgrade with a trailing grant argument. Before
upgrading, create the `northstar_auth_password` and `auth_database_url`
secrets (`scripts/create-production-secrets.sh` creates missing ones) and
mount `auth_database_url` into every server as `AUTH_DATABASE_URL_FILE`; a
production node refuses to start without it. After the last migration, run
`scripts/reconcile-database-roles.sh --apply --auth-password-file ...`: it
creates the role and applies the exact grants, and it refuses a database that
still lacks migrations. An older node calls
the dropped signatures and fails REST login, FAST issuance and SCRAM upgrades
with `42883`, so upgrade every node together.

[Migration `0240`](../migrations/0240_stream_credentials.sql)
changes no data. It adds `stream_credentials`, two columns on
`admin_command_sessions` and three stream credential capabilities, recreates
the XEP-0133 command session creator with a stream credential argument and
makes the claim lock a private definer. Run exact grant reconciliation right
after it. XEP-0133 command sessions that were open during the upgrade have no
stream credential and are refused; administrators start the command again.
An older node calls the dropped creator and fails every XEP-0133 command with
`42883`, so upgrade every node together.

[Migration `0241`](../migrations/0241_api_operation_actor_binding.sql)
changes no data. It recreates the API operation journal's enqueue and its two
cancels with the administrator's bearer as an argument; the enqueue no longer
takes a generation. Run exact grant reconciliation right after it. Operations
already in the journal keep running. An older node calls the dropped
signatures and fails administrator operation requests and cancels with
`42883`, so upgrade every node together.

[Migration `0242`](../migrations/0242_registration_authority.sql)
adds `registration_policy` and recreates registration without its policy
arguments. The table starts invitation-only with 20 registrations an hour;
each node applies `INVITATION_REQUIRED` (through the registration mode) and
`REGISTRATION_RATE_PER_HOUR` through the authentication pool when it starts,
logs when that changed the stored policy, and writes a
`registration.policy.apply` audit row for every change. Give every node the
same registration settings: the node that starts last decides the stored
policy. Run exact grant reconciliation right after the migration. An older
node calls the dropped signature and fails every registration with `42883`,
so upgrade every node together.

[Migration `0243`](../migrations/0243_muc_actor_stream_binding.sql)
adds `deployment_xmpp_domain` and recreates the MUC capabilities with the
same signatures. `migrate` records `XMPP_DOMAIN` in that table every time it
runs; until a domain is recorded every MUC change is refused, so run it with
the deployment's domain. Run exact grant reconciliation right after it. MUC changes then need the actor's
own stream credential: an older node never proves its actor, so its room
changes, room creation and joins fail with `42501` or are refused. Upgrade
every node together.

[Migration `0244`](../migrations/0244_pubsub_pep_actor_stream_binding.sql)
drops the old signatures of 24 PEP and PubSub capabilities and recreates them
with the actor's stream credential as a last argument. Run exact grant
reconciliation right after it. An older node calls the dropped signatures, so
its PEP and PubSub changes fail with `42883`; upgrade every node together.
A PubSub change by an actor of the hosted domain, and every PEP change, then
needs that actor's own live stream; the hosted domain is the one `0243`
records, and without it every PubSub change is refused.

[Migration `0245`](../migrations/0245_mix_actor_stream_binding.sql) does the
same for 18 MIX capabilities: channel creation, information, configuration,
destruction, access lists, invitations, joins, leaves, nicknames, registered
nicknames, preferences, subscriptions, retractions and MIX-PAM membership. Run
exact grant reconciliation right after it. An older node calls the dropped
signatures, so its MIX changes fail with `42883`; upgrade every node together.
Federated MIX requests carry no credential and keep working for actors of
other domains; without a recorded hosted domain every MIX change is refused.

[Migration `0246`](../migrations/0246_abuse_report_bearer_binding.sql) binds
abuse report and appeal creation to the reporter's own REST bearer and takes
the runtime's `EXECUTE` away from two report row locks that only legal holds
call. Run exact grant reconciliation right after it. An older node calls the
dropped signatures, so its `POST /api/v1/reports` and appeal requests fail with
`42883`; upgrade every node together.

[Migration `0247`](../migrations/0247_hosted_domain_fold.sql) changes only the
private `northstar_jid_is_hosted` and adds two private helpers, so grants and
Rust are unchanged and nodes may be upgraded one at a time. A hosted account
written with another spelling of the hosted domain (upper case, full-width,
a final dot) now needs its own stream credential, and a remote domain that is
not in the canonical form Rust stores (lower-case U-labels in NFC, no A-label,
code points that IDNA keeps) is refused: a MUC, PubSub, PEP or MIX change by
such an actor fails, which Northstar's own federation paths never send. The
database must use the `UTF8` encoding: in any other encoding, such as the
`SQL_ASCII` that `initdb --no-locale` picks without `--encoding`, the migration
fails to apply. The official PostgreSQL images create `UTF8` databases. Characters newer than PostgreSQL's Unicode tables
(Unicode 15.0) are refused until the code point list is regenerated.

[Migration `0248`](../migrations/0248_federation_peer_credentials.sql) adds the
peer-domain credential tables and makes remote MUC actors present the
credential that the `northstar_auth` login issued for the S2S or component
connection they arrived on. Upgrade all nodes together: an older node sends no
credential for remote actors, so federated MUC joins, messages and room
creation it handles are refused. Run exact grant reconciliation right after
the migration so `northstar_auth` can issue and the runtime can renew. Nodes
without a working auth pool cannot issue peer credentials, so federated MUC
fails closed there. Each node renews its peer leases every capacity interval
(worker `federation-peer-leases`); a lease that lapsed is issued again in the
next round, and requests in between are refused.

[Migration `0249`](../migrations/0249_federation_peer_credentials_pubsub_mix.sql)
makes remote PubSub, PEP and MIX actors present the same peer-domain
credential. Grants do not change. Upgrade all nodes together: an older node
sends no credential for remote actors, so the federated PubSub subscriptions
and publications, PEP subscriptions and MIX joins, changes and retractions it
handles are refused.

[Migration `0250`](../migrations/0250_muc_groupchat_sequence.sql) adds a
per-room groupchat sequence and five runtime capabilities; reconcile exact
grants right after it, because a node that cannot allocate a sequence refuses
groupchat in clustered rooms. Mixed versions are safe: older nodes ignore the
`groupchat` field of the cluster envelope and allocate nothing. Each clustered
node runs worker `muc-groupchat-repair`, which every 2 seconds compares its
local occupants' cursors with the room heads and refills lost groupchat from
the archive with a `<delay/>`. Watch
`xmpp_cluster_muc_groupchat_repaired_total`,
`xmpp_cluster_muc_groupchat_unrecoverable_total` (lost groupchat with no
archive row, such as rooms without logging),
`xmpp_cluster_muc_groupchat_duplicates_dropped_total` and
`xmpp_cluster_muc_groupchat_gaps_skipped_total`. A steady rise in repaired or
unrecoverable messages points at Redis pub/sub loss between nodes.

[Migration `0251`](../migrations/0251_roster_reconcile_heads.sql) adds the
runtime read of worker `roster-reconcile`; reconcile exact grants right after
it. Every 30 seconds the worker reads, 512 accounts per call, the roster
version and aged pending subscription summary of each clustered node's local
resources. A roster cursor still behind after two rounds is repaired from the
journal, and pending requests at least 60 seconds old are replayed to
available resources that have not received them. Watch
`xmpp_cluster_roster_reconcile_repairs_total` and
`xmpp_cluster_subscription_reconcile_replays_total`; a replay count is the
number of resources whose backlog was read, not the number of requests sent.

[Migration `0252`](../migrations/0252_muc_private_outbox.sql) adds the MUC
private delivery outbox; reconcile exact grants right after it. A private
message, voice request or decline to an occupant on another node is recorded
for up to 120 seconds and published to that node only; the target node
acknowledges it in PostgreSQL, and worker `muc-private-outbox` publishes
unacknowledged rows again. A node takes outbox deliveries only after its
worker has registered it, so upgrade nodes one by one: occupants on an older
node keep the previous delivery. Watch
`xmpp_cluster_muc_private_resent_total`,
`xmpp_cluster_muc_private_expired_total` (rows that were never acknowledged)
and `xmpp_cluster_muc_private_duplicates_dropped_total`.

[Migration `0253`](../migrations/0253_presence_liveness.sql) adds the runtime
read of worker `presence-liveness`; reconcile exact grants right after it.
Each clustered node remembers, per local resource, the contacts it last saw
available on other nodes, and every 60 seconds asks which of them still hold
a session lease; a contact missing two rounds in a row is sent as
unavailable. A contact whose unavailable broadcast was lost is shown offline
within about three minutes. Watch
`xmpp_cluster_presence_ghosts_cleared_total`. Nodes can be upgraded one by
one.

[Migration `0254`](../migrations/0254_sm_roster_version.sql) records which
roster version a resumable stream had received; reconcile exact grants right
after it. A resumed stream then receives the roster changes it missed. A
stream suspended by an older version has no recorded version and receives its
whole roster once. Nodes can be upgraded one by one.

[Migration `0255`](../migrations/0255_admin_password_reset.sql) adds the
password reset by an administrator; reconcile exact grants right after it.
Older nodes do not use it, so nodes can be upgraded one by one.

[Migration `0256`](../migrations/0256_own_password_change.sql) lets an XMPP
client change the password of its own account again; reconcile exact grants
right after it. Nodes can be upgraded one by one.

[Migration `0257`](../migrations/0257_abandoned_session_leases.sql) lets a
server without a cluster end the sessions that a crashed or killed process
left behind; reconcile exact grants right after it. Clients can then resume
or log in again as soon as the server is back, members of its rooms from
other servers are told to join again, and stanzas that the ended process had
claimed for other servers are sent at once. With a cluster the sessions of a failed
node still end with their lease, after `CAPACITY_SESSION_LEASE_SECONDS`, and
its room members from other servers after 90 seconds without a notice.

[Migration `0258`](../migrations/0258_muc_members_only_registration.sql) closes
a security hole of all earlier versions: anybody who knew the address of a
members-only MUC room could register as a member, enter it and read its
archive. No grant changes, and nodes can be upgraded one by one, but the hole
is closed as soon as the migration has run. Members who joined that way stay:
check the member lists of private rooms after the upgrade.

[Migration `0259`](../migrations/0259_remote_muc_room_limits.sql) limits the
MUC rooms that remote users can create. It adds the column
`muc_rooms.remote_creator_jid` with a small partial index and fills it for the
rooms that exist; grants do not change. Rooms above a limit stay and keep
working, only new ones are refused until enough are destroyed. Upgrade all nodes
together: a statement over `muc_rooms` that an older node prepared before the
new column fails on that connection. To see who holds the rooms of remote users:

```sql
SELECT split_part(remote_creator_jid, '@', 2) AS domain, count(*)
  FROM muc_rooms
 WHERE destroyed_at IS NULL AND remote_creator_jid IS NOT NULL
 GROUP BY 1 ORDER BY 2 DESC LIMIT 20;
```

[Migration `0260`](../migrations/0260_abuse_actor_states_on_charge.sql) stores
an anti-abuse state for an address or account only when something is charged to
it, no longer for every login that asks. Grants do not change, and nodes can be
upgraded one by one.

[Migration `0261`](../migrations/0261_account_enumeration_and_passkey_authority.sql)
lets strangers neither block an account's Passkey login nor learn from a
refused registration whether a username is taken, and protects the stored
public keys of Passkeys from the runtime login. No grant changes, and nodes can
be upgraded one by one.

[Migration `0262`](../migrations/0262_pubsub_publisher_shares.sql) gives each publisher a
share of the PubSub and PEP event outbox; reconcile exact grants right after
it, because it adds a table and a function. It rewrites the queued rows of
`pubsub_event_outbox`, so let a large backlog drain first. Nodes can be upgraded
one by one; an older node closes the stream of a publisher that is over its
share, and an upgraded one answers `resource-constraint`. Node owners can no
longer subscribe other people to a node: a request that does gets
`not-acceptable`, and the subscriber has to subscribe. One other server holds at
most 2,500 subscriptions of a node, and a node has at most 10,000 affiliations;
what is above a limit stays. The alert `NorthstarPubSubOutboxCapacityRejected`
now also fires when one publisher is over its share; see
[PUBSUB_EVENT_OUTBOX.md](PUBSUB_EVENT_OUTBOX.md) for the query that shows whose
rows wait.

[Migration `0263`](../migrations/0263_mix_peer_controls.sql) makes a block
(XEP-0191) also stop what the blocked person sends through a MIX channel,
removes participants whose allowance is withdrawn, and limits the allowed and
banned lists (10,000 entries each) and the open invitations (1,000) of a
channel. Reconcile exact grants right after it and upgrade every node together:
an older node cannot queue a MIX delivery any more. Lists above the limit stay.
Deliveries that were queued before the migration do not name their sender and
are delivered as before.

[Migration `0264`](../migrations/0264_roster_log_size.sql) keeps the roster
change log of one account below 8 MiB. It adds a stored column to
`roster_change_log`, which rewrites that table under an exclusive lock, and then
removes what exceeds the limit; look at its size before the upgrade with
`SELECT pg_size_pretty(pg_total_relation_size('roster_change_log'))`. A client
that knows only a removed version gets the full roster once. Grants do not
change, and nodes can be upgraded one by one.

[Migration `0265`](../migrations/0265_pubsub_outbox_claim_once.sql) replaces the
function that hands out PubSub and PEP notifications. In a cluster, two nodes
that asked at the same moment could both send one. Grants do not change, and
nodes can be upgraded one by one.

[Migration `0266`](../migrations/0266_stranger_shares.sql) gives strangers of
other servers a quarter of an account's offline queue, charges the last item
that a new subscriber gets to the subscriber instead of the publisher, and
limits the open invitations of MIX participants without a role. Reconcile exact
grants right after it and upgrade every node together: an older node cannot
queue a PubSub or PEP notification any more. What is above a limit stays.

[Migration `0267`](../migrations/0267_stranger_share_corrections.sql) corrects
two functions of `0266`: who counts as a stranger, and that the invitations of
somebody who is banned from a MIX channel no longer use up its limit. Grants do
not change, and nodes can be upgraded one by one.

[Migration `0268`](../migrations/0268_replaced_and_suspended_streams.sql) lets the
server end a stream as soon as its client has signed in again with the same
resource. Before, the old stream kept its messages and rooms until
`SM_RESUME_TIMEOUT_SECONDS` was over. It also adds a function that keeps what
another server sends to a resource, such as the messages of its rooms, while
the stream of that resource is suspended, and one that lists the streams of an
account, so that a suspended resource gets what the connected ones get. A
suspended stream ends when more waits for it than `SM_MAX_UNACKED_STANZAS` or
`SM_MAX_UNACKED_BYTES` allow, and its client then signs in anew; before, the
rest was dropped without a trace. A stranger on another server cannot cause
that: what they send is refused once a quarter of these limits is used. Only `northstar_runtime` gets the two new functions, and nodes can be
upgraded one by one.

[Migration `0269`](../migrations/0269_suspended_room_occupants.sql) lets a server
without a cluster take over, when it starts, the room occupants whose clients
were away during the restart and can still resume their streams. Rooms keep
sending to them. The log then says `took over the room occupants of the previous
server process`. Only `northstar_runtime` gets the new function; reconcile exact
grants before the new server starts, because it does not start without it.

[Migration `0270`](../migrations/0270_account_streams_lookup.sql) makes messages to
an account with very many connections cheaper. Grants do not change, and nodes
can be upgraded one by one.

The runtime sends API session bearers to PostgreSQL as statement parameters
(migrations `0236`–`0238`). PostgreSQL does not log parameters unless statement
logging is on, but `log_min_duration_statement`,
`log_min_duration_sample` and `log_statement` then write bound parameters in
full while `log_parameter_max_length` is `-1`, its default, and
`log_parameter_max_length_on_error` above `0` adds them to error reports. A
bearer in a log file is a live credential until it expires or its owner logs
out. Requirement: the `northstar_runtime` role runs with
`log_parameter_max_length=0` and `log_parameter_max_length_on_error=0`, or no
statement logging reaches its sessions. Role reconciliation and the init
script set both on the runtime role; only a superuser can set
`log_parameter_max_length`, so a control role that cannot prints a
`WARNING: could not set log_parameter_max_length ...` and leaves the role
without settings, and the operator then keeps statement logging off or has a
superuser run:

```sql
ALTER ROLE northstar_runtime SET log_parameter_max_length = 0;
ALTER ROLE northstar_runtime SET log_parameter_max_length_on_error = 0;
```

The settings apply to new sessions, so restart the nodes after setting them.
Check with `SELECT rolconfig FROM pg_roles WHERE rolname='northstar_runtime'`.
Settings in `postgresql.conf` or `ALTER DATABASE ... SET` do not override a
role setting, but a cluster that loads `auto_explain` with parameter logging
also needs `auto_explain.log_parameter_max_length = 0`, which these two role
settings do not cover. Role attestation and the role audits accept the runtime role
with exactly these two settings or with none.

[Migration `0214`](../migrations/0214_mix_participant_capabilities.sql)
changes no data, adds functions and replaces
`northstar_mix_channel_configure`. Run exact grant reconciliation right after
it: it removes the runtime's writes on `mix_participant_identities`,
`mix_participants`, `mix_subscriptions`, `mix_participant_preferences` and
`mix_registered_nicks`, so an older node fails MIX joins, leaves, nickname and
preference changes, subscription changes, nickname registration and ban
removal with `42501`. Upgrade every node together.

[Migration `0213`](../migrations/0213_api_idempotency_capabilities.sql)
changes no data and adds functions. Run exact grant reconciliation right after
it: it removes the runtime's writes on `api_idempotency_records` and
`api_idempotency_capacity`, so an older node fails every idempotent REST
mutation with `42501`. Upgrade every node together.

[Migration `0216`](../migrations/0216_api_operation_capabilities.sql)
changes no data and adds functions. Run exact grant reconciliation right after
it: it removes the runtime's writes on `api_operation_journal`,
`api_operation_kinds` and `api_operation_targets`, so an older node fails to
enqueue, claim, cancel or reconcile API operations with `42501`. Upgrade every
node together.

[Migration `0227`](../migrations/0227_admin_runtime_setting_capabilities.sql)
changes no data and adds functions. Run exact grant reconciliation right after
it: it removes the runtime's writes on `admin_runtime_settings`, so an older
node fails to start (it seeds the settings at startup) and fails runtime
setting changes with `42501`. Upgrade every node together.

[Migration `0228`](../migrations/0228_pubsub_subscription_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `pubsub_affiliations`,
`pubsub_subscriptions` and `pubsub_digest_queue`, so an older node fails
PubSub subscriptions, affiliation changes, digest delivery and expired
subscription cleanup with `42501`. Upgrade every node together.

[Migration `0235`](../migrations/0235_pubsub_node_subscription_limit.sql)
changes no data and replaces one function in place, keeping its grant, so no
grant change is needed. A node that already holds 10,000 live subscriptions
then refuses new self-subscriptions. An older server does not count the node
first, so it reports such a refusal as an internal error instead of the limit
error. Upgrade every node together.
[Migration `0229`](../migrations/0229_cluster_authority_capabilities.sql)
changes no data and adds functions. Run exact grant reconciliation right after
it: it removes the runtime's writes and row locks on the cluster key authority
and node-instance tables, so an older cluster node fails to reconcile its key,
claim or renew its instance lease, and commit direct messages with `42501`.
Upgrade every node together.
[Migration `0232`](../migrations/0232_deployment_capacity_capabilities.sql)
changes no data and adds a function. Run exact grant reconciliation right after
it: it removes the runtime's writes on the four deployment capacity tables, so
an older node fails startup capacity reconciliation with `42501`. Upgrade every
node together.

[Migration `0215`](../migrations/0215_pubsub_node_capabilities.sql)
changes no data and adds functions only. Run exact grant reconciliation right
after it: it removes the runtime's writes on `pubsub_nodes`, `pubsub_items`,
`pubsub_collection_members` and `pubsub_node_redirects`, so an older node
fails PubSub node creation, configuration, publishing, retraction, purge,
deletion and collection changes with `42501`. Upgrade every node together.
On an existing volume, stop every old server process, generate the new storage
password and URL secrets, run the migrations, reconcile the roles (which also
applies the exact grants), then start the new binary; the
[upgrade guide](UPGRADE_FROM_0.2.0.md) has the commands. The older binary's
exact role/ACL audit does
not accept the new catalog. Enabled and draining upload modes require
`STORAGE_DATABASE_URL_FILE`; disabled mode uses no storage connection.
Budget PostgreSQL `max_connections` across every node's primary and reserved
runtime connections, four command connections and up to two storage
connections, then include migration, backup and PostgreSQL reserve capacity.
The role limits (runtime 64, commands 8, storage 16) are cluster-wide. The
binary reports the storage limit with `--storage-connection-budget`; this
upgrade is stopped-writer work, not a mixed-version rolling deployment.

Migration `0126` changes the transaction protocol used by MIX outbox writers.
It is a **stopped-writer migration**, not a rolling-upgrade boundary. Before the
migrator begins `0126`, stop and verify the absence of every Northstar runtime,
MIX delivery worker and maintenance process that can write the application
schema. Do not run a pre-`0126` and post-`0126` binary concurrently. The
migration takes table locks and fails closed if the old capacity ledger has
drifted; those locks protect the cut-over transaction, but cannot prevent an old
process from issuing new transactions after the migration commits. Repository
ledger attestation prevents that old binary from starting again against the new
schema. It does not make a still-running old process safe.

Migration `0127` is also a stopped-writer boundary. It replaces the SM claim
projection, installs the monotonic authority triggers and extends the exact
session capability manifest in one transaction. Keep every pre-`0127` runtime
stopped until migration and exact grant reconciliation complete; do not treat
LISTEN/NOTIFY compatibility as permission for a rolling upgrade. The two new
trigger routines are owner-only private capabilities, and `state_version`
remains unreadable to the runtime role except through the existing allowlisted
SM claim capability.

Migration `0128` completes the stopped-writer sequence by replacing MIX-PAM
`COUNT(*)`/try-lock admission with exact owner-maintained global and per-account
counters, and by adding independently committed MIX delivery reclamation.
Keep every older runtime stopped until `0128` and exact grant reconciliation
both commit. The runtime role then has read-only counter access, no direct MIX-
PAM operation INSERT/DELETE authority, and may mutate those rows only through
the reviewed SECURITY DEFINER capabilities. Startup compares every counter to
the operation journal and fails closed on drift.

Migration `0129` replaces the PubSub collection-edge trigger with a
prospective-graph guard. It preserves quota, cycle and depth enforcement for
new edges and key moves, but does not mistake a timestamp-only or same-key
update for an additional child. Stop writers through this migration and exact
grant reconciliation; it changes a live trigger/function pair and is not a
rolling-upgrade boundary.

Migration `0130` is also a **stopped-writer migration**. It replaces the raw
canonical-scope unique B-tree used by durable personal-message admission with
fixed-width, domain-separated `md5` expression discriminators and adds indexed
candidate lookup paths for account deletion. PostgreSQL's index discriminator
is not an authority decision: archive conflict handling compares the full
canonical actor and target scopes, raw authority spelling, identity value, and
payload authentication evidence; account deletion rechecks the full canonical
scope before selecting and locking candidate rows. Consequently a digest
collision fails the attempted admission closed or is excluded from deletion; it
cannot make one principal's message a replay of another's or delete another
principal's admission. A
pre-`0130` binary names the former raw-column `ON CONFLICT` target and will not
be compatible with the replacement index. Stop every runtime and maintenance
writer, apply `0130`, run exact grant reconciliation, and start only the
matching binary. Do not treat an index build or a successful health probe as a
safe rolling cut-over.

Migration `0131` is an online, owner-held capacity-admission hardening; it is
not another stopped-writer boundary. The private
`northstar_upload_require_capacity_lock()` primitive takes the one authoritative
upload ledger row with `FOR UPDATE NOWAIT`. Runtime-facing upload capabilities
and BEFORE table-mutator guards reach that same primitive, so a held ledger is
reported as SQLSTATE `55P03` for bounded retry rather than consuming an
application-pool connection while waiting. It deliberately preserves existing
`FALSE` and `in_progress` meanings for stale/no-op and claim paths. The
primitive and its trigger helper remain owner-only: do not grant either to a
runtime, storage, command, backup, or public role.

Migration `0132` is a forward-only repair for the PubSub collection-edge guard
introduced by immutable migration `0129`. It pins that existing helper to the
installation schema with a catalog-first `search_path`, but leaves it
`SECURITY INVOKER`; making it a definer capability would incorrectly widen the
authority of every collection-edge mutation. It also does not introduce a
stopped-writer cut-over. Apply both migrations through the ordinary exact
ledger/ACL verification sequence, and retain final M00 validation evidence
before making any production-acceptance claim.

Migrations `0133` and `0134` are ordinary forward migrations for MIX durable
delivery recovery. They add schema-only PostgreSQL wake notifications and a
persisted recipient route-wake generation; neither notification is delivery
authority, and exact grant reconciliation must continue to deny direct runtime
`EXECUTE` on the trigger helper. Migrations `0135` through `0138` add typed
MIX ownership at SM, BOSH and remote-node boundaries: the remote node rotates
the exact recipient lease into a node/request fence before it may report a
socket, SM or BOSH owner. `0138` updates the strict session-capability catalog
to recognize the known `0136` SM teardown trigger without admitting any
unknown trigger, routine, owner or ACL. Apply all six migrations through the same complete
ledger and ACL verification sequence. A mixed cluster protocol version is
rejected for durable MIX cross-node hand-offs, so roll every participating node
to the same v13 release before enabling that path.

Migration `0139` is an online forward repair for expired upload cleanup
admission. Its result-column name is also an `upload_cleanup_queue` key; the
migration changes conflict handling to name that immutable primary-key
constraint explicitly, avoiding PL/pgSQL's ambiguous unqualified identifier.
It retains the existing capability signature, owner, ACL and schema-pinned
`SECURITY DEFINER` path. Apply it through the normal exact ledger and grant
reconciliation sequence; it is not a stopped-writer boundary.

Migration `0140` repairs the corresponding release edge: multi-row deletion
of physical storage projections now evaluates its final-owner condition before
each row is removed, so the retained object counter decreases once rather than
once per row. It is an online exact-ledger migration and retains the existing
owner-only routines and schema-pinned security configuration.

Migration `0141` is the forward authority hardening companion to immutable
`0139`. It re-pins the existing cleanup-admission function to the exact
installation-schema `SECURITY DEFINER` path and revokes `PUBLIC` execution
before asserting the catalog state. It introduces no new runtime capability and
is not a stopped-writer boundary.

Migration `0142` is the matching forward authority hardening companion to
immutable `0140`. It re-pins both upload-projection capacity trigger functions
to the exact installation-schema `SECURITY DEFINER` path, revokes `PUBLIC`
execution, and asserts that catalog state. It introduces no new runtime
capability and is not a stopped-writer boundary.

Delivery claiming does not await retention cleanup. An expired, unowned head is
terminal, so the claim query can advance to the next live ordered row; the
separate bounded maintenance page later records the dead letter and reclaims
empty event/sequence projections. Live predecessor leases and SM, BOSH or
cluster transport fences still block the successor, preserving order. Release
journal folding and retention-eligible terminal reconciliation remain separate
authority transactions. Their cadence improves reclamation latency but is not a
precondition for a valid foreground claim. Do not raise capacity limits to hide
a repeatable false-full condition: fail startup on counter drift, retain the
evidence and repair the authority invariant before accepting new writes.

After the cut-over, every delivery-producing MIX application-service operation
enters one FIFO gate before checking out a PgPool connection. Its database
transaction then takes the schema-local blocking admission fence as its first
statement, before any channel, participant, event or sequence lock. This is a
correctness boundary, not a traffic throttle: same-process producers wait
fairly without exhausting the connection pool, and experimental multi-process
writers serialize in PostgreSQL without a reverse lock order. Delivery ACKs do
not use either producer gate; they delete only the leased recipient and append
an immutable release fact. The runtime role has SELECT-only access to that
journal: owner-held trigger functions append facts and the allowlisted drain
capability atomically applies and deletes them, raising inside PostgreSQL on an
underflow. The event-leading recipient uniqueness index keeps the drain/GC
parent probes indexed. The architecture CI gate rejects new production callers
that bypass `MixService` for any delivery-producing operation.

The delivery limits (`100,000` queued recipients and `256 MiB`) and PAM limits
(`10,000` global operations and `64` per account) are deliberate hard resource
ceilings. They may reject genuinely new work after exact reconciliation; they
do not determine ACK success, release visibility, lock ownership or retry
completion. Size deployment and alerts around those explicit bounds rather
than treating timeout, `55P03`, a bounded loop or a cache TTL as overload.

PostgreSQL executes `/docker-entrypoint-initdb.d` only for a new `PGDATA`.
Existing installations created with the former `POSTGRES_USER=xmpp` superuser
must not switch Compose files in place. Use this stopped upgrade boundary:

1. create and verify a signed, age-encrypted backup with the existing release;
2. stop every Northstar runtime, MIX delivery worker, backup, restore, and
   maintenance client; verify that no application-schema writer remains before
   migration `0126` and remains stopped through `0130`, and retain the old
   superuser secret until rollback is no longer needed;
3. generate the new independent secrets, then run
   `scripts/reconcile-database-roles.sh --audit` with the existing superuser;
4. review the findings and run the same tool with explicit `--apply`; it creates
   the new bootstrap/workload identities, transfers application-object
   ownership, revokes all workload and `PUBLIC` capability under one advisory
   fence, and accepts only an intact stopped migration-0113 ledger;
5. run the one-shot migration job through the complete `0001`-`0164` manifest
   (excluding the intentional `0021` gap), run exact grant reconciliation,
   rerun role/grant audit, and prove positive
   runtime behavior plus negative DDL/write tests from an isolated copy;
6. reconnect as the verified `northstar_bootstrap` identity and use the tool's
   separate `--demote-legacy-xmpp` switch. It refuses to demote the current or
   last login superuser. Keep the former role `NOLOGIN` for one rollback window
   before deciding whether to remove it.

The role tool defaults to audit and never guesses an old password. Connection
credentials and the new bootstrap credential are separate file arguments; see
`scripts/reconcile-database-roles.sh --help`. A managed PostgreSQL service that
forbids role creation needs an administrator to reproduce the same catalog
attributes and ACLs, followed by the repository audit. Never give the runtime
or backup role owner membership as a workaround.

## Online backup

Production backup is fail-closed by default: it requires the read-only database
URL file, Ed25519 signing key, age recipients, persistent sequence state, and a
private plaintext scratch directory before it contacts PostgreSQL. The base
Compose profile supplies these separated capabilities. For direct use:

```sh
bash scripts/backup.sh \
  --database-url-file /etc/northstar/secrets/backup_database_url \
  --upload-dir data/uploads \
  --output /srv/northstar-backups \
  --sequence-state-file /var/lib/northstar-backup/sequence \
  --signing-key-file /etc/northstar/secrets/backup_signing_ed25519.pem \
  --age-recipient-file /etc/northstar/secrets/backup_age_recipients.txt \
  --plaintext-staging-dir /run/northstar-backup
```

The backup script:

1. creates a restrictive, atomic staging directory;
2. acquires the maintenance and database-policy fences and proves the complete
   version/description/SHA-384 migration ledger against the release manifest;
3. writes a PostgreSQL custom-format dump and validates its table of contents;
4. archives immutable completed upload files while excluding `.part` files;
5. starts a one-shot PostgreSQL cluster on a private Unix socket in the
   container scratch area, restores the dump there, and checks every live
   upload reference against the captured archive's size and stored digest;
6. records format/version metadata and SHA-256 checksums; and
7. flushes every artifact, writes and flushes `READY`, atomically renames the
   directory, then flushes the backup root.

Backup and restore hold the same PostgreSQL advisory maintenance fence in the
target database, so the two jobs cannot overlap. Backup also holds the database
policy fence used by schema migration and ACL reconciliation from before its
exact migration-ledger attestation until canonical backup publication has
completed. A backup can
therefore never authenticate one release ledger and then race a different
schema or grant policy into the captured archive. Ordinary Northstar writers
do not acquire the maintenance lock;
online backup consistency still depends on the completed-upload ordering below
and on dump-to-archive verification rather than claiming a distributed
snapshot across PostgreSQL and the filesystem.

`run-postgres.py` parses the URL for each PostgreSQL client, removes the URL
from the child environment, places any password in a mode-0600 anonymous Linux
memfd exposed only through `/proc/self/fd`, and replaces itself with the client
using the same PID. No password passfile pathname is written to disk.
Production should prefer `--database-url-file`; the direct
`DATABASE_URL` form exists only under the explicit
`BACKUP_SECURITY_POLICY=development-legacy` compatibility policy and may itself
be visible in the wrapper process environment on operating systems that expose
it. The local validation cluster does not listen on TCP and never receives the
production URL, so `northstar_backup` needs no `CREATEDB` or write privilege.

For the Docker Compose deployment, the same operation is wired to the named
upload volume and internal PostgreSQL network. The backup/restore image also
runs as UID/GID `10001:10001`; prepare the bind-mounted host directory without
making it world-writable:

```sh
sudo install -d -m 0700 -o 10001 -g 10001 ./backups
sudo docker compose --profile backup run --rm backup
```

Northstar renames a complete upload into place before marking its database row
as uploaded. Completed files are immutable. Consequently, a live backup can
contain harmless extra files completed after the database snapshot, but every
`uploaded=true` row visible to the dump must already have a final file. The
producer restores the dump and verifies this database-to-file direction inside
the archive before `READY`; restore repeats it after authentication/decryption.

Copy each already encrypted, signed backup off-host and optionally wrap it with
the organization's independent backup/KMS layer. The local generator creates a
default age identity, but high-assurance deployments should place the restore
identity off-host or in a dedicated recovery trust boundary; the online backup
job receives only public recipients. Test retention with `--retention-days`
only after an off-host copy policy is operating; that option deletes expired
backup directories beneath the exact output directory.

## Backup verification

```sh
sudo docker compose --profile restore run --rm --entrypoint bash restore \
  /opt/northstar/verify-backup.sh \
  /backups/northstar-YYYYMMDDTHHMMSSZ --metadata-only
```

Verification first authenticates the signed manifest and monotonic restore
floor, then checks the `READY` marker, format version, all recorded hashes,
PostgreSQL archive readability, archive member type/path safety and the strict
UUID upload namespace. Run it again after transfer to off-host storage. These
checks detect accidental corruption; an attacker able to replace the backup and
rewrite its checksum manifest but not the separately protected verification
key and restore-floor state is detected. Store backups in an authenticated,
access-controlled off-host system. A verified
archive is not yet a proven recovery; schedule a restore drill.

Use a restore image containing the same repository migration manifest as the
backup. Local dump validation creates production-shaped unprivileged workload
roles, restores as the migrator in a private PostgreSQL instance, executes the
same exact grant reconciliation, and checks upload metadata against the
extracted objects. An older or newer SQLx ledger, an unregistered `public`
relation, or a drifted capability is therefore rejected before the target
cutover. To recover an older backup, restore it with that release's signed
image first, then run the documented one-shot migration and exact grant
reconciliation with the newer release.

## Restore drill

Stop Northstar first. Restore into an isolated database and upload path whenever
possible. The restore requires a separate, pre-created mode-`0700` rollback
root containing only its mode-`0600` marker; it must not overlap the backup,
upload path, project root or home directory. The upload root must likewise be a
mode-`0700` strict UUID namespace with its `.northstar-upload-root` marker. For
the packaged numeric user (substitute the exact native service account when it
is not UID/GID 10001, and run the restore as that same account):

```sh
sudo install -d -m 0700 -o 10001 -g 10001 /srv/northstar-restore/rollback
printf '%s\n' northstar-restore-rollback-v1 | \
  sudo tee /srv/northstar-restore/rollback/.northstar-rollback-root >/dev/null
sudo chown 10001:10001 /srv/northstar-restore/rollback/.northstar-rollback-root
sudo chmod 0600 /srv/northstar-restore/rollback/.northstar-rollback-root
```

Then run:

```sh
bash scripts/restore-backup.sh /srv/northstar-backups/northstar-... \
  --confirm-restore NORTHSTAR-RESTORE \
  --database-url-file /srv/northstar-secrets/restore-database-url \
  --upload-dir /srv/northstar-restore/uploads \
  --rollback-dir /srv/northstar-restore/rollback \
  --plaintext-staging-dir /run/northstar-restore
```

Mount `/run/northstar-restore` as a private tmpfs sized for the materialized
database archive plus expanded uploads. Compose supplies `/scratch` for this
purpose. `RESTORE_MAX_UPLOAD_OBJECT_BYTES`,
`RESTORE_MAX_UPLOAD_TOTAL_BYTES`, and `RESTORE_RESERVE_FREE_BYTES` bound archive
expansion and reserve free space. Filesystem quotas and free-space alerts are
still required because another process can consume capacity after preflight.

For Compose, stop `xmpp` first and pass the backup directory explicitly. The
restore service has no usable default command and still requires the same
confirmation phrase:

```sh
sudo docker compose stop xmpp
sudo docker compose --profile restore run --rm restore \
  /backups/northstar-YYYYMMDDTHHMMSSZ \
  --confirm-restore NORTHSTAR-RESTORE \
  --database-url-file /run/secrets/migrator_database_url \
  --upload-dir /uploads \
  --rollback-dir /rollback
```

The explicit phrase is required because the operation replaces the target
database. Before cutover, Northstar restores the dump into a private,
Unix-socket-only temporary PostgreSQL instance under the plaintext scratch
root; it never creates or drops a validation database in the target cluster.
It validates the archive and checks every live `uploaded=true` row
against a regular UUID-named file with the exact size and, for current rows, the
database-stored SHA-256 digest. The disposable instance also recreates the five
bounded workload roles and applies the repository migration, capability and
relation manifests as the non-superuser migrator. Thus even a same-size upload
changed together with the archive checksum is rejected when it disagrees with
authoritative database metadata, and a structurally restorable but
noncanonical database never reaches the target cutover.

Before it creates the rollback dump or installs the connection fence, restore
also proves that the current target can be reconstructed under the canonical
grant authority. The proof runs transactionally and is rolled back: a genuinely
empty database resolves to bootstrap, migration `0113` resolves to prepare, and
the complete current repository ledger resolves to exact. An unknown or partial
 ledger, or any noncanonical relation in the closed-world `public` schema, stops
 the restore while the current database and live UUID upload namespace remain
 unchanged. Incoming objects may already exist only in the private hidden
 staging directory and are removed by ordinary cleanup. Keep deployment-specific
 extensions in a separately owned schema with an explicit backup and ACL
 contract; do not add them to Northstar's `public` schema.

The cutover creates a private directory inside the upload volume, copies and
verifies incoming objects there, and keeps old objects there while switching
with same-filesystem atomic renames. A durable journal records each exact UUID,
size and digest before its rename; compensation consumes only those intents, so
an old and new object with the same UUID are not confused. Old objects remain in
that atomic rollback source until a complete verified and flushed copy exists
under the dedicated rollback root.

Immediately before database replacement, restore keeps four pre-opened
backends: a control backend in the `postgres` maintenance database plus a
coordinator, primary replacement and compensation backend in the target. The control
backend sets the target to `ALLOW_CONNECTIONS=false`. It does not require
`pg_signal_backend` and does not terminate peers: if any other target session
remains, restore rejects the cutover and reopens the unchanged database. Stop
Northstar and every other database client before retrying. Once only the three
verified target PIDs remain, no new target connection can enter;
a crash
therefore fails closed instead of admitting clients to a half-switched data
plane. The replacement
transaction recreates `public` as the verified migrator owner and applies the
same PUBLIC/runtime/backup ACL and default-privilege policy used after
migrations before committing. Incoming data always uses exact reconciliation
against the current release ledger/schema. If an ordinary post-cutover failure
requires database compensation, the pre-restore dump instead uses the
canonical automatic lifecycle resolver so an empty/bootstrap, migration-`0113`
prepare, or exact-current predecessor can be reconstructed without weakening
the incoming-payload contract. Exact old/new manifests before and after upload
activation detect a late filesystem mutation and prevent commit.

Database control and replacement use separate session and command lifecycles.
They share the restore parent, migrator credential, container and PostgreSQL
cluster, so they are not independent security or restart domains. The persistent
control backend connects to `postgres` and changes only the target database
connection fence. A separate target coordinator owns the database-local
maintenance lock, transaction barriers and post-barrier transaction-status
queries, preserving mutual exclusion with backup.
PostgreSQL rejects changing
`ALLOW_CONNECTIONS` from a session in that same database, so the migrator must
retain an explicit database-level `CONNECT` on `postgres` but receives no
database-level `TEMPORARY`; its control session pins `search_path` to
`pg_catalog,pg_temp`. Role initialization and existing-volume reconciliation
converge the maintenance database owner/ACL and remove arbitrary grantees. This
assumes the documented dedicated PostgreSQL cluster.
The primary replacement backend and
an independently pre-opened compensation backend execute incoming and rollback
SQL respectively. Any target session beyond the coordinator and those two workers aborts
cutover without being terminated. Each backend runs as an independently
registered and reaped child session over a private FIFO pair whose pathname is
removed after startup. The sessions share one parent, credential and container;
their split is command/lifecycle containment, not an independent security or
restart domain. A registered `O_RDWR` anchor exists for each FIFO only while the child
and parent establish their directional endpoints, preventing a child exit
between opens from blocking the restore process. Workers close inherited
anchors after redirection, and the parent closes and unregisters its anchors as
soon as both real endpoints exist. Workers and short-lived dump tools also
close inherited session and restore-floor-lock descriptors before execution;
this avoids Bash's single-coprocess bookkeeping while ensuring that normal
input closure produces EOF for that worker only. After new connections are
disabled, the control backend verifies that those three target PIDs are the
only remaining target sessions; PostgreSQL is not configured with a PID
allowlist.

Each replacement transaction acquires a unique transaction-level advisory lock
and calls `pg_current_xact_id()` before READY. The parent accepts exactly one
nonzero `xid8` and fsyncs an intent binding restore ID, target database,
incoming/rollback kind, barrier and exact executor before sending any schema
drop or dump bytes. Failure to persist that intent closes the executor input;
no destructive SQL has been sent. The replacement and checked-in grant policy
then commit with `synchronous_commit=on`.

The target coordinator acquires the same transaction lock and calls
`pg_xact_status(xid8)` in that barrier transaction, so EOF, DONE and worker exit
are never treated as commit evidence. Only `committed` or `aborted` advances the
state machine. `in progress`, `NULL`, malformed output or query failure keeps
PostgreSQL closed and preserves recovery evidence. A committed incoming XID
authorizes exact rollback compensation; compensation publishes and verifies a
different XID. Once the replay floor is durable, the fence can reopen only
when the incoming transaction is committed and the replacement generation is
authoritative. The replacement transaction also writes a private marker that
binds its restore ID, signed manifest digest, target database OID, outcome and
XID. Recovery requires that marker when PostgreSQL has discarded an old XID
status; missing or conflicting evidence leaves the database closed.

`SIGINT`, `SIGTERM`, shell errors and ordinary exits use one compensation path.
If pre-commit compensation or connection re-enable is incomplete, the script
does not delete its plaintext work directory or cutover journal and leaves the
database closed. Preserve every printed recovery path and do not blindly enable
connections. `SIGKILL`, host reset and power loss cannot run shell traps. After
all PostgreSQL clients from the failed process have exited, use the retained
cutover directory to resume the restore:

```sh
bash scripts/recover-restore.sh /srv/northstar-restore/uploads/.northstar-restore-cutover-RESTORE_ID \
  --database-url-file /srv/northstar-secrets/restore-database-url \
  --upload-dir /srv/northstar-restore/uploads \
  --rollback-dir /srv/northstar-restore/rollback \
  --rollback-state-file /srv/northstar-restore/floor/state \
  --backup-dir /srv/northstar-backups/northstar-... \
  --public-key-file /srv/northstar-secrets/backup-signing.pub \
  --age-identity-file /srv/northstar-secrets/backup-age-identity \
  --plaintext-staging-dir /run/northstar-restore \
  --confirm-stopped NORTHSTAR-RECOVER
```

The command checks the signed archive and decrypted objects, private journal,
original database OID,
transaction marker and exact object hashes. An aborted incoming transaction
restores the old object set. A committed incoming transaction finishes the
verified new set and records the restore in the trusted floor. While checking
the target, it temporarily allows one migrator connection, revokes workload
`CONNECT`, and reinstates `ALLOW_CONNECTIONS=false` before touching objects.
It keeps the fence closed if a check fails. For S3, set the target `UPLOAD_S3_*`
configuration and `NORTHSTAR_BACKUP_STORAGE_HELPER` before running the same
command. S3 recovery checks the signed source inventory against the journaled
fresh-key results, reads every new exact version and compares the committed
database locators and authority before advancing the trusted floor. An aborted
incoming transaction reopens the original database without deleting the new
attempt keys. Missing or changed versions leave the target closed for repair.

The unique rollback set contains a pre-restore database dump and verified old
uploads. These retained artifacts are plaintext by default even when the source
backup used age. Put the rollback root on encrypted, access-controlled storage
or transfer the complete set into the organization's encryption system. Retain
it until application validation succeeds.

If the restore uses `--rollback-age-recipient-file` and
`--rollback-age-identity-file`, it encrypts the pre-restore database dump before
writing it to rollback storage. The recipient file can list a separate recovery
key. Supply that key through `--rollback-age-identity-file` when running
`recover-restore.sh` after a hard crash; the recovery command checks it before
opening the target database. Keep old upload copies on encrypted storage even
with this option, since they are not encrypted individually.

Restore is intentionally not a backup-role operation: it receives the migrator
owner URL only in this stopped, explicit profile. After a successful restore,
run the one-shot `migrate` job and database-role audit before returning
production traffic:

1. run the server on isolated bind addresses with federation disabled;
2. run `sudo docker compose run --rm migrate` followed by
   `sudo docker compose run --rm database-grants`, verify the role/grant audit, then
   verify internal `/readyz` and ensure migrations are current;
3. test SCRAM login, roster, PEP device lists and bundles, encrypted MAM, MUC,
   HTTP Upload, and administration;
4. decrypt sampled history with a retained client device—server backups never
   contain OMEMO private keys;
5. record recovery-point and recovery-time results.

## OMEMO multi-device operational checks

The server stores the OMEMO 2 devices node as a single `current` item and the
bundle node as multiple device-ID items. Both nodes default to open access as
required for first contact and group chat. Other PEP nodes default to presence
access. Publish-options are treated as preconditions, malformed OMEMO payloads
are rejected before an atomic batch write, and device bundle items can be
retracted. PEP headline events are addressed to each subscriber and cross the
S2S router for remote roster subscribers instead of relying on polling.

The browser client reacts to its own device-list notifications. If two devices
publish concurrently and one overwrites the other, the missing device re-reads
the list and reannounces itself, as required by XEP-0384. Consumed one-time
prekeys are replenished with new monotonically rotating IDs rather than reused
IDs. Monitor PEP publication/retraction/retrieval rates when diagnosing device
initialization.

On August 25, 2026, against localhost with the development certificate, `test1`, `test2` and
`test3` authenticated and joined an existing members-only, non-anonymous room;
`test2` sent one message that Gajim displayed as end-to-end encrypted, and the
archive probe contained encrypted content without a plaintext sibling. The
Gajim version was not recorded. Repeat the client matrix on the release candidate
with recorded client versions and deployment TLS, including trust and multi-device
transitions.

### Browser device-transfer drill

The bundled browser's recovery control is a one-time device move, not a backup.
Before enabling it for users, complete the two-profile and crash-point drill in
[OMEMO_DEVICE_TRANSFER.md](OMEMO_DEVICE_TRANSFER.md): export on profile A,
verify A freezes and disconnects, import on profile B, verify every live/SM path
is cut, and prove A erases and cannot republish after the consumed high-water
generation. Repeat uncertain HTTP responses around prepare, seal and consume;
only the exact transfer/digest/consumer replay may succeed. Test expiry,
revocation, wrong account/passphrase, altered header/ciphertext, rollback to an
older package and loss of the destination during installation. Confirm that B
requires explicit contact re-verification and that no package bytes,
passphrase, derived key or private-state digest appear in PostgreSQL, logs,
metrics, traces or backups. The user must delete every package copy after a
successful import.

## Release checks

Static verification remains:

```sh
bash scripts/release-preflight.sh
```

Static preflight checks formatting, all targets, unit tests, Clippy with warnings
denied, migration-version immutability, Compose/config mapping, dependency
advisories and policy. Retain the output and exact commit with the release record.

### Tag artifact verification

Pushing the reviewed `v0.3.0` tag runs the release-preparation workflow. Wait
for all binary, image, checksum and attestation jobs to pass. The workflow must
leave a draft GitHub Release containing these seven files:

- `northstar-0.3.0-linux-amd64.tar.gz` and the raw
  `northstar-0.3.0-linux-amd64` binary;
- `northstar-0.3.0-windows-amd64.zip` and the raw
  `northstar-0.3.0-windows-amd64.exe` executable;
- `SHA256SUMS`, `IMAGE_DIGESTS` and `RELEASE-EVIDENCE.json`.

Download the complete draft asset set into an empty review directory and run:

```sh
sha256sum --check SHA256SUMS
```

For Windows review, independently compare
`(Get-FileHash -Algorithm SHA256 <file>).Hash` with the applicable entry. Then
verify the GitHub build provenance for every package, `IMAGE_DIGESTS`,
`RELEASE-EVIDENCE.json` and `SHA256SUMS`. Checksums detect corruption;
provenance identifies the source and build. Confirm that the evidence file's
commit, version and workflow run match the release candidate.

Extract each complete archive into an empty directory. Confirm the runtime and
license inventory, compare the extracted executable with its raw counterpart,
and run `xmpp-server --version` or `xmpp-server.exe --version`. The result must
be exactly the `0.3.0` build. Windows success is development/evaluation evidence
only and does not change the Linux AMD64 production baseline.

`IMAGE_DIGESTS` must contain exactly the `northstar`, `northstar-backup`, and
`northstar-database-grants` GHCR repositories. Pull each exact digest and verify
its Linux/AMD64 platform, manifest digest, GitHub provenance/SBOM, OCI
source/revision/version/license labels and expected non-root identity. Render
the release Compose override with those digest refs and confirm no Northstar
service retains a local build fallback. Only after these checks and the release
checklist pass may a maintainer publish the draft.

Runtime validation is not an unattended aggregate release command. After
authorization to start disposable isolated services, select each applicable
harness from [the release checklist](RELEASE_CHECKLIST.md) and
[the manual security plan](MANUAL_SECURITY_VALIDATION.md), review its target and
side effects, authorize it separately, and run it alone. Database/wire,
federation, component, browser, backup/restore, cluster, 1,000-resource,
fault-injection and adversarial checks must not share an operator database or be
silently chained by `scripts/release-runtime-validation.sh`. Record the exact
commit/artifact, configuration, environment and result for every selected
harness.

The 1,000-resource harness uses authenticated sessions without initial
presence. When separately authorized, it covers connection/authentication,
addressed full-JID delivery, a bounded SM resume sample, overload recovery and
process/database resource bounds. It is a design/regression envelope, not a
model of 1,000 active users or a production capacity SLA.

DANE public DNS and CA-specific CRL rotation are intentionally operator checks,
not facts established by the isolated runtime gate. Record external preflight,
served-chain, revocation/reload and third-party-client evidence separately.

Run `sudo sh scripts/check-deployment.sh` against the real ignored `.env` and
protected external secret root before exposing traffic. In addition to DNS name,
expiry and key-match checks it rejects self-signed/SHA-1/weak-key certificates
and private-key modes other than `0400`/`0600`, secret symlinks and mismatched
Compose database credentials. `release-preflight.sh --production` runs the same
check after the source checks, which also reject mutable GitHub Action
references and unpinned container images. This is a local gate, not a substitute for testing the served
chain, CRL rotation, DNSSEC/SRV/TLSA, SNI and reverse proxy from an external
network. OCSP/AIA retrieval is not implemented.

The runtime container is UID/GID `10001:10001`, has a read-only root filesystem,
all Linux capabilities dropped, `no-new-privileges`, a PID limit, bounded tmpfs,
and a binary `/readyz` health probe that does not require adding curl or a shell
tool. Caddy, Prometheus and Grafana have corresponding read-only/capability/PID
bounds where their writable named volumes permit it. All Dockerfile bases and
third-party images in the base Compose file are pinned by manifest digest. The
release override defaults to exact `0.3.0` selection tags so it can be rendered
before per-run digests exist; production must replace all three Northstar refs
with the reviewed values from `IMAGE_DIGESTS`. Dependabot or a scheduled
operator review must deliberately update both a human-readable tag and its
digest so security fixes are not silently missed.

Northstar, the backup/restore jobs, and Grafana run as explicit non-root numeric
users. The official PostgreSQL image retains its root entrypoint only long enough
to initialize volume ownership and then drops to its `postgres` user. The
official Caddy image retains UID 0 so it can bind host-facing ports 80/443, but
Compose drops every capability except `NET_BIND_SERVICE`, enables
`no-new-privileges`, and makes its root filesystem read-only. Treat the Docker
daemon and these two audited image entrypoints as part of the host trust boundary;
operators requiring rootless containers should move the proxy to unprivileged
container ports and pre-provision writable Caddy volume ownership.

Every GitHub Action is pinned to a full commit SHA with its release in a comment,
which is the immutable form enforced by GitHub's Actions policy. Review upstream
release notes and update the SHA/comment together; never replace it with a moving
major tag. CI and the digest-pinned builder both assert Rust `1.97.1`; update the
compiler, builder digest and lockfile as one reviewed change. CI generates all
certificate and secret fixtures under `/tmp`, checks
that failures never echo a private-key fragment, and deletes the fixtures on
exit.

## REST history, API documentation and ambiguous operations

`GET /api/v1/history` is an HTTP projection of the same `MamArchiveQuery` used
by XMPP MAM. Bare and full `with` filters, inclusive `start`/`end`, extended
`before_id`/`after_id`/`ids`, and bounded XEP-0059 first/last/before/after/index
pages are evaluated with XEP-0191 visibility and cursor ownership inside one
repeatable-read PostgreSQL snapshot. Direct MAM pages are chronological unless
`flip=true`; `first`, `last` and `first_index` remain chronological regardless
of response order. A page also ends at 1 MiB of stored messages, with one
message at least; `complete` is then false and the next page continues there.
Existing `with`/`limit`/opaque-`cursor` callers remain
newest-first. Do not add a direction filter until archive admission persists an
authoritative direction and an upgrade can represent old rows honestly; the
current API rejects that unknown parameter.

The exact reviewed `docs/openapi.yaml` is served at `/api/openapi.yaml`.
`/api/docs` serves only local, SHA-256-checked Swagger UI 5.32.14 assets. Its
initializer disables authorization controls, every submit method, credential
persistence and the external validator; its HTML uses a documentation-specific
CSP with `default-src 'none'` and only same-origin script/style/connect access.
Treat it as a read-only reference. Use a separately controlled client for API
mutations and never weaken this policy merely to obtain a convenient Try button.

For a durable administrator mutation, retain the caller-chosen
`Idempotency-Key` and the returned operation ID. If the HTTP response is lost,
retry the exact same method, route, target, media type and body with that key;
the stored response returns the original operation ID and does not enqueue a
second effect. `GET /api/v1/admin/operations/{id}` is the authoritative final
state. The web console also supports exact-ID lookup. For a fan-out operation,
filter `/targets` by `status=indeterminate`, inspect each target's full payload
and result, record secret-free external evidence for each target, then reconcile
the parent. Attempting the parent too early is a stored `409 Conflict`, never an
internal error. Manual success is refused while any target did not succeed;
manual failure may be recorded only after every indeterminate target has been
resolved. Every reconciliation is reauthorized, idempotent and audited with its
own request ID. `indeterminate` never proves success or failure and must not be
used as permission to retry the external effect blindly.

## XMPP administration control plane

XEP-0050 command sessions and the advertised XEP-0133 administration state
are durable in PostgreSQL. An administrator is reauthorized against the
current account status and credential generation when a form is submitted;
demotion, disablement or password-driven session revocation therefore closes
stale command sessions on every node. Invalid form semantics release the
execution claim so the same form session can be corrected. Successful results
are cached for safe IQ retry. An ambiguous crash after a separately committed
business mutation is fail-stop: the server does not automatically replay the
operation, and the audit log plus target state must be inspected.

Registration invitations belong to the deployment, not to the
administrator who created them. Demoting, disabling or deleting the
creating account leaves its outstanding invitations redeemable until they
expire, run out of uses or are revoked. Deletion only clears the creator
reference, and an account later created at the same address is never
shown as their creator. When an administrator leaves, or their account
may be compromised, list the invitations (`GET /api/v1/admin/invitations`
shows each creator) and revoke the ones that must not outlive that role.

`REGISTRATION_RATE_PER_HOUR` limits public registrations admitted in the
last hour across the deployment. [Migration
`0169`](../migrations/0169_public_registration_admissions.sql) records each
admission in `public_registration_admissions`, which the limit counts.
Deleting an account does not return its admission, and accounts created by
an administrator or the bootstrap step are not counted. The migration seeds
the current hour from the registration audit log. An invitation's expiry is
checked against the database clock when its row is locked, not when the
registration transaction started, so a registration delayed past the
deadline is rejected and consumes no use. Where an invitation is required,
registration without a valid one gets the same answer for a taken and a free
username, and a taken username consumes no use of a valid one.

The REST registration switch and island-mode switch are PostgreSQL settings.
Nodes refresh them once per second; entering island mode stops new federation,
clears local outbound routes and rejects stanzas on already-authenticated S2S
connections. Federation command rules accept domain, bare-JID and full-JID
entities. Domain rules apply to the whole peer, bare rules to all resources of
that account, and full rules to exactly one resource. Static environment
allow/deny policy remains the outer ceiling.

`ENABLE_XMPP_SERVICE_CONTROL=false` remains the safe default. When enabled,
restart/shutdown requires the exact confirmation phrase and a 5–3600 second
delay. PostgreSQL admits only one active generation; every process started
before its database-clock fire epoch observes it and exits. The process stops
through the same graceful path as SIGTERM, so MUC occupants receive the
XEP-0045 shutdown notice (status 332) first. A replacement
service manager must be configured if `restart` is expected to start a new
process—Northstar intentionally cannot override systemd, Docker or Kubernetes
restart policy. Announcements are routed to currently available sessions and
are not persisted in the service-control row.

After a clean stop the exit status tells the service manager which command
ran:

| Command | Exit status | Effect with `Restart=on-failure` (systemd) or `restart: on-failure` (Compose) |
| --- | --- | --- |
| `shutdown` | `0` | stays stopped |
| `restart` | `75` (`EX_TEMPFAIL`) | a new process is started |
| any shutdown error | `1` | a new process is started |

A policy that always restarts (`Restart=always`, `unless-stopped`) restarts
after `shutdown` too; use `on-failure` where `shutdown` must keep the node
stopped. With systemd that is enough, because an enabled unit starts at boot in
any case. Docker, however, does not start an `on-failure` container again after
a reboot of the host or a restart of the Docker service: the server ended
cleanly, with status `0`. The bundled `docker-compose.yml` therefore runs the
`xmpp` service with `unless-stopped`, and `shutdown` acts like `restart` there.
Set `XMPP_RESTART_POLICY=on-failure` in `.env` if `shutdown` has to keep the
node stopped, and have the host run `docker compose up -d` at boot, for example
from a systemd unit.

Welcome/MOTD delivery uses a 30-second PostgreSQL lease. The ledger is marked
delivered only after the stanza enters the connection queue. A crash before
that point is retried after lease expiry; a crash after queue acceptance but
before the database acknowledgement can produce a duplicate, so this path is
at-least-once rather than falsely claiming exactly-once socket delivery.
