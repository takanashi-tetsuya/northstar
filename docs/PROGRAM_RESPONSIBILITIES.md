# Program responsibility and authority model

This document defines which Northstar program, module, task and database
identity owns each capability. It describes the current implementation. A
statement such as "must not" is paired with the mechanism that enforces it;
where no hard isolation exists, the remaining shared authority is stated
explicitly.

## Enforcement vocabulary

| Level | Meaning | What it protects against | What it does not protect against |
| --- | --- | --- | --- |
| PostgreSQL ACL/owner | Separate login, ownership, relation/routine grants and role attributes enforced by PostgreSQL | ordinary runtime code or a leaked low-privilege credential crossing a database capability boundary | compromise of bootstrap/migrator or the PostgreSQL server |
| Child process/session | Different PID, file descriptors, command stream and exit status under one parent | lifecycle attribution, accidental command crossover and some failure propagation | secret, address-space ancestry, container, credential or restart-domain separation |
| Separate container/credential | Different environment, mounted secrets, database identity and independently started container/job | accidental secret/authority sharing and failure propagation between deployment jobs | host/root compromise or compromise of a shared database/object store |
| Rust visibility and typed port | private fields, narrow service methods and typed outcomes | accidental call paths and transaction composition in protocol code | arbitrary-code execution in the server process |
| Supervised Tokio task | registered identity, heartbeat, restart/fail-fast policy and bounded shutdown | silent worker death and discarded task handles | corruption of the shared process or database identity |
| Static CI gate | source-shape, dependency and responsibility invariants checked before merge | architectural drift visible in source | runtime equivalence, unreachable code or a compromised CI system |
| Runtime state-machine check | identity epochs, leases, fences, markers and explicit transition ordering | stale actors, retries and ordinary process interruption | a fully compromised authority holding the same credential |
| Documented convention | review rule without an independent technical boundary | reviewer/operator mistakes when followed | malicious or buggy code that ignores it |

## Responsibility dimensions

“Owns a feature” is too broad to be a useful security statement. Every request,
stanza, worker attempt and maintenance operation is therefore divided into the
following responsibilities. One component may own more than one adjacent
responsibility, but the transfer point and enforcement mechanism must remain
explicit.

| Responsibility | Question it answers | Owner may return | Owner must not assume |
| --- | --- | --- | --- |
| admission | May this byte stream, request or attempt consume resources now? | bounded permit, rejection or retry instruction | authenticated identity, business authorization or successful persistence |
| parsing and canonicalization | What exact typed command did the peer send? | validated frame/stanza/request and canonical identifiers | permission to execute it or a database transaction |
| authentication | Which account, domain, component, node or administrator controls this connection? | principal plus transport/channel-binding evidence | permission for a particular mutation |
| authorization and policy | May this principal perform this command against this target in this snapshot? | authorized command/plan or typed denial | that a later commit or external effect succeeded |
| durable transaction | Which rows, locks, identities, claims and outboxes change atomically? | committed typed result, replay/conflict or rollback/error | socket/object-store delivery after commit |
| external execution | Which bounded socket, Redis or object-store action is attempted? | transfer acknowledgement, retryable failure or indeterminate result | authority to rewrite the committed business decision |
| publication | Which peer, route, cache, metric or HTTP/XMPP response observes the result? | protocol response, route event or observation | durable truth merely because publication succeeded |
| recovery and reconciliation | What must happen after interruption or an indeterminate effect? | recovered, retried, compensated, quarantined or fail-closed state | permission to guess an ambiguous commit/effect outcome |
| audit and observation | What bounded evidence proves health, policy and transition history? | fixed-cardinality metrics, health state and redacted audit facts | mutation authority or access to secret/plaintext payloads |

Authority does not flow back to a caller with a result. A protocol handler that
receives `Committed` does not gain the repository transaction; an executor that
emits `DONE` does not gain outcome-arbitration authority; a worker that claims
an outbox row does not gain authorization-policy ownership. Retries re-enter at
the responsibility that owns the durable identity or claim rather than
re-running all earlier decisions informally.

## Executable programs and deployment identities

| Program or mode | Inputs and secrets | Owned capability | Explicitly forbidden | Transaction/failure boundary | Supervision and isolation | Residual authority |
| --- | --- | --- | --- | --- | --- | --- |
| `xmpp-server migrate` | migrator URL and XMPP domain | verify migrator identity and apply the embedded SQLx migration chain | network listeners, runtime/backup credentials and normal message processing | one-shot process; migration transactions are owned by SQLx/PostgreSQL | separate Compose job and exit code | migrator owns the application database/schema |
| `database-grants` | migrator URL, migration ledger and capability manifest | converge exact database/schema/default ACL and reviewed routine grants | application traffic, bootstrap password and backup reads | one policy transaction guarded by a target-local advisory lock | separate image/job | shares the migrator identity with migration and stopped restore |
| `xmpp-server` runtime | runtime URL, command URL, TLS/cluster/abuse secrets, optional application bootstrap-admin password and service configuration | one startup-only administrator ensure step, then C2S/S2S/components, HTTP, routing, domain services and supervised workers | PostgreSQL bootstrap/migrator/backup credentials and schema DDL | the bootstrap-admin password is consumed before `ServerNode`; listener failure then cancels the service; new business transactions belong to services/repositories, while tracked API/cluster/federation legacy paths still own direct persistence | one OS process with supervised top-level and worker tasks | runtime services share one address space and mostly one runtime DB role; startup still temporarily holds an account-creation secret |
| online backup | backup URL, completed upload objects, signing key and age recipients | consistent read-only dump, object manifest, lineage, signature and encryption | database mutation, restore and migrator/runtime secrets | one-shot job; an artifact becomes valid only after its final `READY` publication | separate backup container and backup DB role | database snapshot and object capture are coordinated by completed-upload ordering, not one distributed transaction |
| stopped restore parent | verified archive, migrator URL, rollback roots and decryption material | cutover state machine, child registry, journal, connection fence and compensation decision | treating child exit/EOF as commit evidence | catchable failures converge on compensation; hard kill/power loss retains recovery evidence | separate one-shot restore container | holds the broad migrator credential and can bypass child routing if compromised |
| role bootstrap/reconciliation | audit uses only the selected connection/bootstrap credential; initialization/apply additionally receives all workload password files | audit or create/repair roles, owner and cluster/database ACL policy | application serving and long-lived secret exposure | guarded one-shot operation and post-apply audit | PostgreSQL init process or explicit maintenance job | bootstrap is a superuser and is a break-glass authority |

The PostgreSQL bootstrap/superuser credential is never mounted into migration,
runtime, backup or restore. This is distinct from the optional application
bootstrap-admin password: the runtime loader receives that password, uses the
ordinary runtime capability to ensure the configured administrator, and only
then clears the configuration field while constructing `ServerNode`. The runtime
process also receives ordinary and command-only database credentials. They are
separate PostgreSQL authorities but still exist in the same OS process.

### Binary mode matrix

| Invocation | Database identity and access | Server must be stopped | Output/data sensitivity | Failure boundary |
| --- | --- | --- | --- | --- |
| `xmpp-server --version` | none | no | public version line | one-shot, no configuration or logging initialization |
| `xmpp-server --healthcheck [IP:PORT]` | none directly; before loading `Config`, probes the explicit literal address or the fixed default `127.0.0.1:8080` | no | HTTP status only | literal-address bounded one-shot network probe; it does not discover a configured non-default HTTP bind |
| `xmpp-server audit-identities --dry-run` | one caller-supplied connection; the tool enforces a repeatable-read read-only transaction but does not attest the PostgreSQL role name/capability manifest | no, but a quiet snapshot improves operational interpretation | report-local pseudonyms by default; raw identity values only with explicit sensitive-output option | operator must supply the runtime/read-only identity; the tool never migrates or repairs, and nonempty findings return failure after the JSON report |
| `xmpp-server migrate` | migrator, maximum two connections | yes for production schema transition | migration identifiers/errors, no business export | one-shot SQLx migration/verification process |
| `xmpp-server pie export` | bounded runtime-role pool | no business-data mutation, but it appends an `audit_log` record after publishing the export file | owner-only portable account data; may contain archives, never plaintext password export | file publication and audit insertion are not one atomic boundary: audit failure returns an error but can leave the completed file, an explicit operational debt |
| `xmpp-server pie import` | migrator in production; serializable write transaction and audit record | **yes** | reads an operator-supplied bounded PIE tree; plaintext password import requires explicit opt-in | dry-run executes then rolls back; normal import commits all selected users atomically |
| `xmpp-server` | runtime plus command-only pool and auxiliary runtime-identity pools | n/a | long-lived protocol/HTTP service | startup attestation precedes listeners; listener/critical-worker failure coordinates shutdown |

The Cargo target is named `northstar-server`; the installed release executable
is `xmpp-server`. This naming difference does not create separate programs or
authorities.

## Independently started process roles

The same executable supports the following explicit startup compositions. See
[Subserver deployment](SUBSERVERS.md) for the supported one-host deployment and
its Compose overlay. These are independent OS processes of the same binary.

| Command | Owns | Inputs and secret authority | Excluded capability |
| --- | --- | --- | --- |
| no command or `serve standalone` | compatible combined server with embedded archive and subscription cleanup workers | general runtime configuration and existing core secrets | cannot coexist with another retention owner for the same database/schema |
| `serve core` | existing public listeners, sessions, routing, administration and remaining core workers | general runtime configuration and existing core secrets | does not register archive or subscription cleanup |
| `serve maintenance` | archive/audit/offline retention, physical PubSub subscription cleanup and loopback health | database connection, domain, bounded retention policy; skips `.env` and does not load core signing/keyring configuration | no `ServerNode`, public listener, session or routing authority |

Supported split deployment runs one core and one maintenance process against a
shared PostgreSQL runtime role. This is process/secret separation, while the
runtime credential retains the existing broad database grants. It is not
per-domain database privilege isolation. The archive context holds repository
operations, immutable retention policy, ten shared counter cells and a readiness handle. The
subscription cleanup context holds its own repository port, narrow counters and
readiness handle. Their PostgreSQL adapters share the existing maintenance pool.
The health server receives only the two read-only
readiness handles, registry and metrics.
The production source gate fixes this capability inventory. Maintenance uses
three connections at most; the core primary-pool cap is derived from the
existing runtime-role limit minus four auxiliary core connections and three
maintenance connections (currently 57). The overlay retains the core default of 32.

Every retention entry point claims the same database/schema-scoped PostgreSQL
session advisory lock before activating work. Standalone retains the lock on
its already reserved runtime-control connection, without reserving another
primary-pool slot. Maintenance holds one of its three connections. Both close
the physical session when ownership ends. Maintenance probes that exact session
every five seconds with a three-second query deadline; loss cancels and joins
both cleanup workers. Standalone uses the existing critical runtime-control coordinator:
idle ticks only pulse liveness and cannot clear preceding database failures.

This is bounded detection and cancellation, with possible **bounded overlap**
after ownership-connection loss. Work already submitted through another pool
connection is not fenced by the advisory session. Existing bounded batches,
legal-hold checks and idempotent deletion remain required; the lock does not
provide an exactly-once transaction guarantee. The experimental cluster fixture
uses a standalone node A and core-only node B, including restarts; that mixed
fixture is not an additional supported deployment topology.

| Process-qualified worker/observer | Registration owner | Criticality / mode | Stall watchdog | Shutdown | Owned work and health |
| --- | --- | --- | --- | --- | --- |
| `maintenance/archive-retention` | `serve maintenance` | restartable / continuous | 2 × retention interval + 60 s | immediate | bounded archive/audit/offline cleanup; readiness requires a complete successful pass and drops at the first failed or incomplete pass |
| `maintenance/pubsub-subscription-cleanup` | `serve maintenance` | restartable / continuous | 110 s | immediate | physical expired-subscription cleanup every 60 s, with a 40 s total pass budget and 1,000-row batches; readiness drops during a pending or failed pass and only its own successful pass restores it |
| `maintenance-ownership` | `serve maintenance` main loop | critical health observer; **no task/factory** | none; exact locked-session probe every 5 s with 3 s deadline | immediate | first probe failure cancels the process; no pool-substituted ownership check |

Maintenance exposes only loopback `/healthz`, `/readyz` and `/metrics`; readiness
requires both independently successful cleanup passes and healthy supervision.
It does not query PostgreSQL or disclose failure details. Its listener caps active
connections at 16, headers at 4 KiB and each request at two seconds. Cancellation
closes the listener and joins/aborts every accepted connection.

## Runtime layers

| Layer | Accepted input | Owned capability | Explicitly forbidden | Transaction or failure boundary | Supervisor | Actual isolation | Remaining shared authority |
| --- | --- | --- | --- | --- | --- | --- | --- |
| configuration/secret loader | CLI, environment, `.env` and secret files | syntax/semantic validation, file checks, single ownership transfer and zeroization | logging, cloning or leaving raw secret values in shared configuration | failure precedes every listener | top-level `main` | initialization phase in runtime process | secrets coexist briefly while state is constructed |
| `ServerNode` assembly | validated configuration, pools, routers, stores and key owners | compose services and process-local routing capabilities | becoming an unconstrained public service locator | construction is all-or-nothing before listener start | top-level `main` | Rust private fields/accessors | no public fields; some internal callers still receive broad state |
| XMPP/BOSH/WebSocket transport adapters | untrusted TCP/TLS bytes, XMPP HTTP frames, peer/proxy identity | framing, size/depth/time budgets, TLS provenance and connection lifetime | business SQL, archive policy and account authorization | per-connection failure closes that connection; listener exit is service-fatal | top-level listener set plus connection actor registry | Tokio tasks in runtime process | shares memory with protocol and services; the REST edge is tracked separately because legacy routes still own direct database access |
| protocol session | framed XML plus authenticated transport state | stream/SASL/bind/SM state machine, stanza parsing, XMPP errors and resource-ordering | production `db::*` authority, SQLx, `PgPool` and `state.pool` | one connection actor; durable resume is delegated to SM service | connection actor registry | Rust module/static gate | may call typed `ServerNode` services and live routing; `#[cfg(test)]` is outside zero-reference count |
| application service | prepared identities/commands from protocol or HTTP | authorization snapshot, policy, transaction intent and typed result | parsing raw transport frames or exposing raw transactions upward | service method defines one business operation and its commit-before-side-effect rule | caller task or dedicated worker | private Rust capability with injected repository ports | production service code has no direct SQLx pool or query; repositories still share the runtime database role |
| database repository responsibility | typed service or legacy runtime request | SQL, lock order, transaction, durable identity, admission/outbox invariant | XML/HTTP parsing, socket delivery and retry policy | PostgreSQL transaction/routine/constraint | caller plus PostgreSQL | mostly `src/db/*`, migration constraints and PostgreSQL ACL | repository responsibility is not yet a universal directory boundary: some services, API, cluster, federation and worker paths still contain direct persistence |
| live routing/outbound | authorized delivery plan and exact route incarnation | transport-neutral ordered admission, bounded adapter queues, route ABA fence, SM/BOSH/socket ownership transfer and slow-peer disconnect | re-deciding privacy/blocking or claiming a DB transaction committed | the ordered-output port returns every backpressured, closed or stale item; ownership moves only at an explicit transfer point | connection actors | process-local data plane; Tokio is one injected sink adapter | online sessions and MUC maps are volatile by design |
| worker registry | worker closure, criticality, mode and heartbeat | unique registration, restart/backoff, readiness degradation and fatal cancellation | detached `JoinHandle`, unreported exit or infinite silent retry | one supervised attempt at a time | `WorkerRegistry` | supervised Tokio tasks | several closures still receive broader `Arc<ServerNode>` access than their target ports |
| observability | internal health/metrics request | bounded cached readiness and metrics rendering | business mutation or anonymous public DB amplification | read-only probe deadline; readiness can degrade independently of commits | HTTP/metrics top-level tasks | separate listener, same process | readiness uses bounded runtime DB access |

### `ServerNode` capability boundary

All fields are private, and CI rejects any newly public field. This limits
direct access across modules; it does not make an `Arc<ServerNode>` a narrow
capability. Session cleanup, some workers and transport entry points still
need dedicated contexts before this boundary is complete.

Private `ServerNode` fields include `pool`, `sessions` and `metrics`, along with
database keyrings, FAST/Dialback material, stores, component credentials,
service objects and worker registry. Protocol handlers use purpose-specific
methods for staged binds, SM takeover and exact route checks. HTTP, transport
and worker paths record metric events through named methods rather than holding
the registry.
TLS is held in a private context. C2S and S2S handshakes receive one immutable
configuration snapshot; certificate-session registration checks the current
revocation state, and the operation worker retains the existing atomic reload.
Federation outbox admission uses a private application service with a database
repository. Protocol callers can enqueue, obtain a copied policy, or wake the
dispatcher after their own transaction commits; they cannot access its pool.

## Runtime process topology and failure ownership

The core or standalone server process has two distinct supervision planes.
Maintenance has its separate composition described above. Top-level service
tasks are availability-critical listeners/engines: an
unexpected return cancels the whole process. Registry workers have a declared
criticality, heartbeat contract and restart policy. Neither plane may detach a
task whose disappearance would change accepted behavior.

### Top-level service tasks

| Registered task | Entry point | Owns | Unexpected exit | Does not own |
| --- | --- | --- | --- | --- |
| `XMPP` | `xmpp::serve_tcp` | STARTTLS C2S accept loop and connection-actor admission | process-fatal | session business transactions |
| `XMPPS` | `xmpp::serve_xmpps_tcp` | direct-TLS C2S accept loop | process-fatal | certificate policy mutation or account authorization |
| `S2S` | `s2s::serve` | inbound STARTTLS accept loop plus the outbound STARTTLS/direct-TLS federation actors that deliver claimed outbox rows | process-fatal | local account identity, message commit arbitration or draining the outbox |
| `federation outbox` | `northstar_s2s::outbox_worker::serve` | periodic and woken durable federation outbox drains: expiry and its bounces through the inbound router, authenticated route recovery and claims; with federation disabled by policy, expiry only | process-fatal; a failed drain logs and the next poll retries | delivering on a socket or delaying an S2S accept |
| `S2S TLS` | `s2s::serve_s2s_tls` | inbound direct-TLS federation accept loop | process-fatal | outbound transport selection or DNS/federation policy authority outside its typed inputs |
| `external component` | `components::serve` | component stream authentication, route registration and delivery attempts | process-fatal | granting a component unconfigured domains |
| `durable operation worker` | `northstar_operations_xmpp::operation_runtime::serve` | administrator operation journal claims and bounded execution | unexpected task exit is process-fatal; repeated in-loop database/business errors currently log and sleep without WorkerRegistry heartbeat, an explicit supervision debt | HTTP authentication or inventing completion after an indeterminate effect |
| `TLS reload signal` | `runtime::tls_reload_signal::serve` | loading the certificate files again after SIGHUP (Unix only) through the same effect as the administrator operation | process-fatal; a refused certificate logs and the previous one stays in use | choosing or writing certificate files |
| `HTTP` | `api::serve` | REST/static/BOSH/WebSocket/upload request admission and response lifecycle | process-fatal | bootstrap/migrator access or XMPP session state-machine shortcuts |
| `Web administration` | `api::serve_administration` | administrator API and static administration client lifecycle; loopback, or behind a proxy that presents the gateway token | process-fatal when enabled | public web-client serving, metrics, XMPP session shortcuts or non-loopback exposure without the gateway token |
| `metrics` | `api::serve_metrics` | private observability listener and cached bounded snapshots | process-fatal | business mutation or unrestricted database probing |

Long-lived C2S, BOSH, WebSocket, S2S and external-component actors are
registered in the connection-actor registry. Listener shutdown first closes
their admission; actor shutdown then drains or aborts those registered actors.
Ordinary REST, upload, administration and metrics HTTP connections are not actor-registry
members: their sockets and in-flight requests belong to Axum's graceful-server
shutdown and request/body-sidecar lifetimes.

### Supervised registry workers

| Worker name | Registration owner | Criticality / mode | Stall watchdog | Shutdown | Owned recovery/work | Failure effect |
| --- | --- | --- | --- | --- | --- | --- |
| `abuse-key-deployment-authority` | `state/workers/abuse.rs` | critical / continuous | `2 ×` authority poll interval | immediate | verify active HMAC key deployment/generation authority | the first returned validation error/timeout, panic or watchdog expiry terminates the critical attempt and cancels the service |
| `deployment-capacity-session-leases` | `state/workers/session.rs` via `northstar_stream::capacity_maintenance::serve_renewal` | critical / continuous | `2 ×` lease interval | immediate | renew the local process's routable session-capacity leases and the unexpired privacy active-list selections of the connections whose leases it refreshed | terminal attempt/liveness failure cancels the service; an idle node performs no database work in this worker |
| `federation-peer-leases` | `state/workers/session.rs` via `PeerCredentialTable::renew_round` | restartable / continuous | `4 ×` lease interval | immediate | renew this node's peer-domain credential leases (migration 0248), issue again for connections whose lease lapsed or whose issuance failed, and reap expired peer leases | a failed round returns the error and the supervisor restarts the worker; an expired lease proves nothing in the meantime |
| `deployment-capacity-lease-reaper` | `state/workers/session.rs` via `northstar_stream::capacity_maintenance::serve_reaper` | restartable / continuous | 120 s | immediate | elect one transaction-scoped PostgreSQL advisory-lock holder to reap expired deployment session leases, then delete expired privacy active-list selections in a bounded batch | a busy peer causes a no-op election result; unexpected database failure degrades readiness and retries without cancelling healthy local routes |
| `background-maintenance` | `state/workers/maintenance.rs` | restartable / continuous | 180 s | immediate | bounded expiry/cleanup for sessions, FAST, SM, admin and auxiliary state | readiness degrades and the guardian rebuilds the attempt with backoff |
| `account-deletion-recovery` | `state/workers/maintenance.rs` binds [auth-xmpp account deletion](../crates/contexts/auth/northstar-auth-xmpp/src/account_deletion.rs) | restartable / continuous | 1,200 s | immediate | resume fenced account deletion, SM teardown and storage reconciliation | readiness degrades and the durable claim is retried by a rebuilt attempt |
| `upload-storage-reconciliation` | `state/workers/upload.rs` | critical / continuous | 600 s | immediate | reconcile slot/object/cleanup authority and storage namespace | proven authority drift, watchdog expiry, or the critical business-health error threshold (currently three consecutive unproven-authority reports) cancels the service; provider failures and a backlog are logged, counted and alerted but never cancel it; a catalog or ledger read error closes upload writes and readiness; waiting ticks only pulse liveness until the respective 15 s or 60 s retry; they neither recount nor clear failures; confirmed violations retain per-tick termination even when the other audit is waiting |
| `archive-retention` | `state/workers/maintenance.rs`, standalone only | restartable / continuous | derived retention maximum-silence interval | immediate | after startup ownership claim, apply archive lifecycle policy in bounded batches | readiness degrades and the claim-safe attempt restarts; core explicitly omits this registration |
| `pubsub-subscription-cleanup` | `state/workers/maintenance.rs`, standalone only | restartable / continuous | 110 s | immediate | after the shared startup ownership claim, physically clean expired subscriptions every 60 s with a 40 s total pass budget and 1,000-row batches, independently of delivery admission | registry health follows the restartable-worker policy; core omits this registration and logical expiration checks remain in force |
| `admin-session-cleanup` | `state/workers/operations.rs` | critical / continuous | 90 s | immediate | revoke credential generations and exact live connections | failure or silence cancels the service rather than delaying security revocation |
| `redis-pubsub` | `state/workers/cluster.rs`, cluster only | restartable / continuous | 45 s | immediate | receive authenticated route/control hints | cluster readiness degrades and the listener restarts; Redis never becomes durable authority |
| `account-revocations` | `state/workers/cluster.rs`, cluster only | critical / continuous | 10 s | immediate | with a narrow service/route/cluster context, consume committed PostgreSQL account fences and acknowledge exact revisions; wake on NOTIFY with a 1 s fallback | database errors fence local routes; repeated errors, task exit or watchdog expiry shut down the node |
| `cluster-maintenance` | `state/workers/cluster.rs`, cluster only | restartable / continuous | 90 s | immediate | renew/reconcile PostgreSQL node/route leases and disconnect sessions whose authentication or user-agent login generation is stale | cluster readiness degrades and lease-safe work restarts; failure also removes this secondary credential-revocation reconciliation path |
| `standalone-session-authority` | `state/workers/cluster.rs`, standalone only | restartable / continuous | 45 s | immediate | every 15 s compare the authentication and user-agent login generation of all local sessions with one PostgreSQL snapshot and disconnect the stale ones, because an operator command changes an account outside the server process | a failed pass disconnects nothing; readiness degrades and the next pass retries |
| `standalone-muc-occupancy` | `state/workers/cluster.rs`, standalone PostgreSQL MUC only | restartable / continuous | 45 s | immediate | resolve and renew exact room occupancies in 128-actor batches every 15 s | a failed pass never extends the 90 s lease deadline; expired local actors are removed and their sessions disconnected before another database attempt |
| `muc-groupchat-repair` | `state/workers/cluster.rs`, cluster only | restartable / continuous | 30 s | immediate | every 2 s compare this node's per-route groupchat cursors with the room sequences (migration 0250), refill a sequence missing for a full round from the MUC archive once per route, drop cursors of departed routes, and reap expired ledger rows every minute | a failed round returns its error to the heartbeat and the next round retries; live groupchat delivery does not depend on it |
| `muc-private-outbox` | `state/workers/cluster.rs`, cluster only | restartable / continuous | 30 s | immediate | every second acknowledge the MUC private deliveries this node handled and publish due, unacknowledged outbox rows (migration 0252) again to their target node, at most 64 per round; every 30 s renew this node's receiver row, forget expired per-connection delivery records and reap expired rows | a failed round returns its error to the heartbeat and the next round retries; an unflushed acknowledgement only causes a resend that the target acknowledges again |
| `presence-liveness` | `state/workers/cluster.rs`, cluster only | restartable / continuous | 180 s | immediate | every 60 s ask, 2,048 full JIDs per call, which contacts that this node's local resources last saw available on other nodes still hold a session lease (migration 0253), and send each resource an unavailable presence for a contact missing two rounds in a row | a failed round returns its error to the heartbeat and the next round retries; presence delivery does not depend on it |
| `roster-reconcile` | `state/workers/cluster.rs`, cluster only | restartable / continuous | 120 s | immediate | every 30 s read, for at most 512 accounts per call, the roster version and the aged pending subscription summary of this node's local resources (migration 0251); repair a roster cursor that stays behind for two rounds from the journal, and replay pending requests at least 60 s old to available resources whose summary changed | a failed round returns its error to the heartbeat and the next round retries; live roster pushes and subscription requests do not depend on it |
| `cluster-failure-policy` | `state/workers/cluster.rs`, cluster only | critical / continuous | 15 s | immediate | enforce fail-closed cluster policy when authority is lost | any terminal attempt or silence cancels the service |

Workers are also registered by the capability that constructs their narrow
inputs. They use the same registry and shutdown token; being registered outside
`main.rs` does not make them detached or less important.

| Worker/observer name | Registration owner | Criticality / mode | Stall watchdog | Shutdown | Owned recovery/work | Forbidden shortcut |
| --- | --- | --- | --- | --- | --- | --- |
| `session-cleanup` | `ServerNode` observer registration | restartable health observer; **no task/factory** | none | not applicable | bounded per-session cleanup reports errors or actual successful work into readiness; an empty report is neutral | describing it as a restartable loop or hiding repeated cleanup errors |
| `sm-authority-listener` | ServerNode database listener startup | restartable / continuous | 15 s, fed by a 5 s liveness tick even when LISTEN is quiet | immediate | consume durable SM authority and schema-only MIX delivery wake hints; each consumer reclaims its own fenced row/generation | treating notification silence as failure or a notification as authority without the durable generation |
| `sm-suspension-recovery` | session-cleanup service startup | restartable / continuous | 30 s | drain up to 5 s | recover suspended SM/MUC endpoint teardown and replay ownership | dropping a claimed suffix on cancellation |
| `caps-side-effects` | Caps subsystem startup | restartable / continuous | 60 s | bounded `CAPS_EFFECT_DRAIN_GRACE` | execute pending verified capability/PEP/MIX effects with no-lost-wakeup rescan | declaring work complete because a bounded hint queue filled |
| `mix-iq-relay-expiry` | MIX protocol capability startup | restartable / continuous | 10 s | immediate | expire exact pending IQ relays and route generations, consuming each relay with its admission token on the shared monotonic deadline, so a reply and the expiry have exactly one consumer | expiring a replacement relay by stale timer identity, or timing out a relay whose reply already won |
| `mix-delivery-outbox` | MIX capability startup | restartable / continuous | 30 s | bounded `MIX_OUTBOX_DRAIN_GRACE` | claim and deliver durable MIX event outbox rows through independent delivery and PAM-result lanes; shutdown stops new claims and drains already-started bounded work for up to 14 s; hard cancellation or an unknown completion retains the fenced lease until expiry | treating live fan-out as outbox acknowledgement, allowing a slow delivery lane to delay PAM results, or waiting indefinitely for a database turn during shutdown |
| `mix-presence-recovery` | MIX capability startup | restartable / one-shot | 90 s | immediate | rebuild eligible MIX presence after startup, then expire, in pages of at most 128 rows, every presence row stale at one PostgreSQL cutoff, retrying rows skipped as locked with 100 ms to 1 s backoff | treating an empty page as done, expiring a presence written after the cutoff, or inventing participants absent durable authority |
| `pubsub-digest-delivery` | PubSub capability startup | restartable / continuous | 5 s | immediate | deliver due digest batches from durable queue state | losing work when an in-memory wake is dropped or reclaiming physical subscription cleanup inside the five-second delivery worker |
| `pubsub-event-outbox-delivery` | PubSub capability startup | restartable / continuous | 30 s | immediate | deliver/retry durable PubSub/PEP mutation events | publishing before the mutation/outbox transaction commits |
| `cluster-muc-outbox` | cluster MUC startup, unconditionally registered | restartable / continuous | 30 s | immediate | in every mode expire/recover PostgreSQL MUC occupancy, dead-letter/history and metric state; with clustering also bridge durable MUC outbox events to authenticated cluster delivery | making Redis publication the durable completion record or skipping single-node PostgreSQL maintenance |
| `locked-muc-expiry` | `ServerNode` MUC startup | restartable / continuous | 20 s | immediate | destroy locked rooms whose creation window ended (PostgreSQL clock), with their occupants, the creator included, and notify exactly the occupancies that retirement revoked | deleting or notifying a replacement room or a reused nickname from a stale observation |
| `runtime-control-refresh` | process startup reserves the connection; `ServerNode` transfers it to runtime-control startup | critical / continuous | 5 s | immediate | before traffic startup, reserve and attest one connection; initial handshakes receive at most 3 s, clamped to the remaining absolute 15 s admission budget; only `PoolTimedOut` is retried with bounded per-process jitter, while all other setup errors fail immediately; role attestation and final reservation share the same deadline; then sequentially refresh durable federation rules and security-relevant administration settings each second, and observe XEP-0133 service control every 500 ms when enabled | allowing traffic-adjacent startup work to exhaust the control connection, pooling a runtime control read after activation, splitting control-plane reads into competing workers, silently retaining a superseded security setting, continuing with stale allow/deny authority, or keeping listeners available after committed shutdown control changes |

Criticality is a semantic declaration, not a performance tuning knob. A worker
is critical only when continuing without it would violate an authority or
security invariant. A critical attempt error, panic, configured-watchdog expiry
or unexpected return is terminal; it does not wait for a second failure.
Watchdog expiry measures silence while the process runs: the lateness of each
watchdog tick since the latest heartbeat, during which the runtime polled no
task, is credited against the silence, capped at one more limit. A starved
process therefore gets at most twice the listed limit of wall-clock silence,
and a worker that stays silent on a running process still expires at its limit.
Restartable workers degrade readiness and rebuild with backoff because their
durable claims make repetition safe. `None` disables only the silence watchdog,
not error/return supervision. An observer has health state but no spawned
attempt to stall or restart. Adding a worker requires a unique name, heartbeat
source, maximum-silence rationale, shutdown behavior and a statement of what
durable state makes restart correct.

### Asynchronous ownership tree

| Task class | Handle owner | Cancellation/join owner | Panic or stall effect | Restart and durable recovery rule |
| --- | --- | --- | --- | --- |
| top-level service `JoinSet` | `main` | `main` cancellation and bounded drain | unexpected exit/panic is process-fatal | restart only by process supervisor; listeners do not own durable work |
| `WorkerRegistry` guardian | registry supervisor map | registry shutdown gate and retained `JoinHandle` | critical cancels process; restartable degrades readiness and is rebuilt with backoff | claim/lease/outbox makes a new attempt safe; heartbeat proves business progress |
| connection actor | `ConnectionActorRegistry` | admission-close, per-actor cancellation and bounded reap | affects exact connection; leaked/unfinished actor fails shutdown accounting | protocol reconnect, SM/BOSH replay and route generation define recovery |
| protocol post-action task | owning `ProtocolSession`/connection actor | session-local `JoinSet` before teardown | connection-scoped error; may close session when ordering cannot be preserved | must not outlive or mutate a replacement connection generation |
| cluster presence response continuation | current PubSub listener's bounded future queue; one active and at most 15 waiting controls, each at most 4096 responses and 2 MiB response strings plus its existing 2 MiB signed-envelope limit | listener return, rotation, cancellation or panic synchronously drops all futures and pending ACK registrations; no detached tasks | overflow or response error reaches the listener supervisor and degrades readiness; original control ACK waits for actual remote receipts | local command effects retain reader order and remote response batches retain arrival order; deferred sends and final ACK recheck listener epoch and current signed authority without repeating replay admission; presence state can be replayed after recovery |
| request-scoped sidecar | HTTP/BOSH/upload/operation request owner | request/body cancellation and explicit local join/guard drop | request fails or durable claim remains recoverable | upload lease renewer, body pump and operation lease use exact claim/epoch |
| blocking/CPU work | bounded semaphore plus caller | caller cancellation/result collection | caller receives failure; permit bounds process-wide pressure | no implicit retry and no open DB transaction across blocking work |

Any future `tokio::spawn` must belong to one of these classes and make its
handle owner visible. A task whose handle is discarded is a defect, not a new
class.

## Source ownership map

This map answers where a change belongs. “Must not call” is a design boundary;
the enforcement column distinguishes a hard gate from a remaining review rule.

| Path | Owns | May call | Must not own or call | Enforcement and current exception |
| --- | --- | --- | --- | --- |
| `src/main.rs` | CLI mode selection, process composition, pool construction/attestation, listener startup, one worker-startup call, coordinated shutdown | configuration, `ServerNode`, listener factories, worker registry and one-shot migration/audit modes | stanza policy, business SQL or domain transaction composition | review plus top-level failure tests; worker construction and registration belong to `src/node/workers` |
| `crates/platform/northstar-config/src/lib.rs` | parsing, normalization, deployment-mode validation, secret-file/value exclusivity and transfer into typed configuration | filesystem metadata and pure validation helpers | opening network listeners, querying application data or logging secret values | typed configuration and tests; secret consumers remain in the same process after transfer |
| `src/node/workers.rs`, `src/node/workers/*` | ordered worker startup, private context construction and adjacent supervisor registration | services, repositories, runtime handles and worker registry | worker loops or business policy in `main.rs` | exact worker registration, contract and owner inventories in the architecture gate |
| `src/node.rs` | construction of domain capabilities and process-local registries; private context modules and narrow runtime handles | services, stores, routers, key owners and worker registry | becoming an unrestricted global service locator or exposing new raw key/pool fields | Rust visibility and a CI gate requiring zero public `ServerNode` fields |
| `northstar-xml-framing`, `crates/edges/northstar-stream/src/transport_parsing.rs`, `crates/edges/northstar-bosh/src/lib.rs`, WebSocket/C2S entry code | bytes-to-frame conversion, transport provenance, per-connection budgets, BOSH RID/response ownership and connection lifetime | parser utilities, connection actors and `ProtocolSession` | authorization, archive decisions or business database transactions | parser/transport tests and bounded actors; BOSH persistence calls are transport-specific fence bookkeeping, not general business authority |
| `crates/edges/northstar-stream/src/protocol.rs`, `crates/edges/northstar-stream/src/protocol/*`, context `-xmpp` crates | stream/session state, RFC/XEP parsing, canonical protocol errors and ordered invocation of typed capabilities | typed host/service ports, XML builders and live-delivery interfaces | `db::*`, SQLx, `PgPool`, `state.pool` or composing archive/offline/outbox transactions | production-tree CI ceiling is exactly zero for every forbidden database reference; test-only fixtures are excluded |
| owner crates' adjacent unit tests; `tools/northstar-test-harness/tests/saved_replay/main.rs` and its module tree | owner regression tests; saved-case replay, Stage 4 capture adapters and native/frame harnesses in the `saved_replay` integration target | test-support surfaces, controlled ports and replay fixtures | production composition or new persistence authority | owner tests stay beside their implementations; tooling tests retain their `stage4_replay::...` and `xmpp::protocol::...` names |
| `src/services/*` | business authorization, one-snapshot policy, transaction intent, commit/side-effect ordering and typed outcomes | domain repositories and narrow runtime ports | raw socket/framing parsing or returning an open transaction to protocol code | Rust visibility and semantic source gates; transaction adapters belong in `src/db` |
| `src/db/*` | SQL, routines, lock order, isolation level, durable identities, capacity ledgers, claims and outbox/admission atomicity | SQLx/PostgreSQL and typed persistence models | XML/HTTP parsing, socket backpressure or retrying external effects while a transaction is held | module boundary, migration constraints and exact PostgreSQL capability manifest |
| `crates/edges/northstar-http/src/*`, `crates/contexts/operations/northstar-operations-xmpp/src/operation_runtime.rs` | HTTP routing, authentication, request/idempotency context, admin operation journal and response mapping | scoped API and worker capabilities | bootstrap/migrator/backup credentials or unaudited external effects | middleware, DB ACLs and operation journal; HTTP account teardown and ordinary operation claims use typed contexts, while some composition paths remain broad |
| `crates/contexts/session/northstar-session-application/src/outbound.rs`, `crates/platform/northstar-runtime/src/connection_actors.rs` | exact live-route incarnation, bounded queue ownership, socket/SM/BOSH transfer and slow-peer action | session/MUC registries, metrics and typed delivery plans | deciding privacy/block policy or claiming persistence before PostgreSQL commits | route generations, bounded channels and actor registry; volatile signals retain their documented best-effort semantics |
| `crates/edges/northstar-s2s/src/*`, `src/node/hosts/s2s_inbound.rs` | remote/component authentication, domain authority, discovery/TLS/Dialback and delivery attempts | federation policy, DNS/TLS, durable outbox repositories and outbound transport | asserting local identity from an unauthenticated stream or treating socket write as universal exactly-once ACK | authenticated stream state plus stable IDs/outbox; XMPP delivery remains at-least-once at defined retry boundaries |
| `src/cluster.rs`, `crates/platform/northstar-security/src/cluster_bus.rs`, `src/db/cluster_*` | signed Redis control envelopes, node/route epochs, PostgreSQL leases and degraded-mode decisions | live registries, PostgreSQL authority and Redis transport | making Redis durable truth or authorization authority | signature/replay checks and PostgreSQL revalidation; multi-node behavior remains experimental |
| `crates/platform/northstar-runtime/src/workers.rs`, `crates/contexts/operations/northstar-operations-application/src/retention_worker.rs`, `crates/contexts/upload/northstar-upload-application/src/worker.rs` | named task lifecycle, heartbeat, restart/fail-fast class, bounded retry and shutdown joining | narrow service/repository capabilities and readiness reporting | detached `JoinHandle`, invisible permanent exit or holding a DB transaction during external I/O/backoff | `WorkerRegistry`; some closures still receive a broader `Arc<ServerNode>` than the target design |
| `crates/contexts/upload/northstar-upload-storage` | object locator validation and local/S3 byte operations | bounded object-store APIs and hashing/I/O permits | account authorization, SQL transaction ownership or interpreting an object write as a committed slot | typed store interface; claim/fence/finalize remains split across upload service/repository/worker |
| `crates/platform/northstar-telemetry/src/metrics.rs`, health routes | fixed-cardinality counters, cached/single-flight bounded health rendering | narrow snapshots and bounded database probes | business mutation, secrets/high-cardinality labels or public unbounded query amplification | private observability listener policy and source/tests |
| `web/*` | UI state, browser XMPP transport, SASL2/FAST/SM, endpoint OMEMO keys/trust and IndexedDB | server public APIs and browser cryptographic/runtime APIs | sending private OMEMO keys to the server; the current protocol/API also contains no required-encryption downgrade path | browser tests and no server key API; same-origin code delivery remains a permanent trust boundary |
| `migrations/*`, `deploy/postgres-init/*`, `scripts/*` | schema evolution, role/ACL convergence, backup/restore/release operations and offline acceptance fixtures | migrator/bootstrap/backup identities according to the exact job | being imported into the long-lived runtime or weakening a production boundary to simplify a fixture | migration ledger, capability manifest and operational static/dynamic CI |

## End-to-end authority hand-offs

The important boundary is the point where responsibility changes hands. A
caller receives a typed result; it does not retain the callee's transaction or
secret authority.

1. **C2S, WebSocket or BOSH stanza.** A listener/HTTP adapter authenticates the
   transport and gives bounded frames to a connection actor. The actor invokes
   `ProtocolSession` dispatch in `crates/edges/northstar-stream/src/protocol/dispatch.rs`. The protocol
   handler validates XMPP shape and calls a typed `ServerNode` service; the
   service authorizes and delegates to `src/db/*`, or to its explicitly tracked
   embedded repository path, to commit the durable operation. Only
   the resulting delivery plan reaches `crates/contexts/session/northstar-session-application/src/outbound.rs`, SM/BOSH fencing or a
   socket. Socket backpressure never holds the business transaction open.
2. **REST or administrator request.** The router establishes transport and
   request identity; authentication, authorization and idempotency middleware
   create the request context. A service/repository or operation-journal
   transition commits before the HTTP response or external effect is reported.
   Many `crates/edges/northstar-http/src/*` modules still have direct persistence; `mod.rs` and
   `reports.rs` are representative pool/transaction paths. They are explicit
   extraction debt, not a model for new endpoints.
3. **Background work.** `WorkerRegistry` owns one named attempt, heartbeat,
   criticality and cancellation. The attempt calls a service/repository, which
   claims or commits durable work before performing a bounded external effect.
   A wake notification is only an optimization; a failed wake cannot erase the
   PostgreSQL claim/outbox that periodic recovery will find.
4. **Durable/storage-eligible S2S or component delivery.** An authenticated
   stream establishes exact remote-domain/component authority. Policy and
   admission commit a stable identity/outbox before the network attempt.
   Completion advances only at the documented peer/write boundary; a crash
   before durable completion may retry, so clients/components must deduplicate
   stable IDs. Volatile presence, `no-store` and equivalent signals use only an
   authenticated live route and retain their documented explicit-failure or
   best-effort semantics instead of being silently persisted.
5. **Upload/object I/O.** The upload service authorizes a slot and persists a
   lease/claim. Storage code performs bounded I/O without an open PostgreSQL
   transaction. A fenced finalize transaction verifies locator, version, size
   and digest; cleanup/reconciliation owns interrupted projections.
6. **Stopped restore.** The parent state machine validates artifacts and starts
   PostgreSQL clients through `scripts/run-postgres.py`, which replaces itself
   with the real client. Controller, coordinator, primary and compensation
   receive disjoint command streams. Connection fence, transaction barrier and
   a durably journaled PostgreSQL `xid8` queried with `pg_xact_status()`—not EOF,
   a READY/DONE token or exit code—decide the outcome.

## Process and operation lifecycles

### Runtime startup

1. CLI mode and configuration are parsed before listeners exist.
2. Production runtime and command pools connect with different PostgreSQL
   credentials; the explicit loopback-only unsafe-development mode shares the
   already-attested primary pool instead of creating a duplicate same-identity
   command pool. Role identity, migration/schema state and required capacity
   authorities are attested before service construction.
3. `ServerNode` assembles services, stores, routers, registries, key owners and
   metrics. Failure is still startup-fatal.
4. Security-critical and restartable background tasks are registered with the
   worker supervisor; no detached task is part of the accepted architecture.
5. C2S, direct TLS, S2S, component, HTTP and observability listeners start under
   top-level supervision. Readiness becomes healthy only after its dependencies
   and critical workers are healthy.

### One request or stanza

1. Enforce byte/frame/concurrency budgets before expensive parsing or pool use.
2. Authenticate the transport/principal and canonicalize JIDs/identifiers once.
3. Authorize inside the application service using one explicit database
   snapshot when a decision spans mutable rows.
4. Commit durable identity, mutation and required outbox/admission projections
   atomically; return a typed outcome.
5. Perform live routing or external I/O after commit. Transfer to SM, BOSH,
   socket or outbox must have an explicit owner and replay rule.
6. Map the typed result to XMPP/HTTP without exposing database errors or secret
   material. Metrics/logs use bounded labels and public identifiers only.

### Shutdown and failure

1. Close the connection-actor admission gate. Readiness checks this live gate
   independently of its database cache, including after an in-flight probe.
2. On SIGTERM or SIGINT, allow up to two seconds for local MUC shutdown
   notifications, with at most 16 notification futures in flight. TCP confirms
   write and flush completion, WebSocket confirms its flushed frame send, and
   BOSH waits for the client's response RID acknowledgement. These separate,
   process-local completions do not mean application processing; neither
   channel admission nor SM persistence can confirm them. Slow or unavailable
   endpoints may close without a confirmed notification. Existing global
   cancellation, including administrator shutdown, skips this window; a
   critical cancellation or service-task exit interrupts it immediately.
3. Cancel actors, listeners and workers through their owned cancellation
   paths, then quiesce signed cluster publication and release instance
   authority according to its fence rules. Never infer durable completion
   from task disappearance.
4. Join listeners, workers and connection actors within the configured shutdown
   budget. A critical task exit before shutdown remains process-fatal.
5. PostgreSQL transactions roll back on lost owners; durable claims, outboxes,
   SM state and operation journals define what the next process recovers.

### Secret lifecycle

Where a setting offers value and secret-file forms, those forms are mutually
exclusive. Startup reads a bounded regular file or environment/config value,
validates it and moves or copies it into the narrow owner; owned Rust buffers
are zeroized where implemented. The process does **not** globally erase the
original OS environment, so directly supplied environment secrets can remain
observable through the host/process boundary for the process lifetime. Prefer
file-mounted secrets. Key/password bytes must never be rendered into logs or
normal command arguments. Maintenance wrappers close inherited file descriptors
and scrub the child environment before executing database clients; the parent
environment remains unchanged.

## Domain responsibility matrix

| Domain | Service owner | Durable authority | Volatile authority | Forbidden crossing | Commit/side-effect rule |
| --- | --- | --- | --- | --- | --- |
| authentication/account | `AuthenticationService`, `AccountService` | user identity, credential generation, SCRAM/FAST rows and lifecycle routines | exact authenticated connection state | protocol code cannot query credentials directly; password bytes cannot enter logs | account/credential mutation commits before route/token revocation is published |
| XEP-0198 session management | `SmService`, session-cleanup and capacity services | resume session, ordered stanza suffix, capacity and teardown claims | exact socket/route incarnation and per-session memory budget | transport cannot mint durable resume state; stale connection cannot tear down replacement | DB ownership/fence commits before route activation; replay transfer is explicit |
| personal messaging | `MessageService`, replay/retraction services | origin/admission identity, archives, offline/C2S/S2S outboxes and tombstones | online route and transient signal delivery | protocol must not compose archive/offline/outbox writes or hold a DB connection during socket backpressure | durable admission commits first; live delivery consumes a typed delivery plan |
| roster/presence/privacy/blocking | roster, presence, privacy and blocking services | roster versions, subscriptions, privacy lists, block list and offline claims | interest flags, directed presence and current availability | socket pressure cannot retain a database transaction; account generations fence replay | claim/snapshot transaction ends before transport transfer; untransferred suffix remains recoverable |
| PubSub/PEP/MAM/profile/private XML | PubSub, MAM, profile and private-storage services | nodes/items/subscriptions/outbox, archive visibility, vCard/avatar metadata and private XML | verified capability cache and bounded digest work | cache is never authorization; protocol has no repository authority | when a mutation emits an event, its authoritative mutation and outbox commit atomically; non-event writes need no synthetic outbox; reads use one authorization snapshot |
| MUC/MIX | MUC and MIX services | rooms/channels, affiliations, PAM, normalized events, durable management/MIX outboxes and capacity ledgers | local occupant routes, ordinary MUC groupchat/presence/typing and presentation state | Redis cannot be durable truth; protocol cannot directly mutate room/channel tables | durable management and MIX operations commit before fan-out; ordinary groupchat is archived plus best-effort live Redis fan-out, while presence/typing is intentionally volatile |
| upload/object store | upload services, safety gate and upload worker | slot/lease, object identity, capacity, cleanup/reconciliation jobs | in-flight HTTP and bounded hashing/I/O permits | arbitrary paths, unbounded bodies and PG transactions across external object I/O | claim, object I/O and finalize are separate fenced stages; reconciliation repairs interrupted projections |
| abuse/moderation | `AbuseGuard` and report/appeal API/repository paths (service extraction pending) | keyed actor state, challenge, cooldown, report evidence and appeal state | pre-pool striped admission permits | one NAT actor cannot queue while holding general pool connections; HMAC keys never leave owner | admission state changes in PostgreSQL; critical key-authority drift cancels listeners |
| S2S/components | federation router, S2S registry and component registry | outbox, domain policy and component delivery state | authenticated streams, DNS/TLS results and connection attempts | remote stream cannot claim local domain; socket write is not durable ACK | outbox is at-least-once and acknowledged only after the defined completion boundary |
| cluster control plane | cluster manager and security verifier | PostgreSQL leases, keys, epochs and durable business rows | signed Redis envelopes and route hints | Redis cannot authorize identity, delete durable work or become message truth | verify envelope, then re-read/claim PostgreSQL authority; degraded modes are explicit |
| REST/admin operations | API middleware and operation runtime | sessions, idempotency records, operation journal, leases and audit facts | HTTP request context and worker attempt | no bootstrap/migrator credential; command pool cannot read business tables | journal/lease defines retry and point-of-no-return; ambiguous external effect becomes indeterminate |
| browser OMEMO | browser JS/WASM and IndexedDB | endpoint-persistent keys, sessions, trust, queued encrypted payloads and the local message history, sealed with non-exportable keys of the same browser profile | page/UI state | the current server protocol/API has no private-key or plaintext-downgrade path | browser-local state is outside server DB transactions but can be cleared/evicted by the platform; the same-origin publisher can replace future client code |

## Application-service capability registry

`ServerNode` constructs context modules under `src/node/*_module.rs`. Each module
owns its services and exposes the crate-private module accessors listed below,
keeping each `name()` as the capability boundary. Callers use the owning module,
for example `state.auth.omemo_recovery_service()`, to receive a specific domain
service. Inherent `ServerNode` implementations define no `*_service()` methods;
its fields remain private. Main calls `ServerNode::start_workers()` once. The ordered
dispatcher in `src/node/workers.rs` delegates to concern modules under
`src/node/workers/`, where private context constructors sit beside their worker
registrations. Shared HTTP, federation, session and admission handles remain in
the corresponding `src/node` modules. Existing `ServerNode::start_*` functions
remain in their original files.

The archive module in `src/node/modules/archive.rs` owns `mam_service()`.
The auth module owns `api_session_service()` and the account-revocation consumer;
the session module owns `cluster_authority_service()` and
`cluster_instance_release_service()`; the room module owns
`cluster_muc_occupancy_maintenance_service()`. The API-session and cluster
maintenance/release services are built once in their module constructors and
returned by reference. Their constructors only store a `Send + Sync` repository
over the existing pool, with no construction side effects. The internal SM
teardown services are likewise owned by the session and room modules.

| Capability/accessor | Decision responsibility | Persistence/side-effect responsibility today | Explicitly outside the capability |
| --- | --- | --- | --- |
| `api_query_service()` | bearer identity, authorized REST collections and operation-journal reads | complete authorized transactions, PostgreSQL cursor time and synchronous live projections | exposing a pool or an open transaction to HTTP handlers |
| `report_service()` | report and appeal validation | bearer authorization, one-use proof, evidence/appeal mutation and encrypted replay in one repository transaction | returning transactions or counting an exact retry as a new submission |
| `OperationAdminContext` | operation cancellation and manual reconciliation | admin admission, operation/target scope, audit and exact response commit | exposing worker leases or SQL transactions to handlers |
| `AdminDispatchContext` | TLS reload, panic disconnect, island-mode change, room destruction and broadcast intents | atomic operation, audit, replay and room/setting side records | executing the effect in the HTTP request or exposing the journal transaction |
| `AccountAdminContext` / `RegistrationAdminContext` / `SessionAdminContext` | user status, offline clearing, registration and exact session-kick commands | atomic status/cleanup intent, durable registration cache refresh and exact local connection snapshot after database admission | passing the session map or registration flag to general HTTP handlers |
| `ReportModerationContext` / `InvitationAdminContext` | moderation transitions and invitation lifecycle | shared admin admission, immutable audit and resource-bound secret replay | returning revoked or exhausted invitation secrets on retry |
| `UploadAdminContext` | generation-bound dead-letter retry | exact storage lease/fence checks, requeue and replay | bypassing the upload recovery state machine |
| `RetentionPolicyContext` | user/MUC retention policy and operator ceilings | authorized reads and atomic policy/audit/replay writes | legal-hold/export or cleanup-worker authority |
| `GovernanceContext` | legal-hold list, create and release; legal-hold and audit exports | exact authorization, signed continuation, export lease, audit and bounded response replay in repository transactions | raw pool, cursor keyring or broad application state in HTTP handlers |
| `PublicDiscoveryContext` | public configuration and host metadata | startup policy with live registration and island-mode flags | database access, session maps and administrator secrets |
| `BackgroundHousekeepingContext` | periodic moderation, session, idempotency, FAST and login-epoch cleanup | five independently committed repository operations with per-step failure reporting | rolling back a successful cleanup because a later step fails |
| `HttpTransportPolicy` / `AdminGatewayVerifier` | trusted-proxy transport admission and administrator gateway authentication | rejection counter and exact gateway credential comparison | general application state or passing the gateway credential to handlers |
| `MetricsContext` | authorized, cached private `/metrics` snapshot | typed database snapshot repository, read-only live probes and one duration observation; database gauges come from one read-only repeatable-read transaction | application state, TLS handshake authority, route mutation or partial database gauges after failure |
| `LocalBroadcastRoutes` | administrator broadcast target snapshot and exact local send | snapshot routable sessions at claim time; recheck user, generation, connection and routability before queue admission | exposing the session map or sending to a replacement connection |
| `LocalSessionKickRoutes` | administrator cancellation of one committed session | cancel only the matching user, credential generation and connection incarnation after the effect fence | exposing the session map or cancelling a replacement connection |
| `LocalGenerationCleanupRoutes` | administrator cleanup of one account generation | cancel every matching local resource after the effect fence, including pending routes | exposing the session map or disconnecting a newer generation |
| `LocalPanicDisconnectRoutes` | emergency process-wide transport cancellation | signal every local route before the separate durable SM teardown | moving teardown before cancellation or exposing route mutation to the operation worker |
| `ReadinessService` | persisted security-authority and cleanup readiness | bounded abuse-key, cluster-key and administrator-cleanup repository probes | process-local admission checks, caching and HTTP response mapping |
| `ReadinessContext` | live `/readyz` checks | read-only connection, SM, upload, cluster and worker probes; persisted checks through `ReadinessService` | mutable owners or general `ServerNode` in the endpoint |
| `api_session_service()` | audited logout | session deletion and audit in one repository transaction | exposing an open transaction to HTTP handlers |
| `ClusterAuthorityService` (constructed in `src/node/workers/cluster.rs`) | cluster signing-key and process-instance authority checks | purpose-specific PostgreSQL reads, exact local lease validation and ordered peer cache refresh | handing the shared traffic pool to cluster workers |
| `ClusterMucOccupancyMaintenanceService` (constructed in `src/node/workers/cluster.rs`) | node-local MUC occupancy reconciliation | one authoritative snapshot and exact 90-second lease renewals before Redis soft-state refresh | room mutation or a general PostgreSQL pool in cluster maintenance |
| `ClusterMucOutboxWorkerContext::delivery_item` | stable audience item progress | exact completed check before transport and fenced completion after durable receipt | a transaction spanning network I/O or ACK before the receipt |
| `ClusterMucOutboxWorkerContext::delivery_read` | committed MUC event and audience projections | event context for every row; immutable recipient snapshot only on cache miss; current-audience check only when the snapshot is absent, each in its own database turn | querying on the exact cached path, reviving a stale audience or merging the independent reads |
| `NodeMessageContractVerifier` (constructed in `src/node/adapters/cluster_listener_message.rs`) | inbound clustered message source verification | exact C2S spool or MIX lease and payload reads; volatile and identity-free legacy paths skip SQL | accepting an unverified Redis payload or passing a pool into cluster transport |
| `ClusterInstanceReleaseService` (constructed in `src/node/adapters/cluster_shutdown.rs`) | final node-instance lease release | one exact PostgreSQL release after signed publication has quiesced | release on publication-fence timeout or the failure supervisor inheriting release authority |
| `abuse_key_authority_probe()` (`src/node/workers/abuse.rs`) | periodic anti-abuse key deployment check | one repository validation under the worker's unchanged timeout | general readiness probes or direct pool access in the guard |
| `background_housekeeping_context()` (`src/node/workers/maintenance.rs`) | independent expired-state cleanup steps | state-owned repository and retention policy with the same two shared counters | direct pool access or a cross-step transaction in main |
| `retention_context()` / `subscription_cleanup_context()` (`src/node/workers/maintenance.rs`) | standalone archive retention and subscription cleanup | separate repository instances over the existing primary pool, each with its own readiness and counters | merging worker transactions or handing main the shared pool |
| `challenge_issue_service()` / `challenge_cleanup_service()` | challenge issuance for HTTP/XMPP and background expiry | separate issue and cleanup grants over the private abuse guard | exposing arbitrary failure recording or proof verification to these callers |
| `sasl_login_abuse_service()` / `PasskeyStartHttpContext` | login-specific SASL penalty and Passkey proof decisions | distinct read/failure and proof-verification grants | exposing a general abuse guard to either ingress |
| `PasswordChangeHttpContext` | authenticated password change, abuse proof and exact request replay | credential-generation checks, proof admission, password publication and response commit in repository-owned transactions | socket teardown and full application state |
| `SmTeardownService` | generation-fenced durable stream revocation | exact lease/count/finalize repository operations, bounded retry and finalization only after transport effects succeed | rendering Presence/MUC effects or granting direct SQL access to HTTP callers |
| [`AccountGenerationTeardownSequence`](../crates/contexts/auth/northstar-auth-xmpp/src/account_generation_teardown.rs) / `AccountTeardownRuntime` | post-commit credential-change revocation | auth-xmpp orders local route fencing, durable SM teardown and signed cluster notification through root adapters; full-account teardown reads the committed generation first | rolling back a credential commit because notification or teardown fails; broad state in HTTP handlers |
| `HttpLoginEndpointContext` | password login, abuse proof and exact request replay | typed login service, trusted-proxy policy and two outcome counters; reservation and proof commit before bounded verifier work and account/session publication | exposing application state, database transactions or the full metrics registry to the handler |
| `HttpRegistrationEndpointContext` | public account registration | account service, live registration availability, trusted-proxy policy and three outcome counters | raw database access, session teardown or full application state |
| `HttpChallengeEndpointContext` | public proof-of-work challenge issuance | challenge service, trusted-proxy policy and two counters; authenticated actions use a separate bearer query | generic abuse guard, database pool or full application state |
| `PasskeyLoginFinishContext` | WebAuthn login completion | check the live allowed origin before challenge consumption, then complete credential/session publication through the Passkey service | bearer-session access, anti-abuse controls or general application state |
| `PasskeyAccountHttpContext` | credential listing and registration completion | Passkey service methods after the separate API bearer lookup, with Origin checked before registration completion | login abuse controls, account teardown or general application state |
| `PasskeyStartHttpContext` | registration and login challenge starts | Passkey service, challenge abuse admission and trusted-proxy policy | bearer query, account teardown or general application state |
| `ApiSessionHttpContext` | HTTP logout | audited bearer-session deletion through the API session service | generic database access or account-wide teardown |
| `UploadHttpReadContext` | public upload GET | shared download admission, guarded object read, public-file projection, trusted-proxy policy and stream deadlines | write/claim authority, raw storage bypass or the full application state |
| `UploadHttpDeleteContext` | authenticated upload DELETE | bearer principal from the query context, upload lifecycle deletion and the operation timer | direct object deletion, claim leases or full application state |
| `UploadHttpReplayReadContext` | PUT replay object verification | guarded exact-version read with bounded read and operation deadlines | download admission, raw backend writes or general application state |
| `OperationMucDestroyEffects` | exact room destruction and post-commit notification | advisory and room locks, deletion, audit, signed wake and exact local occupant removal in that order | cluster wake or in-memory occupant cleanup before commit |
| `OperationWorkerRuntime` / `OperationWorkerControl` | administrator operation claim and point-of-no-return effect fence | typed claim, target snapshot, renewal and effect handles assembled before `serve`; effect starts only after its durable fence commits | full application state in the worker loop or an effect before commit |
| `OperationSessionEffects` / `OperationTlsReloadEffects` / `OperationIslandEffects` / `OperationPanicEffects` | committed administrator effects | exact session routes, TLS reload, island-mode convergence and local cancellation before durable SM teardown | a broad state handle in the operation execution loop |
| `AdminSessionCleanupContext` | administrator session-cleanup lease, local route fence and remote notification | claim, renewal, exact local fence, signed remote control and completion or retry | delivery inside a database transaction or unrelated application state |
| `account_revocation_worker_context()` (`src/node/workers/cluster.rs`) | committed account-revocation consumption | typed consumer, live cluster-instance identity, local route fencing before exact revision ACK and bounded continuation | ACK before local sessions are fenced or broad `ServerNode` authority in the worker |
| `session_authority_sweep_service()` | periodic account and device-epoch authority checks | read-only repository queries and ordered stale-route decisions | local route cancellation or Redis publication |
| `cluster_failure_supervisor_context()` | periodic cluster identity and lease validation | exact PostgreSQL authority, bounded replay and route cleanup, peer-cache refresh and fail-closed shutdown | Redis publication, signing, or unrelated application state |
| `cluster_maintenance_locals()` | process-local snapshots for cluster reconciliation | exact session and MUC occupant snapshots plus maintenance counters | database, Redis, or signing authority |
| `cluster_muc_outbox_worker_context()` | clustered-MUC audience dispatch | bounded preclaim and claim before delivery, then exact ACK or retry and housekeeping through PostgreSQL services | signing, Redis commands, or advancing a lost claim lease |
| `locked_muc_expiry_service()` | abandoned locked-room expiry | one PostgreSQL transaction for tombstones and terminal outbox records | local occupant cleanup or presence before commit |
| `session_termination_authority_service()` | exact cluster route authorization for session termination | PostgreSQL route read and post-read owner comparison | local disconnect or ACK before durable authority is checked |
| `ClusterListenerDispatch` | authenticated cluster commands | exact local session and MUC effects after signed admission and durable authority checks | database pool, full cluster manager or live map guards across awaits |
| `S2sOutboxDispatchContext` | due federation outbox dispatch | claim, expiry, authenticated-route recovery, current policy checks, retry and local bounce | TLS/DNS/SM connection actors; creating a new actor still crosses the transport boundary explicitly |
| `s2s_outbox_dispatch_service()` | S2S/component outbox claims, lease renewal, completion and retry | fenced dispatch transitions and per-domain admission through one repository | socket writes and cluster policy changes inside database transactions |
| `s2s_sm_outbox_service()` | XEP-0198 S2S outbox lease renewal and acknowledgement | exact fenced renewal and completion through a PostgreSQL repository | advancing SM counters after a lost lease fence |
| host-trait `tls_context()` (bound directly to the private field) | serving/federation TLS snapshots, certificate-session registration and reload | one shared reload manager, activation lock and certificate-session registry | exposing the full mutable TLS manager or mixing handshake generations |
| host-trait `federation_outbox()` (bound directly to the private federation module) | durable remote/component stanza admission and post-commit wake | service-owned admission order, PostgreSQL repository commit and copied policy | exposing its pool or waking before commit |
| `omemo_recovery_service()` | one-time device-state transfer lifecycle and authorized recovery reads | complete preparation, sealing, consumption and revocation transactions | HTTP database access; public completion polling uses a separate service and admission context |
| `OmemoRecoveryHttpContext` | authenticated transfer preparation, sealing, reads and revocation | bearer principal lookup, recovery service, local domain and timing | account teardown, cluster publication or general application state |
| `authentication_service()` | SCRAM/SASL2/FAST credential-family selection, account status and authentication-generation checks | authentication repository calls and token lifecycle | stream framing, TLS establishment and resource binding |
| `PasskeyService` | WebAuthn ceremonies, credential generations and session-bound registration/removal | injected repository; credential revision acceptance, FAST issuance and API-session creation share one commit | HTTP headers, raw pools, SQLx transactions and global application state |
| `account_service()` | registration mode, pre-hash registration guard, invitation/account lifecycle and password-change authorization | guard proof and idempotency lease transaction; user/credential mutations and account-operation transitions | HTTP response mapping and session socket closure, which is requested only after commit |
| `admin_command_service()` | command session authorization and command semantics | command-role routines and command-session cleanup | general runtime table access or HTTP administrator authentication |
| `message_service()` | canonical message admission, storage policy, recipient visibility and delivery-plan construction | injected message repository; personal-history/admission/archive/offline/C2S/S2S and invitation atomic paths | socket queue ownership and protocol error serialization |
| `message_admission_service()` | rated-message proof lease | begin before routing, accept only after a route takes responsibility | returning retryable stanza errors after post-accept finalization fails |
| `retraction_service()` | who may retract which stable message identity | tombstone/archive/outbox transaction | editing already delivered client state directly |
| `replay_service()` | replay eligibility, ordering and durable delivery-fence transfer | offline/C2S claim and acknowledgement transitions | creating new business messages during replay |
| `sm_service()` | XEP-0198 enable/resume/ack/teardown state transitions | durable resume suffix, capacity and teardown routines | owning the current TCP socket before explicit transfer |
| `roster_service()` | roster mutation, subscription and version semantics | roster/version/change-log transaction | presence socket fan-out before commit |
| `presence_service()` | subscription/service-message policy and delivery plan | durable pending/service-message claims | treating current availability maps as persisted truth |
| `privacy_service()` | active/default list evaluation from one snapshot | list/session persistence and activation transitions | blocking-list semantics or transport termination |
| `blocking_service()` | XEP-0191 block/unblock authorization and affected-route plan | block-list and roster/presence-related atomic mutation | directly iterating sockets while the transaction is open |
| `mam_service()` | archive preference and visibility policy | injected archive repository; federated response streams commit before a bounded wake signal | decrypting OMEMO payloads or claiming client trust decisions |
| `pubsub_service()` | node access model, publish/retract/subscription and event projection | PubSub/PEP mutation plus required outbox atomicity | using cache or disco data as authorization truth |
| `profile_service()` | vCard/avatar ownership, normalization and visibility | profile/avatar metadata persistence | image decoding/cropping in the server or OMEMO identity binding |
| `private_storage_service()` | owner-only private XML semantics | private-XML repository transaction | exposing stored XML to another principal |
| `muc_service()` | room/affiliation/configuration/occupancy authorization | durable room management and archive/event projections; live occupancy via a narrow route path | allowing Redis or a nickname map to override durable affiliation |
| `mix_service()` | channel, participant, PAM, subscription and event authorization | MIX/PAM repositories and durable event outboxes | treating MUC mirroring or remote delivery as an implicit commit |
| `push_service()` | push-enable/disable policy and payload eligibility | subscription/delivery-attempt persistence | claiming a push provider accepted a message without its completion boundary |
| `upload_service()` | slot reservation ownership, quota, MIME/size and locator policy | injected reservation and upload-lifecycle repository; HTTP owns byte streaming while the service owns claim, stage, promotion and deletion calls | holding a PostgreSQL transaction during upload/download bytes |
| `extdisco_service()` | XEP-0215 service targeting, advertised STUN/TURN records, eligibility and credential issuance windows | owns the public service projection and private TURN secret | exposing the long-term secret or allowing protocol handlers to select records from broad configuration |
| `SessionCleanupService` | exact expired/revoked session teardown plan | typed local ownership, SM revocation, presence, MUC, MIX and route-release handles; `Arc<ServerNode>` is used only during construction | deleting a replacement connection or retaining broad state after construction |

Except for the `SessionCleanupService` construction seam, the listed services
are assembled by the composition root and exposed through crate-private module
accessors or narrow runtime contexts. The architecture gate inventories the same
33 module service accessor names and requires an empty ServerNode service-accessor
inventory.
Services return typed domain outcomes. Transport-specific XML/JSON, SQL row
types, raw `PgPool`, open transactions, secret bytes and live socket senders
must not cross these accessors. Repository transactions remain in `src/db`;
remaining broad composition paths must be narrowed before Stage 1 can close.

## State classes and single sources of truth

| State class | Examples | Authoritative owner | Recovery rule | Forbidden inference |
| --- | --- | --- | --- | --- |
| durable business truth | users, roster, blocks, MAM, MUC/MIX configuration, PubSub items | PostgreSQL transaction and constraints | replay migrations/transactions from committed database state | Redis/cache/socket state cannot override it |
| durable work intent | outboxes, admissions, cleanup claims, operation journal, upload jobs | PostgreSQL row plus lease/epoch/fence | another supervised attempt reclaims after expiry/fencing | a wake notification or task exit is not completion |
| durable protocol replay | SM suffix, BOSH response fence, stable stanza/origin IDs | protocol-specific repository plus exact connection/session generation | transfer or replay only after generation/ack checks | current socket presence is not an acknowledgement |
| volatile route state | online sessions, occupants, authenticated S2S/component streams | exact in-process connection actor/registry incarnation | remove by compare-and-generation; reconstruct through reconnect/presence | a stale disconnect cannot delete a replacement incarnation |
| derived cache | caps/disco summaries, runtime federation cache, readiness snapshot | source-specific cache owner with expiry/version | recompute from authenticated observation or durable policy | cache miss is not a negative authorization answer |
| external object state | completed upload bytes, temporary objects and cleanup tombstones | object store coordinated by PostgreSQL locator/version/digest | claim, verify, finalize or reconcile in separate stages | object existence alone does not prove a committed slot |
| cluster soft state | Redis envelopes, route hints and local node observations | signed envelope plus PostgreSQL lease revalidation | discard/rebuild from PostgreSQL and live connections | Redis delivery/order is not consensus or durable truth |
| endpoint-only secret state | OMEMO identity/session keys and device trust | browser/client device | client export/transfer/recovery only | server archive or account password cannot reconstruct it |

A newly authenticated bidirectional S2S stream contributes one process-local
retry hint for its exact canonical local/remote domain pair and connection
incarnation. The registry binds that hint to the observed FIFO head and attempt,
retains it while that same attempt still owns a lease, and consumes it before
any conditional retry write. Revocation, replacement, changed work, an already
due head or a mismatched stanza direction cannot reuse the hint. Observation
and mutation share one five-second turn budget; a failed or uncertain write
falls back to ordinary durable retry. PostgreSQL alone changes the retry date
of an unleased, unexpired, unchanged FIFO head. This does not acknowledge
delivery, rotate a lease, bypass federation policy or change the configured
120-second S2S lease and exponential retry defaults.

The runtime control coordinator records its fixed in-flight phase and monotonic
elapsed time when a stalled attempt is dropped before process cancellation.
This observation neither reports a heartbeat nor changes the five-second
fail-closed supervision boundary, apart from the starvation credit above.
Its reserved PostgreSQL connection uses the fixed application name
`northstar-runtime-control`, preserving the original connection options and
connection budget. On heartbeat expiry, the existing watchdog also records
`watchdog_tick_delay_ms`, the delay between its scheduled tick and observation.
It also records `max_attempt_watchdog_tick_delay_ms`, the greatest observed
tick delay over that attempt, including earlier nonterminal ticks. The timer's
delay policy can schedule a fresh deadline after a late tick, so a zero delay
on the final tick alone does not exclude earlier scheduling delays. The maximum
is an observation across the whole attempt, not a measurement of the current
query or proof of its cause; it neither changes nor resets the heartbeat limit.
`starvation_credit_ms` records the late-tick time credited since the latest
heartbeat.
The phase duration includes client polling and network waits; it does not
measure PostgreSQL execution time. Normal shutdown suppresses both warnings.
An unchanged federation setting does not wait for socket writes; a real policy
change retains the exclusive delivery fence.

## Failure ownership matrix

| Failure point | Component that detects it | Component that decides recovery | Durable evidence | Required terminal behavior |
| --- | --- | --- | --- | --- |
| malformed/oversized frame | transport framer | connection actor | none by design | reject/close only that connection |
| authorization conflict or replay | application service/repository | same service from typed DB result | stable identity, version or idempotency row | return deterministic conflict/replay without duplicate effect |
| database unavailable before commit | repository/service | caller plus worker/listener policy | no commit; PostgreSQL rollback | typed temporary failure; never publish success |
| socket backpressure after commit | outbound connection actor | delivery plan fallback/SM/offline owner | committed delivery projection or explicit volatile classification | disconnect/fallback/recover without reordering newer traffic |
| external effect ambiguous | bounded adapter/operation worker | operation journal or domain reconciler | claim, attempt ID, epoch and indeterminate state | retry only when idempotent; otherwise quarantine/manual decision |
| restartable worker error/panic/unexpected return, or configured-watchdog expiry | worker guardian; watchdog only when `max_silence` is present | `WorkerRegistry` | durable claims plus health generation | degrade readiness, back off and rebuild supervisor; a worker with no silence watchdog is still restarted on returned error/panic |
| synchronous health observer error | the operation that reports `observer_error` | `WorkerRegistry` health projection; there is no worker task to restart | observer health generation/error text | degrade readiness until a later synchronous success report; never claim that a guardian restarted work |
| critical worker failure | worker guardian/watchdog | top-level cancellation path | critical failure reason and authority state | stop all listeners; do not continue in a weaker mode |
| listener/service task exit | `JoinSet` supervisor | top-level shutdown | task identity/exit cause | process-wide coordinated shutdown |
| cluster/Redis partition | cluster failure policy | configured fail-closed/degraded state machine | PostgreSQL node/route leases and signed epochs | never promote Redis observations to authority |
| restore transaction acknowledgement loss | restore coordinator | PostgreSQL transaction-status arbiter | fsynced restore journal, xid8 and advisory barrier | accept only committed/aborted; unknown keeps hard fence |
| restore parent hard crash | next operator/recovery invocation | documented offline recovery procedure | hard connection fence, cutover journal, rollback dump/object set | normal restore refuses to erase evidence or reopen blindly |

## Database identities

| Identity | May do | Must not do | Mounted into |
| --- | --- | --- | --- |
| `northstar_bootstrap` | create/repair roles, owner and exact ACL policy | serve traffic, migrate normally, back up or restore application data | PostgreSQL initialization or explicit break-glass role reconciliation only |
| `northstar_migrator` | own application DB/schema, migrate, reconcile grants and perform stopped restore; connect to maintenance DB for restore control | superuser, role/database creation, replication, bypass RLS or maintenance `TEMPORARY` | migration, database-grants and restore jobs |
| `northstar_runtime` | execute runtime routine/table capability manifest | DDL, ownership, trigger disable, direct account-authority DML or command-only routines | long-lived server primary pool |
| `northstar_commands` | execute the exact command-session routine manifest | relation/sequence reads, general runtime DML or migration | isolated command pool inside the long-lived server in production; explicit loopback-only unsafe development has no command role and shares the primary runtime pool |
| `northstar_auth` | execute the `auth` partition of the capability manifest: issue one-time authentication grants and change a password from a stream (migration 0239) | any relation or sequence access, runtime or command routines | isolated authentication pool inside the long-lived server in production; explicit loopback-only unsafe development has no auth role and issues grants on the caller's runtime transaction |
| `northstar_backup` | read the exact backup surface | write, execute business routines, allocate sequences, restore or use maintenance DB | backup job only |

### PostgreSQL connection and pool responsibilities

MIX outbox dispatch has two independently started protocol lanes: ordinary
delivery receives the service's typed background budget and PAM results are
capped at two concurrent attempts. Both lanes use the same private,
clone-shared `Arc<Semaphore>` only for short repository claims, lease changes,
completion writes and maintenance pages. A delivery claim does not run
retention cleanup first. An expired head without an active lease or
SM/BOSH/cluster owner becomes eligible for bounded retention; the separate
supervised maintenance page records its dead letter and removes it before a
live successor can advance. That page also reclaims orphan state. The permit
count equals the typed outbox budget and is released
before any local transport, cluster or federation I/O, so a slow external
delivery cannot hold a database slot or head-of-line block a PAM result. A
newly started delivery lane claims due user work before its first maintenance
page. Claim and maintenance turns retain their five-second deadlines. Each
claimed attempt keeps one 20-second budget across its effect, lease renewal and
final database transition. Normal shutdown stops new claims and lets already-started
work drain within the existing 14-second window; a normally completed lane does
not cancel its draining peer. Each in-progress wait still races the independent
hard-cancellation token. An abnormal lane exit hard-cancels its peer before the
supervisor observes the original result. A hard cancellation or unknown completion
leaves any still-owned claim fenced for normal lease-expiry recovery, rather than
keeping shutdown blocked behind an unavailable database.

Cluster recipient lookup is Redis-backed route authority, not a PostgreSQL
outbox turn. It therefore has its own bounded Redis deadline and never holds a
MIX outbox database-admission permit. A committed local capability transition
uses the shared SM listener connection only as a schema-only wake; the worker
then reclaims the row and checks the persisted route-wake generation before it
releases a lease. This prevents a Redis outage or a lost notification from
turning into pool exhaustion or an unbounded delivery delay.

| Connection/pool | Role identity | Capacity | Consumers | Failure scope and restriction |
| --- | --- | --- | --- | --- |
| primary runtime pool | `northstar_runtime` | configured primary capacity 2..57: at least one connection lies outside the durable-outbox group admission budget, but other pool users may occupy it; this is not a dedicated foreground or readiness connection; four of the role's 64 connections are reserved by fixed auxiliary pools and three by an independent maintenance process | application services, repositories and legacy tracked runtime paths | shared workload pool; pre-pool gates must prevent one actor/NAT from occupying it while waiting |
| runtime control pool | `northstar_runtime` | exactly 1 reserved connection; at most 3 s per initial handshake within one absolute 15 s admission deadline, including jitter, role attestation and reservation | durable administration-settings refresh; XEP-0133 restart/shutdown watcher when enabled | process startup reserves and attests it before constructing the traffic pool; it remains separate from traffic and command pools, so an exhausted workload pool cannot hide committed safety configuration |
| command pool | `northstar_commands` in production; shared primary runtime identity only in explicit loopback-only unsafe development | maximum 4 in production; no duplicate same-identity command pool in unsafe development | XEP-0133/admin command service only | command-routine manifest only in production; the unsafe-development exception reuses the already-attested primary pool |
| authentication pool | `northstar_auth` in production; none in explicit loopback-only unsafe development | maximum 4 in production, opened and attested within the shared 15 s auxiliary startup window | API session creation, FAST issuance and SCRAM login upgrades ask it for a one-time grant | `auth` manifest partition only; it reads `users` without row locks, so it never waits for the runtime transaction that asked for the grant |
| OMEMO recovery polling pool | `northstar_runtime` | maximum 2 | bounded browser OMEMO recovery polling | isolates long polls from the primary pool but does not create a new DB authority |
| SM authority listener pool | `northstar_runtime` | maximum 1 | PostgreSQL LISTEN/revalidation for SM authority and schema-only MIX route wakes | notification is a wake hint; the applicable durable row/generation remains authority |
| identity audit pool | caller-supplied identity, operationally required to be runtime/read-only but not role-attested by the tool | maximum 1 | `audit-identities` only | default-read-only plus repeatable-read snapshot; never migrates; deployment wrapper/operator owns credential correctness |
| migration pool | `northstar_migrator` | maximum 2 | `migrate` only | one-shot owner capability; never mounted into runtime |
| PIE pool | runtime for export; migrator for import | configured value clamped to 1..8 | offline portability tool | import must be stopped and serializable; export does not gain migrator rights |
| backup connection | `northstar_backup` | one-shot client(s) | dump/manifest job | exact read-only backup surface; no application writes |
| restore sessions | `northstar_migrator` | four pre-opened sessions plus bounded dump tools | controller, coordinator, primary, compensation | one credential split by command routing; hard connection fence before replacement |
| bootstrap/reconcile connection | `northstar_bootstrap` | one-shot | fresh init or explicit role reconciliation | superuser break-glass boundary; absent from every long-lived service |

Pool separation is useful only where it prevents resource starvation or carries
a different PostgreSQL role. The OMEMO and SM pools are resource partitions,
not additional authorization boundaries.

## Private process-capability inventory

| Private capability family | Primary writer/owner | Readers/consumers | Persistence and expiry | Shutdown behavior |
| --- | --- | --- | --- | --- |
| BOSH manager and delivery fences | BOSH transport/runtime | exact BOSH requests and SM handoff | PostgreSQL fence plus bounded in-memory RID/session projection | rejects admission, completes/cancels registered requests, preserves replay rows |
| component and S2S registries | authenticated stream actors | outbound/router lookup | live route is volatile; durable delivery lives in outbox | compare-remove exact connection and leave durable retries claimed/recoverable |
| suspended MUC/SM endpoints | suspension coordinator | resume/teardown/recovery worker | durable SM/MUC projection plus bounded in-memory endpoint state | seal endpoints, persist suffix/teardown and prevent newer-generation deletion |
| Caps cache, gates and effect dispatcher | authenticated presence observation | disco/PEP/MIX capability decisions | bounded derived cache; current observation owns semantic projection | restore in-flight effect bits before cancellation/reconstruction |
| pending MIX IQ relay registry | MIX relay owner | exact reply/expiry route | volatile, generation/expiry bounded | expire/cancel exact relay only |
| upload store and safety authority | upload adapter/reconciler | HTTP transfer and upload worker | external bytes fenced by durable locator/version/digest | stop admission; leases/jobs recover incomplete transfer |
| worker and connection registries | composition root/registry methods | readiness and coordinated shutdown | process-local identity/generation | close registration gates, cancel, drain and report unreaped entries |
| runtime federation/admin policy cache | critical refresh workers | request/session policy evaluation | PostgreSQL authoritative, cache versioned/replaceable | critical staleness/failure cancels service |
| admission governors | `ServerNode` bounded semaphores/per-IP maps and `AbuseGuard` | C2S, upload, polling and action ingress | process-local permits plus PostgreSQL durable actor/cooldown state | permits drop; durable penalties survive restart |
| secret/key authorities | private typed owners described below | purpose-specific service/adapter only | memory-zeroized where supported; selected generations durable by ID | no secret logging; process memory is discarded on exit |

`state.rs` currently combines construction, live session/MUC registries,
SM/MUC suspension coordination, runtime policy caches, admission governors and
secret accessors. The target decomposition is `StateBuilder`,
`LiveSessionRegistry`, `MucLiveRegistry`, `SmMucSuspensionCoordinator`,
`RuntimePolicyCache`, `AdmissionGovernors` and `SecretAuthorities`, with
`ServerNode` retaining only composition and narrow read-only capability access.

## Secret and key authority ledger

| Secret/key | Runtime owner and purpose | Source/rotation | Loss or compromise effect | Never allowed |
| --- | --- | --- | --- | --- |
| TLS private key | reloadable TLS owner for C2S, S2S and XEP-0225 external-component TLS | permission-checked certificate/key files; atomic reload policy | loss blocks restart/reload; compromise permits those XMPP endpoint impersonations | logs, API responses or general service access; Northstar's Axum HTTP/metrics listeners are plaintext and production HTTPS belongs to the reverse proxy |
| application bootstrap-admin password | startup-only account bootstrap call before `ServerNode` construction | optional environment/secret-file input; it creates the configured administrator only when the users table is empty, leaves an existing administrator/password unchanged, and clears the configuration field after use | loss prevents first-account creation; compromise can choose that first administrator password only during empty-database startup and is **not** a password-rotation path | confusion with the PostgreSQL bootstrap superuser, retention in `ServerNode`, logs or child arguments |
| abuse HMAC current/previous generations | `AbuseGuard`; actor pseudonyms and purpose-derived durable message/retraction identity keys | required protected file in production; controlled generation overlap | loss breaks stable mapping/recovery; compromise weakens privacy and durable identity integrity | reuse as FAST/API/cluster key or expose derived content keyrings to protocol code |
| FAST master key | authentication service/token keyring | protected file; current issuance plus bounded prior-token lifetime | loss invalidates FAST chains; compromise permits token forgery within policy | reuse as dummy SCRAM or log token/key material |
| dummy SCRAM key | authentication anti-enumeration path | independent protected file | loss changes dummy verifier behavior; compromise only weakens that masking boundary | equality with FAST or user credential material |
| Dialback secret | S2S Dialback verifier | protected shared file is mandatory with Redis clustering; without one, single-node startup currently generates a process-local random secret in every environment | restart with a generated value invalidates outstanding/stable Dialback proofs; compromise permits forged callback proofs within other checks | process-local random value in clustered mode or an assumption that single-node production is restart-stable without a configured file |
| API control/cursor current/previous keys | API operation/idempotency/cursor key owner | protected files with bounded overlap | loss invalidates control tokens/records; compromise permits forgery/tampering attempts | exposure through general config, logs or client JS |
| cluster Ed25519 private key | cluster envelope signer | protected key file with key-ID deployment authority | loss isolates node; compromise permits signed control-envelope forgery until revoked | Redis storage or treating possession as DB lease authority |
| component credentials | private `ServerNode.component_credentials` map; the handshake receives only an exact credential clone while the separate component registry owns live routes | protected components JSON may contain an inline secret or a `secret_file`; file form is preferred and provenance is hashed | loss breaks component auth; compromise grants only configured component/domain scope | plaintext logs, protocol-wide map access, or implicit wildcard domains |
| TURN shared secret | `ExtDiscoService` credential derivation | mutually exclusive inline environment value or protected file; derived credentials have bounded TTL | loss breaks issued credentials; compromise permits TURN credential minting | returning the long-term secret to clients |
| metrics bearer | metrics listener authentication | protected file; required for non-loopback bind | loss blocks scraper; compromise exposes bounded operational telemetry | URL/query string or metric label |
| PostgreSQL URLs/passwords | pool/client wrapper owners | mutually exclusive value/file; mounted role-specific secret | compromise grants exactly that role's capabilities | PostgreSQL bootstrap URL in runtime, command URL in protocol, or command-line password |
| Redis URL/authentication material | `ClusterManager` transport connector | protected value/file configuration associated only with cluster mode | loss disables cluster transport; compromise grants the configured Redis authority but not PostgreSQL business authority | protocol/service exposure, logs, or treating Redis authentication as message/account authorization |
| Redis mTLS client private key | `ClusterManager` TLS connector | permission-checked protected key file with configured client certificate/CA | loss prevents Redis TLS authentication; compromise permits client impersonation to the configured Redis trust domain | reuse as the XMPP TLS identity, general `ServerNode` exposure or logging |
| S3 credentials/KMS identifier | object-store adapter | atomic credential bundle or ambient workload identity | loss blocks object I/O/reconciliation; compromise reaches configured bucket/prefix | embedded public config, logs or unbounded provider scope |
| backup signing/age keys | separate backup/restore jobs | offline/mounted signer, recipients and restore identities | loss blocks authenticity/decryption; compromise affects backup trust/confidentiality | runtime container mount or repurposing restore identity as rollback encryption |

## Configuration authority classes

| Class | Examples | Update owner | Runtime interpretation |
| --- | --- | --- | --- |
| immutable startup configuration | binds, domain, pool sizes, feature enablement, storage backend | environment/secret files before `ServerNode` | validated once; change requires controlled restart |
| durable runtime policy | federation rules, administration settings, service control | PostgreSQL command/admin transaction | critical watcher refreshes a versioned cache; database remains source of truth |
| cluster notification/soft state | Redis route and invalidation envelopes | authenticated publishing node | wake/hint only; recipient revalidates PostgreSQL generation/lease |
| local derived cache | Caps/disco, readiness and policy projections | owning cache/worker | bounded and replaceable; miss/staleness cannot silently authorize |
| durable stop authority | service-control generation/state | PostgreSQL plus critical watcher | can cancel the process; Redis/environment cannot revoke that committed decision |

## Observability and audit responsibilities

| Surface | Owner | May reveal | Must not reveal/do | Failure meaning |
| --- | --- | --- | --- | --- |
| `/healthz` | HTTP process probe | process liveness only | database queries, secrets or business health claims | failure means process/HTTP path is unavailable |
| `/readyz` | cached bounded readiness aggregator | dependency/worker class and bounded reason | unbounded anonymous DB work or mutation | failure removes instance from traffic; it is not a data-integrity repair |
| `/metrics` | private metrics listener | fixed-cardinality counters/gauges and bounded cached DB snapshot | public exposure without loopback/private ACL or bearer; usernames/JIDs/stanza bodies as labels | scrape failure is observability loss; alerts decide operator action |
| tracing logs | component that detects an event | redacted operational identifiers, bounded errors and state transitions | passwords, tokens, keys, full private stanzas or attacker-controlled high-cardinality fields | diagnostic evidence; log write is never business acknowledgement |
| PostgreSQL `audit_log`/operation journal | committing service/repository | actor/action/target/result facts required for administration and recovery | secret values or a claim that an external effect completed before its boundary | committed audit/journal row is durable control-plane evidence |
| release/test artifacts | CI or explicit operator fixture | checksums, summaries, sanitized failure logs and conformance evidence | production secrets/data or claims beyond the executed fixture | gates the tested artifact only; skipped suites remain explicitly unproven |

Readiness aggregates critical worker health, database/security authorities and
enabled cluster/upload/SM dependencies. A cache/single-flight bounds probe
cost; a public request cannot create a fresh set of unrestricted database
queries. Alerting policy belongs to monitoring configuration, not to a request
handler that mutates service state.

## Verification responsibility matrix

| Verification layer | Owns evidence for | Does not prove | Required when changing |
| --- | --- | --- | --- |
| Rust unit/property tests | pure policy, parser/state transition, serialization and bounded concurrency helpers | PostgreSQL ACL/locking, real sockets or client interoperability | every changed local invariant |
| architecture/document gates | forbidden dependencies, exact capability/task inventory, ledger/doc consistency | runtime reachability or behavioral equivalence | responsibility, module, worker, service or public-support changes |
| isolated PostgreSQL tests | migrations, routines, constraints, transactions, locks and exact role grants | Internet federation, object provider or browser behavior | schema/repository/role/restore changes |
| protocol/runtime fixtures | C2S/BOSH/WebSocket stanzas, SM, MUC/MIX/PubSub and transport ordering | arbitrary third-party client coverage or public network conditions | wire behavior and end-to-end routing changes |
| federation/component/cluster fixtures | authenticated multi-process domain/component/Redis interactions and degraded modes | production DNS/CA/Redis failover topology | S2S, component or cluster changes |
| browser/OMEMO tests | SASL2/FAST/SM browser flow, OMEMO multi-device state and no-downgrade behavior | security of browser extensions/host or every upstream crypto implementation | web auth, storage, OMEMO and asset changes |
| backup/restore drills | artifact verification, role boundary, cutover, compensation and interruption state machine | operator site encryption, hardware failure and infinite XID status retention | backup, migration, roles, uploads or restore logic |
| load tests | configured 1,000-session fixture, queue/backpressure and admission behavior | universal production capacity/SLA | hot-path, pool, queue and routing changes |
| parser fuzzing | panic/memory-safety regressions over generated framing inputs | complete semantic protocol conformance | parser/framer/tokenizer changes |
| Gajim/manual interoperability | observed behavior for the recorded client/build/scenario | certification or all-client compatibility | release candidate OMEMO/MUC flows when an operator environment is available |
| deployment validation | real DNS, public CA, firewall/proxy, remote S2S, monitoring and restore exercise | source-level correctness by itself | every production site before traffic |

Tests own evidence, not product authority. A fixture may receive a dedicated
isolated role or database, but production code must never weaken an ACL,
timeout, transaction or parser boundary merely to make the fixture convenient.

Every protected role, including bootstrap, is rejected in either side of a
role-membership edge. Reconciliation uses cascading membership revocation so a
delegated `WITH ADMIN OPTION` chain cannot block convergence. Unknown
superusers are an audit failure even when `NOLOGIN`; the only exception is an
explicitly named dedicated-cluster/isolated-CI controller. A staged legacy
`xmpp` role reports its remaining superuser, login and membership authority
until guarded demotion completes.

## Restore child-session responsibilities

All four sessions authenticate as migrator. Their separation is program
routing and lifecycle containment, not four independent database ACLs.

| Child/session | Database | Owned commands | Commands it never receives | Failure evidence | Parent supervision |
| --- | --- | --- | --- | --- | --- |
| maintenance controller | `postgres` | target `ALLOW_CONNECTIONS`, exact `pg_database.datallowconn` read-back and target PID census | backup/restore advisory lock, target transaction-status query, dump replay, schema/grant body and compensation | shared connection-fence/catalog state only | exact PID/FD registration; child is reaped, not independently restarted |
| target coordinator | target | backup/restore session lock, replacement-transaction barrier and post-barrier `pg_xact_status(xid8)` query | connection fence, dump/schema replay and deciding status before the barrier | same-database barrier proves the executor transaction ended before status arbitration | exact PID/FD registration; kept until workers close |
| primary executor | target | pre-fence policy lock, current-target preflight, allocate/publish the incoming `xid8` and execute incoming replacement | compensation, connection-fence control and declaring its own commit successful | transaction XID emitted before READY; PostgreSQL status after settlement | exact PID/FD registration; active input is closed/drained on interruption |
| compensation executor | target | allocate a distinct rollback `xid8` and replay the retained rollback dump after outcome arbitration | incoming replacement, connection-fence control and declaring its own commit successful | distinct rollback XID plus PostgreSQL status after settlement | pre-opened before fence; invoked only by compensation state |
| restore parent journal | local private filesystem | bind restore ID, target DB, transaction kind, worker PID, barrier key and XID; fsync before destructive SQL | interpreting COMMIT, changing target data or inventing a missing XID | append-only intent/outcome records and directory/file fsync | parent state machine; retained after unknown/hard-crash outcomes |

The controller is outside the target because PostgreSQL refuses changing
`ALLOW_CONNECTIONS` for the current database. The coordinator stays inside the
target because advisory locks include the database OID. The primary holds the
policy lock across preflight and rollback-dump capture; only after the hard
fence proves that coordinator, primary and compensation are the exact three
remaining target PIDs may it release that lock. No new target connection can
then enter.

Each executor starts its transaction, acquires its unique transaction-level
advisory lock and calls `pg_current_xact_id()` before it emits READY. The parent
strictly parses exactly one nonzero `xid8`, binds it to the exact worker and
barrier in the cutover journal, and fsyncs that intent before sending any
schema drop, dump replay or grant SQL. If journaling fails, the executor input
is closed and PostgreSQL rolls back a transaction that has not received a
destructive command.

After worker input is closed/drained or COMMIT acknowledgement is received, the
coordinator acquires the same transaction advisory lock and only then calls
`pg_xact_status(xid8)`. `committed` and `aborted` are the only automatic
outcomes. `in progress`, `NULL`, malformed/multiple output or a query failure
are unknown and keep `ALLOW_CONNECTIONS=false` with the journal and rollback
materials retained. The function reports only recent XIDs. During recovery
started by an operator, a too-old incoming XID can still authorize forward
replay when the same transaction left its exact committed database outcome
marker; without that marker, the result is indeterminate and the target stays
fenced. Incoming and compensation transactions always have different XIDs.
This model grants no new PostgreSQL privilege and does not use a custom GUC as
a substitute database marker.

The PostgreSQL wrapper stores the password in a `0600` anonymous Linux memfd,
sets `PGPASSFILE` to `/proc/self/fd/<n>` and `exec`s the client in place. The
registered child PID is therefore the actual `psql`, `pg_dump` or `pg_restore`
process rather than a Python parent. An offline CI test verifies PID identity,
descriptor type/mode, environment scrubbing and absence of a disk passfile.

## Placement rules for new work

Use these rules before adding a module, dependency or public field:

| Change | Required owner | Required companion work | Rejected shortcut |
| --- | --- | --- | --- |
| wire grammar, stanza shape or protocol error | XMPP protocol module, transport parser or API edge | parser/error tests; XEP/OpenAPI documentation when public | SQL, raw pool or business transaction in protocol code |
| authorization, policy or multi-row transaction shape | application service | typed inputs/outcomes and race/rollback tests | duplicating the decision in protocol, API and worker callers |
| SQL, lock order, routine or persistence mapping | domain repository plus migration when schema changes | isolation/concurrency test and capability-manifest/grant update | dynamic SQL or open transaction escaping to transport code |
| required durable side effect | same-transaction outbox/admission plus supervised consumer | stable ID, retry/ACK boundary, recovery and quota policy | fire-and-forget task after a mutation |
| live session/MUC delivery | outbound or registry port after authorization/commit | exact route generation, bounded backpressure and fallback semantics | using a volatile map as durable truth |
| external object/network I/O | bounded adapter/worker outside the database transaction | claim/fence/finalize or outbox state and reconciliation | holding a pool connection while waiting on a peer/object store |
| long-running or periodic work | `WorkerRegistry` | unique name, criticality, heartbeat, restart/backoff and shutdown test | discarded `JoinHandle` or silent infinite loop |
| configuration or secret | typed `Config` plus narrow owner | startup validation, file form, redaction/zeroization and deployment docs | new global environment reads throughout business code |
| database authority | exact PostgreSQL role/capability manifest | init/reconcile SQL, static gate, isolated ACL test and operational docs | granting table-wide/runtime-owner rights because one call is missing |
| process-global state | private `ServerNode` capability or dedicated registry | accessor/port and exact architecture budget update only when it narrows authority | new public raw pool, key bytes or generic service locator field |

Every public feature also updates the smallest applicable set of tests,
metrics, logs, README/operations, OpenAPI and `XEP_MATRIX.md`. The current
exception classes—three public `ServerNode` capabilities, direct REST persistence
and embedded service/runtime repository work—must decrease over time and may
not be copied into new work.

## Residual coupling and reduction order

Remaining architecture work:

1. The three public `ServerNode` fields still form a broad same-process authority.
2. Operation/background paths still hold `Arc<ServerNode>` where narrower ports
   would make transaction and failure ownership clearer.
3. Some REST routes still own direct pool/transaction access instead of a
   service port; the XMPP protocol tree's zero-database boundary does not yet
   extend to the entire HTTP tree.
4. Several application services, cluster/federation/component paths and workers
   still embed repository work instead of depending on a narrow persistence
   port; `src/db/*` is not yet a universal physical repository boundary.
5. Most domain repositories share `northstar_runtime`; Rust service separation
   is stronger than the current per-domain PostgreSQL separation.
6. REST, XMPP, S2S, components and workers share one process. A memory-safety or
   arbitrary-code-execution failure crosses those Rust module boundaries.
7. Redis clustering is an optimization/control channel, not a consensus or
   durable authority system; multi-node mode remains experimental.
8. Restore child sessions share one parent, credential, container and database
   cluster. Their split contains ordinary failures but not parent/credential
   compromise.
9. The durable operation loop is a top-level service task rather than a
   `WorkerRegistry` member. Its task exit is fatal, but persistent handled
   database errors do not currently degrade readiness. It should become a
   restartable continuous worker with lease-aware heartbeat reporting.
10. `background-maintenance` serializes cleanup for several unrelated domains.
    Durable idempotence makes restart safe, but one slow/failing domain can
    delay the others and produce an imprecise health signal. Split it by
    recovery/criticality domain before adding more maintenance work.
11. Long-lived Caps, MIX and PubSub workers are still registered from protocol
    modules. Their stanza parsing belongs there; their claim/retry/runtime
    loops should move to domain runtime modules that depend on service ports.
12. Runtime startup still receives the application bootstrap-admin password and
    performs the one-time administrator ensure operation before `ServerNode`.
    Moving that operation to a distinct one-shot bootstrap job would remove the
    secret and account-creation responsibility from the long-lived executable.
13. PIE export publishes the completed file before appending its audit row. A
    database failure can therefore return an error while leaving the file. A
    future export journal should represent intent, publication and audit
    completion explicitly instead of implying cross-filesystem/DB atomicity.
14. `audit-identities` makes its transaction read-only but does not attest that
    the supplied URL maps to the runtime/read-only role. Deployment wrappers
    currently own that credential boundary; the tool should gain an explicit
    role/capability attestation.
15. File-backed secrets are preferred, but inline environment secrets are not
    removed from the parent OS environment after parsing. Eliminating that
    exposure requires a launcher/exec handoff or file-only production policy.

Further reduction should split remaining broad session and worker entry points
into narrow capabilities, then separate database roles once cross-domain
transaction ownership is clear. CI treats the zero-public-field and zero
protocol/database-dependency counts as monotonic ceilings.
