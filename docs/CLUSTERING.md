# Experimental same-domain clustering

Northstar's supported baseline has one core session authority plus PostgreSQL;
[maintenance may run in its own process](SUBSERVERS.md).
Setting `REDIS_URL`/`REDIS_URL_FILE` opts into an **Experimental** same-domain
control plane. Redis provides ephemeral routing; PostgreSQL owns durable state
and authorization.

The subserver topology requires one archive-retention owner per database
schema. When upgrading an existing experimental cluster, change all but one
combined server to `serve core`, or use core nodes and one `serve maintenance`
process. Multiple old no-argument/`serve standalone` processes now conflict at
startup. The cluster fixture uses one explicit standalone owner and one core
peer, including on restart. Redis identity and aggregate connection budgets
remain mandatory and are separate from the single-core subserver budget.

No cluster signing configuration is required in single-node mode. Redis mode
fails startup unless every node has a stable, unique `CLUSTER_NODE_ID`, a
file-only Ed25519 signing key, and an explicit peer public-key/command ACL file.
TLS and Redis ACLs remain required deployment controls, but they are not treated
as application authentication.

The Redis command ACL must include `ROLE` and `SCARD`, in addition to the
existing namespaced set and publication commands. The pool checks `ROLE` on
each checkout and rejects a replica; it does not discover a promoted primary
or prove that an old primary has lost write authority during a partition.
MUC routing checks at most 128 peer nodes plus the local node before reading
the set; missing this read permission fails the routing operation. Keep key
and channel scopes restricted to the deployment namespace. The disposable fixture in
`scripts/cluster-wsl.sh` checks that namespaced cardinality reads succeed while
out-of-namespace reads and administrative commands remain denied.

## Security boundary

Every node command and acknowledgement is a signed protocol-v8 envelope. The
signature binds all of the following fields exactly:

- protocol version and canonical XMPP-domain namespace;
- source and destination node IDs and the exact Redis channel;
- command kind and the event/request ID;
- issue/expiry time (10-second lifetime, with at most five seconds of clock
  skew accepted at either edge);
- SHA-256 digest of the canonical JSON payload;
- source and destination signing-key IDs/epochs;
- source and destination random process-instance UUIDs with independent
  monotonic instance epochs.

The receiver rejects an unknown node, unauthorized command kind, wrong channel,
wrong destination/source, malformed ID, payload/kind mismatch, invalid time
window, bad signature, replay, retired key, or stale process instance. Replays
are first admitted to the PostgreSQL source+destination process/key fence and
expire through bounded database-clock cleanup. The secondary in-process cache
is capacity bounded and fails closed rather than evicting live evidence.

The peer JSON is an allowlist and least-privilege ACL. It accepts at most 128
peers and requires a non-empty, bounded `allowed_kinds` set for each peer. See
`deploy/cluster-peers.example.json`; its placeholder public key must never be
used. A private key is never accepted inline and is never stored in PostgreSQL.
Generate a new pair into non-existing files with:

```text
node scripts/generate-cluster-signing-key.mjs \
  /run/secrets/node-a.pkcs8.b64 \
  /run/secrets/node-a.public.b64
```

The generator prints only the derived key ID and public-key fingerprint. Both
outputs are created owner-only because Northstar applies the protected-file
loader to rotation public-key files as well as private material.

## PostgreSQL authority and process fencing

Migration 0088 stores only public, non-secret authority:

- current, previous and staged-next key IDs/fingerprints with an append-only
  deployment history;
- one `(domain, node_id)` process-instance row with UUID, monotonic instance
  epoch, the exact signing key ID/epoch, database-clock lease and append-only
  claim/release ownership history. Routine heartbeats update only the current
  lease row so the append-only audit cannot grow without bound.

Claim is serialized with the key-authority transition. It succeeds only for the
database's current signing key. A live duplicate node ID fails startup. An
expired or cleanly released owner can be replaced and increments the instance
epoch. Heartbeat and release require the exact UUID, instance epoch, key ID and
key epoch. Clean shutdown first blocks new signed publication, drains admitted
publication, and then expires the database lease immediately. If publication
cannot drain within 15 seconds, the process deliberately leaves the lease to
expire rather than releasing a fence while an old command may still publish.

Receivers refresh all peer authorities in bounded batches. PostgreSQL returns
remaining lease lifetime using `clock_timestamp()`; the receiving process turns
that duration into a monotonic `Instant` deadline with a one-second safety
margin. Database and host wall clocks are never compared for the lease. Both
key and instance caches have a ten-second refresh ceiling; unknown, expired or
missing entries fail closed and never perform one PostgreSQL query per command.

A copied UUID/instance epoch is insufficient: the envelope key generation must
also equal the signing key bound to that authoritative instance row. This
prevents holders of previous or staged private keys from copying an observable
instance tuple and issuing valid commands.

## Signing-key rotation

Rotation is a deliberate `prepare -> activate -> retire` protocol. Epochs can
advance by exactly one; skipped and reverse generations fail startup.

1. **Prepare.** Generate the next pair. Keep the old private key as the signer.
   Add the next raw public key as `staged_next` to the owning node and to every
   peer allowlist, then restart/reconcile all nodes. PostgreSQL records the
   staged fingerprint without changing current authority. A staged key is not
   accepted for wire commands, even if its holder copies the live instance
   tuple.
2. **Activate.** Quiesce and stop the owning node. Configure the new private key,
   increment `CLUSTER_SIGNING_KEY_EPOCH` by one, configure the old public key as
   `previous`, and clear local staged-next. On startup PostgreSQL atomically
   promotes staged-next to current and current to previous; the process then
   claims a new key-bound instance lease. Peers may still have the prepared
   public-key layout, but final wire authorization comes from PostgreSQL current
   or previous state, not the static staged label.
3. **Roll peer configuration.** Update every peer allowlist to name the new
   current generation and old previous key. Confirm all nodes remain ready and
   authentication/replay rejection counters are stable.
4. **Retire.** After the activation/grace interval, remove previous from peer and
   owner configuration. Retirement is allowed only after the new current key
   owns a live fenced instance and the activation authority is at least 20
   seconds old. Startup defers retirement until after it claims that instance,
   so a duplicate-node claim failure cannot strand the still-running old node.

Do not delete or edit authority/history rows manually. Lost-key disaster
recovery is an explicit out-of-band operation and is not automated by Northstar.

## Failure-policy state machine

`CLUSTER_FAILURE_POLICY` selects the intended admission policy below. Local
durable C2S and authenticated S2S messages check the exact signing-key and
process-instance authority inside their PostgreSQL admission transaction.
Eligible bare `normal`/`chat` messages may commit to the recipient spool during
`durable_direct_only`; live routing is suppressed after a degraded commit.
Before the final authority recheck, `DirectCommitTurn` joins a process-local
health-transition gate and remains counted until PostgreSQL acknowledges
`COMMIT`. A pending failure or reconciliation stops new direct admission;
the published state waits for those counted turns. An admitted commit may
still return `SpoolOnly` if the state changed, so a degraded commit does not
claim live delivery. This orders acknowledged commits against transitions on
one process; it does not make PostgreSQL, Redis and sockets one transaction.
See [ARCH-CLU-DEGRADE](KNOWN_ISSUES.md) for the remaining limits.

| State/policy | New bind/resume | MUC join or mutation | Admin mutation/control | `no-store`/transient | Storage-eligible direct message | Readiness | Shutdown |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `healthy` | allow | allow | allow | allow | normal live/durable path | ready | no |
| `fail_closed` after Redis/control failure | reject | reject | reject | reject | reject | 503 | after safety lease |
| `durable_direct_only` after Redis/control failure | reject | reject | reject | reject | accept only as bounded PostgreSQL recipient spool; no Redis live acceptance | 503 | wait indefinitely while PostgreSQL authority is healthy |
| PostgreSQL key/instance authority unavailable | reject | reject | reject | reject | reject | 503 | immediate supervised fail-fast for either policy |
| `reconciling` / safety lease expired | reject | reject | reject | reject | reject | 503 | expired fail-closed lease requests shutdown |

`CLUSTER_SAFETY_LEASE_SECONDS` is 90..3600 (default 120). It bounds only the
`fail_closed` Redis/control-plane outage. `durable_direct_only` can remain in
its restricted PostgreSQL-spool mode while PostgreSQL fencing stays healthy.
It does not silently re-enable a live route when Redis merely reconnects.

Recovery becomes healthy only after this ordered reconciliation succeeds:

1. refresh peer signing-key and process-instance authority from PostgreSQL;
2. reacquire the local Redis node lease;
3. refresh every full-JID owner and immutable connection lease, disconnecting a
   local socket that lost ownership;
4. refresh every local MUC occupant/epoch, removing and disconnecting a stale
   occupant;
5. observe a new subscribed Pub/Sub listener generation;
6. atomically clear degradation and report ready.

Readiness is separate from offline-spool delivery. After recovery, a bounded
worker takes a PostgreSQL-clock cutoff while holding exclusive locks on this
node's exact signing-key and process-instance rows. Those locks wait behind
direct admissions using the same rows. The worker then scans eligible local
full-JID routes in pages of at most 256, requests at most 256 wakes per pass,
and allows at most eight concurrent recovery replays. Each replay checks its
connection, availability generation, recipient authority and privacy before
delivery. Busy or incomplete routes retain a retry plan with bounded backoff;
the cutoff and route identity are attached to that recovery attempt.

The cutoff orders commits that held this node's authority rows. A separate
PostgreSQL outbox records one coalesced wake per live node and recipient in the
same transaction as each stored local direct message. The target node consumes
that revision through a scoped claim, checks its exact local routes, and asks
the same replay worker to inspect the recipient spool. PostgreSQL NOTIFY is a
hint; a one-second poll covers missed notifications and reconnects. For a live
node, the wake remains until PostgreSQL confirms that no offline row remains
for the recipient. A later producer replaces the revision under the same row
lock, so an earlier consumer cannot acknowledge the newer wake. Nodes without
a live lease at commit rely on normal bind or resume replay when they reconnect.
An expired node slot with no live route is eligible for wake cleanup after
seven days; the offline rows remain available for bind or resume replay.
The producer accepts at most 256 live nodes; exceeding that limit rejects and
rolls back the admission instead of creating an unbounded fanout.

A newly committed Live delivery keeps an exact PostgreSQL claim while its
primary route reaches a transport. The socket, SM or BOSH fence takes over
that claim before exposing the stanza. If no route accepts it, the producer
releases the initial claim and refreshes the wake. A crash leaves the claim
eligible for replay after its 60-second lease expires. Spool-only admissions
are immediately eligible for replay.

S50 binds that claim to the exact route captured before commit: the full
JID, account UUID, authentication generation, connection UUID and owning node.
Message payloads use exact delivery contract version 14
(`EXACT_MESSAGE_DELIVERY_VERSION`), which carries the initial spool
reservation and the exact audience; other node payloads stay on protocol
version 13. The receiving listener re-checks the account, generation and
connection before it enqueues, and a route that no longer matches leaves the
spool row for same-account replay instead of resolving the JID again. A
version 13 node rejects a version 14 message payload without enqueueing it,
so during a mixed-version rollout the sender falls back to replay and remote
Carbons count as failed; exact audiences and cross-node Live delivery hold
only when every node runs version 14. Bare primary messages rank the
account's resources across nodes by priority from guarded Redis
`session_presence:{full_jid}` records (connection UUID, availability,
priority, sequence); resources without a record rank as presence unknown.
Queue acceptance is the handoff boundary: Live messages, Push and Carbons are
not recalled after a transport accepts them.

S51 moves the other per-recipient controls onto exact control contract
version 15 (`EXACT_CONTROL_DELIVERY_VERSION`): roster pushes, blocklist and
privacy pushes, directed, available, unavailable and teardown presence,
current-presence replay, probe responses, federated inbound presence and
blocking presence. Each control names its kind and the account UUID,
authentication generation and expected connection of every captured route,
plus the roster version, blocklist revision, verified remote peer or presence
source where the kind needs one. The receiving listener re-checks the route
before it enqueues and rejects the older flag-only forms; there is no bare-JID
fallback. A resource that binds after capture recovers through a roster or
blocklist request, the journal, the 30-second blocklist reconciliation or the
next presence refresh. Version 13 and 14 nodes reject version 15 controls, so
cross-node roster, policy and presence updates hold only when every node runs
version 15. The heartbeat stays on version 13 and message payloads on 14.

This closes the known late-commit hole in the recovery cutoff under a healthy
database, but it does not make delivery instantaneous or exactly once. A
cancelled `COMMIT` may leave the caller uncertain whether its message and wake
committed; backpressure, unavailable routes, and PostgreSQL failure can delay
consumption. The isolated multi-VM race matrix and scaled queue measurements
remain required before qualifying this failure policy as complete.

## Reliability classes

| Class | Failure behavior |
| --- | --- |
| Storage-eligible local-account `normal`/`chat` | PostgreSQL recipient spool exists before cluster routing. Protocol v8 names and verifies its exact row/payload fence. In `durable_direct_only`, the row remains for replay and no live Redis acceptance is claimed |
| Explicit `no-store` and signal-only direct messages | Ephemeral only; rejected while degraded rather than being silently stored |
| MUC groupchat | Live Redis fan-out numbered per room (migration 0250); a node that misses a sequence refills its local occupants from the MUC archive within a few seconds. Unarchived groupchat (rooms without logging) is detected and counted, not refilled |
| Roster pushes and subscription requests | Request/ACK transport over durable state; worker `roster-reconcile` (migration 0251) repairs a roster cursor that stays behind from the journal and replays pending requests at least 60 seconds old to available resources that did not receive them |
| MUC private messages, voice requests and declines | Bounded PostgreSQL outbox (migration 0252) for a route on another node: published to that node only, acknowledged in PostgreSQL by the target node and published again by worker `muc-private-outbox` for up to 120 seconds; a connection does not receive the same row twice |
| Ordinary available and unavailable presence from other nodes | Not stored; worker `presence-liveness` (migration 0253) checks the session lease of each contact a local resource last saw available and sends an unavailable after two missing rounds, so a lost unavailable converges within about three minutes |
| MUC presence and typing, Carbons, other roster/presence controls | Ephemeral cross-node transport; mutation/join is rejected while degraded and individual pre-failure notifications can remain ambiguous |
| PubSub/PEP mutation events | PostgreSQL event outbox remains authoritative; Redis is only a live same-domain attempt |
| S2S and external components | Separate bounded PostgreSQL outboxes; not made durable by Redis |

Post-write/pre-ACK process death is still an at-least-once ambiguity. Stable
XEP-0359/event IDs allow downstream deduplication, but no distributed
transaction spans Redis, a TCP socket and PostgreSQL.

## PostgreSQL-authoritative MUC control plane (CLU-MUC)

The second delivery-fencing revision adds `0094_cluster_muc_delivery_receipts.sql`.
Multi-stanza audience rows have stable ordinal identities; an ordinal advances
only after XEP-0198/BOSH/suspended storage owns it or a non-SM/federation
socket write completes. Merely entering the bounded process channel never
ACKs the PostgreSQL outbox. SM resume transfers the unfinished exact-occupant
audience and completed ordinal progress under the occupancy transaction to the
new node, while the room-plus-recipient sequence gate prevents a later event
for that same recipient passing it without freezing unrelated occupants.

Voice approval and subject changes use the same exact actor/target authority
as role/kick/config changes. Subject state, optional archive row, immutable
authorization/audience snapshot and outbox commit atomically. Temporary-room
deletion expires due leases and proves no active/suspended occupancy under the
room lock before tombstoning. Policy snapshots omit arbitrary presence XML.

Admin IQs support an atomic multi-affiliation batch or one exact role/kick.
Mixed affiliation+role and multi-role shapes are rejected before any write.

The handoff projection is versioned rather than rewriting the original
operation audience: PostgreSQL first proves the replacement occupancy tuple is
the current leased owner, appends an immutable version to
`cluster_muc_delivery_handoffs`, and then retargets only matching unfinished
rows. Ordering is scoped to the same room plus occupant incarnation (or the
same node-pull consumer), so a dead unrelated recipient cannot freeze the whole
room.

MUC fan-out names exact occupancies (S48). Groupchat, author and moderation
retractions capture their live audience, the active and suspended occupancies
of the room incarnation, in the admission transaction; private messages,
declines and voice requests prove the target route in one read-only snapshot.
A route is the nickname, full JID, connection UUID and occupancy epoch, and a
local route table delivers only while all four still match. Version 2 cluster
envelopes (`envelope_version: 2`) carry the routes in `audience` (room
delivery, only the destination node's routes, at most 512 per envelope and
split below the signed payload limit) or `target_route` (private delivery,
which keeps `target_nick`); voice requests add `require_role: "moderator"` and
both nodes re-check the moderator before delivery. A malformed versioned
envelope is rejected and never falls back to the roster; an unversioned
envelope keeps the legacy room and nickname lookup. Old nodes treat version 2
envelopes as legacy ones, so exact audiences hold only when every node runs
the new version. Delivery stays best effort.

Signed protocol replay admission is persisted by migration 0095. Its unique
identity binds source process/key, destination process/key, channel, event ID
and payload digest. Receiver restart therefore does not reopen the wire
validity window; expired rows are removed in bounded database-clock batches.

BOSH receipts remain attached to the cached RID until client ACK. While
waiting, the worker renews its exact PostgreSQL claim every ten seconds; cache
capacity is checked before bytes are exposed, so an entry carrying ownership is
never silently evicted. Termination closes the receipt and causes a stable-ID
retry rather than completion.
Completion and renewal revalidate the immutable delivery ID, handoff version,
claim token, unexpired database-clock lease, room/recipient incarnation, owner
node and connection tuple in one SQL statement. Thus a late receipt from the
old node cannot complete or renew a delivery after SM handoff clears its claim.
BOSH also imposes hard per-session unacknowledged response-count, byte and
five-minute age limits; exceeding one terminates the session and releases its
recoverable fences instead of renewing ownership forever.

The handoff trigger does not trust a caller-set PostgreSQL GUC. It accepts a
route change only when the latest immutable handoff history maps the exact old
tuple to the exact new tuple and that destination is still an active leased
occupancy. Migration 0094 revokes public table/function access and installs the
controlled handoff/trigger functions with a fixed `search_path`. Production
deployments should use separate migration-owner and runtime roles, granting the
runtime role only `EXECUTE` on the handoff function and the minimum `SELECT`
needed by delivery readers; it must not receive `INSERT`, `UPDATE`, or `DELETE`
on the handoff history table.

Migration 0089 makes PostgreSQL the authority for clustered room management.
Redis may wake a worker and may hold disposable roster/presence acceleration,
but a Redis value is never sufficient authorization to join, rename, resume,
configure, change an affiliation or role, kick, destroy, expire, or revive a
room. Protocol-v8 listeners reject the legacy executable Redis MUC controls.

Each room has an immutable `room_epoch`, a monotonic `config_version` and a
destruction fence for that incarnation. A destroyed localpart can be created
again immediately, but only as a fresh room UUID/`room_epoch`; the old row is
never updated back to live state. A live MIX mirror is detached atomically at
destruction so it cannot pin the old incarnation or block a fresh same-address
link. Each membership incarnation has an immutable
`occupant_incarnation` plus monotonic `occupancy_epoch`; its exact full JID,
nickname, connection UUID/epoch, owning node and PostgreSQL-clock lease are
checked under the room lock. A rename changes the nickname in place only in
that exact operation, preserving the incarnation and occupancy epoch. A later
user of the old nickname therefore cannot satisfy a delayed kick or policy
operation. Terminal occupancy rows cannot be revived.

The join transaction checks the room epoch/config version, lock owner, ban or
membership rule, reserved nickname, live nickname/full-JID uniqueness and
maximum occupancy before inserting one incarnation. Resume/suspend/leave and
lease expiry use the same exact tuple and database clock. A remote occupant is
accepted only when its bare-JID domain equals the authenticated S2S domain;
uncertain remote ownership fails closed. SM suspension preserves the stable
incarnation for its bounded lease. Account deletion revokes every exact local
incarnation in the account-deletion transaction before the user row is erased.

Configuration, affiliation/ban, role, kick and destruction operations carry a
caller-generated operation UUID. The transaction re-reads the exact active
actor occupancy and durable affiliation, applies the requested revision once,
records the actor authorization snapshot, exact target tuple/result and an
immutable audience snapshot, then inserts the notification outbox before
commit. Configuration status 104 and all affected occupant presences are
rendered from that one committed revision. A destroyed-room cache cannot clear
the tombstone or reuse its room epoch.

XEP-0045 self registration and unregistration use the same authority path:
the room/configuration epoch, `allow_registration`, cross-local/federated nick
reservation and every exact live occupancy are checked under the room lock,
then the affiliation/reserved nick and immutable notification audience commit
together. A members-only mediated invitation likewise grants `member` in the
same transaction as its local offline row or federated S2S outbox row. Its
authorization snapshot binds the inviter's exact occupancy; a local direct
invitation may instead use the authenticated account's durable member/admin/
owner affiliation, while remote direct authority without an exact S2S-owned
occupancy fails closed. Replays retain the original operation/event UUID and
cannot grant membership twice or rebuild the audience.

The caller operation UUID is also the XEP-0359 event UUID and is allocated once.
The per-room event sequence is monotonic. Outbox
retries keep the same event ID and process one room in sequence for each target
node. Claims use tokens, PostgreSQL-clock leases, bounded exponential retry,
seven-day TTL and bounded 30-day dead letters. Global shards and per-room
counters fail closed on missing rows or underflow. An immutable audience row is
not recomputed after later joins/leaves; after a crash, the worker reconstructs
only the exact live, SM-suspended or authenticated federated delivery endpoint
and never restores membership from Redis. Duplicate socket delivery remains
possible, but it repeats the same stable event ID. The audience projection is
bounded to 16 MiB and contains only delivery identity/route/role facts: it
excludes stanza bodies, message content, presence payloads, room passwords and
signing material. Authorization evidence is separately bounded to 1 MiB. If an
operation, audience or outbox limit cannot be reserved, the whole PostgreSQL
mutation transaction rolls back before any state becomes visible.

Completed operation rows and destroyed-room tombstones have a 90-day online
recovery/idempotency horizon. The supervised worker uses the bounded,
database-clock cleanup function; it skips any operation with an outbox or
dead-letter projection and any room covered by an active legal hold. A room
tombstone is physically removed only after terminal occupancies and operation
history are removed in the same cleanup transaction. This does not weaken an
old-node fence: signed commands also require a current process-instance lease,
and a same-localpart replacement has unrelated room UUID/epoch values.

Recovery order is: refresh signing-key and process-instance authority; validate
the local instance lease; load unexpired MUC occupancies owned by this node from
PostgreSQL; remove/disconnect any local cache actor which does not match its
exact tuple; repopulate disposable Redis roster state; start the subscribed
listener generation; then drain the PostgreSQL MUC outbox. A signed Redis wake
contains only an operation/event locator. Every consequence is pulled back from
PostgreSQL and digest checked.

Ordinary groupchat content keeps the PostgreSQL archive and Redis real-time
fan-out, without a durable per-recipient queue. Since S98 the admission
transaction also takes the room's next sequence (migration 0250) and the
envelope carries it; each node keeps an in-memory cursor per local occupant
route, drops a sequence that route already has, and its
`muc-groupchat-repair` worker refills missing sequences from the archive with
a `<delay/>`. The sequence ledger keeps 15 minutes, so a node that falls
further behind skips what it can no longer read. See
[cluster reliability](architecture/cluster-reliability.zh-TW.md) 4.1.
Ordinary presence and typing
are explicitly bounded soft state. During either degraded failure policy, new
MUC joins and management mutations fail closed until full reconciliation.
Legal hold governs retained message/audit data through the data-lifecycle
service; it does not convert ephemeral presence into evidence or permit mutation
of CLU-MUC operation history outside its hold-aware bounded cleanup gate.

## Observability and operations

`/readyz` validates PostgreSQL, key authority and cluster state. Prometheus
exports:

- `xmpp_cluster_operational_state` (`0` disabled, `1` reconciling, `2` healthy,
  `3` fail-closed, `4` durable-direct-only, `5` shutdown-required);
- `xmpp_cluster_listener_generation`;
- `xmpp_cluster_authentication_failures_total`;
- `xmpp_cluster_replay_rejections_total`;
- `xmpp_cluster_degraded_transitions_total`.

CLU-MUC additionally exports:

- `xmpp_cluster_muc_outbox_deliveries_total` and
  `xmpp_cluster_muc_outbox_retries_total`;
- `xmpp_cluster_muc_outbox_queued`,
  `xmpp_cluster_muc_outbox_oldest_age_seconds` and
  `xmpp_cluster_muc_outbox_dead_letters`;
- `xmpp_cluster_muc_pg_reconciliations_total` and
  `xmpp_cluster_muc_authority_rejections_total`.

Alert immediately on a state above 2, any sustained authentication/replay
rejection increase, or a listener generation which stops advancing through a
documented recovery. Do not make a degraded node ready at the load balancer.

## Evidence and remaining limits

Pure unit/static models cover policy classes; wrong version/source/node/channel;
expired, malformed, tampered and replayed envelopes; one-generation key
overlap; staged/previous tuple-copy rejection; duplicate instance ownership;
lease takeover; and recovery ordering. PostgreSQL/Redis runtime fixtures are
kept ignored for later disposable-environment execution in this audit phase.

The cluster remains Experimental because there is no consensus protocol. A
simultaneous Redis/PostgreSQL partition fails closed, but an already-published
command can remain ambiguous until its short envelope/cache windows close.
Managed-Redis failover, arbitrary asymmetric partitions, real rolling binaries,
schema expand/contract, the implemented shared upload store on the chosen
provider, and representative capacity still need operator validation. The
upload state machine and its unexecuted two-node/provider release gates are
documented in [UPLOAD_STORAGE.md](UPLOAD_STORAGE.md). The bounded authority cache intentionally leaves at
most a short revocation delay; immediate revocation requires stopping consumers
or an authenticated invalidation mechanism outside this implementation.

## Account revocation

Credential changes and deletions append an account fence for every known node
process in the same PostgreSQL transaction. Each node consumes its own queue,
closes older local routes, and acknowledges the revision it read. A concurrent
change gets a new revision, so a delayed acknowledgement cannot erase it.

The shared PostgreSQL listener wakes the worker after commit. A one-second poll
recovers missed notifications; Redis is still a fast control path but is not
required to retain the event. The 30-second generation sweep remains a separate
reconciliation check. Read or acknowledgement failures fence local connections;
repeated failures or the ten-second watchdog stop the node. A replaced process's
queue is removed, while lease expiry alone does not discard its pending events.
This bounds normal recovery work, not network-partition duration or end-to-end
revocation latency. Multi-node operation remains experimental.
