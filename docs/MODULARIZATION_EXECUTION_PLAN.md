# Northstar Modularization Execution Plan

This guide covers semantic boundary work and release qualification that are
still open after the S16–S45 restructure. Each item links to the document that
owns it, so facts are not repeated here. The order of the next stages, their
work-package split and the working rules are in the
[restructure roadmap](architecture/next-steps-roadmap.zh-TW.md). The original
1,027-line plan (its 2026 baseline, Phases A–F, the service and role stages,
the authority map and the C1/C2/D1/R1–R3 packet log) is kept as history at
[commit 25e6c3c](https://github.com/takanashi-tetsuya/northstar/blob/25e6c3c9640f7458acb1abaf82dda537f566e8f7/docs/MODULARIZATION_EXECUTION_PLAN.md).
Older records that cite its sections, including the frozen handoffs, should be
read against that version.

## Purpose and current ownership

Northstar is split into protocol libraries that hold no capabilities, narrow
application services, repository adapters and network or HTTP edges that each
own their surface. The split follows authority and transaction ownership, not
file size. The root binary is the composition root and process supervisor.
Transactions that span contexts live in `northstar-workflows`; a module whose
transaction touches one context belongs to that context's adapter crate.
S57 moved the two such modules out and kept the workflows crate whole,
because measured incremental builds are dominated by the server binary.
Workers receive a narrow context built once at start, transports are
generic over host traits, and every port method has a production caller
(`scripts/check-port-methods.mjs`); S58 closed `ARCH-SVC` this way.
S59 began per-domain database roles: FAST tokens and REST API sessions are
written and locked only through typed capabilities, and a gate rejects
production SQL that writes a relation runtime cannot write. S60 moved the
login epochs, the account deletion leases and the invitations the same way,
and S61 moved OMEMO recovery, which completes the authentication domain.
S62 began the message domain with push registrations and MAM preferences,
and S63 moved the delivery ownership tables: offline replay leases, stream
management resumption queues and BOSH response fences. S64 moved the
message identity admissions and the service message deliveries, after
turning the admission ledger triggers into private definers. S65 moved the
personal retractions, MIX delivery recipients, the offline spool and the
personal archive, which completes the message domain.

```text
composition root
  -> listener / HTTP / protocol edges
  -> application services and ports
  -> domain policy and XEP wire libraries

PostgreSQL / Redis / object storage / push providers
  -> repository or provider ports
  -> application services
```

No protocol or domain library may depend on the root binary, global state or
an infrastructure adapter. These documents own the current state:

| Topic | Authority |
| --- | --- |
| Workspace layers, context boundaries and the S16-on stage order | [Target architecture](architecture/target-architecture.zh-TW.md) |
| Source layout, line budgets, structure gates and each structural work package | [Engineering structure](architecture/engineering-structure.zh-TW.md) |
| Crate tiers and XEP switches | [Library split ledger](LIBRARY_SPLIT_LEDGER.md) |
| Modularization status and evidence levels | [Progress report](MODULARIZATION_PROGRESS_REPORT.md) |
| Capability, transaction and authority descriptions per program | [Program responsibilities](PROGRAM_RESPONSIBILITIES.md) |
| Product limits and release gates, by stable issue ID | [Known issues](KNOWN_ISSUES.md) |
| Implementation and test evidence | [Traceability](TRACEABILITY.md) |

## Boundary rules

These rules apply to every packet that changes runtime behavior. Most of them
are also enforced by gates or stated in the documents above. They are listed
here because several of them have no other general statement.

1. Extraction is not integration. A copied parser becomes a boundary only
   when root callers use it and the old implementation is deleted.
2. Pure libraries receive prepared facts, clocks and random values. They do
   not acquire capabilities.
3. Cross-feature dependencies belong in the extension graph. For example,
   disabling XEP-0059 also disables XEP-0060 and XEP-0313 instead of leaving
   a partial paging surface.
4. A disabled feature disappears from route ownership, discovery, companion
   HTTP surfaces and workers. Rejecting a request after its handler starts is
   not enough.
5. One user-visible operation has one authoritative transaction owner.
   Admission, stable identity, archive/offline/outbox projections and recovery
   fences are not split into separately committed pseudo-services.
6. Queries and mutations use different command types. A read command never
   enters a post-commit mutation-effect planner.
7. A strong shared type supplies its own safe projections. Callers do not
   serialize and reparse JIDs or encode authority in arbitrary strings.
8. Slow-client, CSI, SM and transport queues return loss-explicit outcomes. A
   library never silently evicts a stanza.
9. A compatibility facade delegates to one implementation. It is never a
   second source of parsing, cryptography or policy.
10. Generated or externally contributed code is accepted only after the root
    format, test, strict Clippy and architecture gates.
11. Architecture checks follow ownership when code moves. They inspect the
    owning crate instead of requiring logic to stay in an obsolete file.
12. Static source parsers used by CI must understand the exact syntax they
    validate. Fixed-length slices are not route or authority evidence.

Each packet names the owners of authorization, persistence, time, randomness,
delivery and background work. It must also show:

- no reverse dependency or forbidden capability import;
- bounded byte, collection, depth and work inputs;
- strict duplicate and ambiguity validation, and structurally built XML;
- typed errors, with no production `unwrap`, `expect`, `panic`, `todo` or
  `unimplemented` escape;
- commit-before-effect ordering, and recoverable indeterminate effects;
- disabled routes, features, workers and HTTP companions fail closed;
- no nested `Cargo.lock`, `[workspace]` or tracked `target` directory (the
  separate `fuzz/` workspace is the documented exception);
- the root format, test, all-feature check and strict all-target Clippy runs
  pass, as do the architecture and plugin-manifest gates;
- documents and configuration change in the same packet as the code;
- query latency, lock wait, outbox lag and transport cancellation are measured
  before a packet changes them.

Static and unit evidence never replaces the environment tests required before
release.

## Remaining semantic work

The structural moves are finished; the stage records are in the engineering
structure document. The items below are semantic or evidence work. Each one
is tracked by the document named in its row.

| Item | Done | Still open | Tracker |
| --- | --- | --- | --- |
| C1 PubSub/PEP | Query and mutation capabilities, typed commands and context owners (S21, S25). The two-layer SQL and workflow adapter split is intended. S44 (audit WP-643) answers service item, options and discovery reads, PEP reads, private XML reads and the MIX profile relay from one read-only snapshot each, makes auto-create publish one transaction and fences PEP create and private XML writes by account generation. S46 replays generic presence and PEP last items from one read-only snapshot per bounded page behind an explicit privacy-lease admission, decides subscription commands, publish policy and owner writes on the locked rows, keeps PEP form policy in one core module, fences the cached avatar presence per owner, admits mutations by typed keys and draws time and event IDs from one injected source. | Nothing from the C1 audit: all 16 findings are closed. | [Target architecture](architecture/target-architecture.zh-TW.md), [traceability](TRACEABILITY.md), [PubSub event outbox](PUBSUB_EVENT_OUTBOX.md) |
| C2 Archive/MAM | Shared RSM planning, scoped application ports and owned SQL (S20, S26). S44 audited the context (WP-644, 15 findings). S45 proves MUC occupancy, room lock state and account authority in the MAM snapshot, routes local and federated MIX MAM through one authority snapshot each, samples archive preferences, MIX publisher identity and MUC logging inside the writing transaction, hides companion surfaces when MAM is off, and pins paging across deletion with database tests. S47 implements the four product decisions: personal MIX copies converge to the channel retraction through a durable source fact (C2-08), retraction and moderation succeed under legal hold through a display overlay while export keeps the original (C2-09), a generation row fences the federated outbox quota (C2-10), and local and federated MUC MAM share one projection (C2-13). | Nothing from the C2 audit: all 15 findings are closed. Peer interop evidence for the unified federated MUC MAM format is an `EXT-FEDERATION` release-gate item. | [Target architecture](architecture/target-architecture.zh-TW.md), [data lifecycle](DATA_LIFECYCLE.md), `ARCH-MUC-MAM-PROJECTION` and `EXT-FEDERATION` in [known issues](KNOWN_ISSUES.md) |
| C3 Room/MUC | S48 audited the room context (C3 MUC and C4 MIX, 19 findings each) and fixed C3. Joins and SM resumes render from committed authority and fail closed; groupchat, retractions, private messages, voice requests and invitations reach the exact occupancies committed with the command, carried by version 2 cluster envelopes; room retirement returns its exact effects; delayed management events render with committed facts under the stricter real-JID policy; room reads answer from one read-only snapshot without writing; command time and IDs are injected and PostgreSQL decides locked-room deadlines; occupancy transitions and actor authority are typed. | Nothing from the C3 audit: all 19 findings are closed. The C4 MIX findings are fixed in S49. Exact audiences hold once every node runs the new version. | [Target architecture](architecture/target-architecture.zh-TW.md), [clustering](CLUSTERING.md), `ARCH-MUC-EXACT-ROUTE` in [known issues](KNOWN_ISSUES.md) |
| C4 Room/MIX | S49 fixed the C4 findings of the S48 room audit, after a move-only split of the large MIX modules and typed MIX addresses. PAM projections and roster deltas commit with the Core membership change; reflected traffic is admitted from one PAM snapshot; startup presence recovery drains every stale row against the database clock; administration forms apply sparse patches under the channel lock; hosted discovery answers from one snapshot and hides hidden channels; the MUC mirror links after create, fenced by the channel UUID; relay replies and timeouts return only to the admitted route, with one consumer; durable deliveries are bound to the recipient account (migration 0163); federated invitation results commit atomically. | Nothing from the C4 audit: all 19 findings are closed, which completes the room context. Migration 0163 needs MIX writers stopped while every node is upgraded. | [Target architecture](architecture/target-architecture.zh-TW.md), `ARCH-MIX-COMMITTED-AUTHORITY` in [known issues](KNOWN_ISSUES.md) |
| C5 Message | S50 audited the message context (21 findings) and fixed all of them after a move-only split of the message handlers and a shared actor fence and event source. Clustered Live deliveries hand off by exact route under delivery contract version 14, which carries the initial spool reservation and the exact audience; bare primary messages are ranked across nodes; direct commits authorize the actor generation, blocks, privacy, roster and MAM policy from one snapshot inside the transaction and privacy lookups are read-only; replay revalidates authority before every suppression or enqueue and Bind2 needs exact MAM proof; retraction intents are bound to the sender account (migration 0164) and cancel unowned originals; Push claims come from one snapshot; C2S, S2S and component traffic share one processing policy; Carbons go to a captured audience rechecked before the queue. | Nothing from the C5 audit: all 21 findings are closed. Exact audiences and cross-node Live delivery hold once every node runs contract version 14; migration 0164 needs old server processes stopped. | [Target architecture](architecture/target-architecture.zh-TW.md), [clustering](CLUSTERING.md), `ARCH-MSG-EXACT-AUTHORITY` in [known issues](KNOWN_ISSUES.md) |
| C6/C7 Roster | S51 audited roster and presence (C6, 22 findings) and privacy and blocking (C7, 19 findings) and fixed all of them after a move-only split and shared actor, exact-route and policy-reader contracts. Cross-node roster pushes, blocklist and privacy pushes and presence use exact control contract version 15 with no bare-JID fallback; roster pushes follow a per-resource cursor with journal repair and blocklists keep a revision journal (migration 0165); subscription transitions are typed and federated replies enter the outbox in the roster transaction; broadcasts, probes, replays and resource visibility are decided from read-only snapshots; privacy commands and active selections are fenced on the actor and policy reads no longer renew leases; federated presence reaches the captured owner nodes; terminal presence uses a captured audience; MUC, MIX and PubSub share the read-only block and privacy decision. | Nothing from the C6 and C7 audits: all 41 findings are closed. Cross-node roster, policy and presence updates hold once every node runs contract version 15; migration 0165 needs old blocklist writers drained. The exact IQ envelope carries no requester fence, and the pending-subscription gate key does not cross nodes. | [Target architecture](architecture/target-architecture.zh-TW.md), [clustering](CLUSTERING.md), `ARCH-ROSTER-EXACT-AUTHORITY` in [known issues](KNOWN_ISSUES.md) |
| C8/C9 Auth | S52 audited authentication and session authority (C8, 20 findings) and the account lifecycle (C9, 21 findings) and closed them after a move-only split. Every account-authority command takes the authority gate first; deletion is irreversible once started, finishes only under its current lease, writes remote cancellations to the outbox in its transaction and delivers local fanout to exact incarnations; MIX roles, PEP subscriptions and locked MUC rooms bind the exact account (migrations 0166-0168); password changes tear down below the committed generation and compromise revocation is a separate command (migration 0170); public registrations count in an admission ledger (migration 0169); login epoch publication locks the account first and installs only a newer epoch; FAST writers share one lock order; SASL results are typed attempt dispositions; credential material, lifecycle identifiers and issued credentials come from injected entropy. | Typed account names and JIDs (C8-16), stream resource ids and clocks (C8-17) and incarnation and generation newtypes (C9-18) moved to the session and transport audit; S53 closed their session parts (C10-05, C10-08, C10-14). | [Target architecture](architecture/target-architecture.zh-TW.md), `ARCH-AUTH-ACCOUNT-AUTHORITY` in [known issues](KNOWN_ISSUES.md) |
| C10/C11 Session/transport (D1) | Structurally absorbed by S18 and S30, then narrowed in S33 and S38. S53 audited the session lifecycle (C10, 15 findings) and client transports (C11, 10 findings) and closed them after a move-only split of SM resume and the c2s root. SM creation takes the auth generation lock before its lease like binding, and the privacy liveness fence is a read-only function (migration 0171); a failed suspension leaves its lease and presence to the retry, and resume rolls back every failure after MUC restore; CSI-deferred stanzas move into the SM unacked FIFO on suspension; revokers record a typed termination reason and TCP, WebSocket and BOSH send the matching RFC 6120 stream error; accept errors are classified and resource exhaustion backs off; BOSH shares the WebSocket origin allowlist and per-IP admission counts IPv6 by prefix; client deadlines are configurable; an SM checkpoint timeout keeps the stream resumable; transport and SM deadlines share one clock and identifiers come from injected entropy; SM owner state, teardown scope, account addresses, cluster node ids and auth generations are typed on session ports. | Auth-core credential records and the stream local route table still carry i64 generations, and authentication DTOs carry account names and JIDs as text; transport release evidence and any remaining scoped grants. S54 closed the s2s and component listener and s2s condition items. | [Target architecture](architecture/target-architecture.zh-TW.md), `ARCH-SESSION-TRANSPORT-AUTHORITY`, `ARCH-SVC` and `EXT-CLIENT` in [known issues](KNOWN_ISSUES.md) |
| C12/C13 Federation | Moved into context crates by S28. S54 audited federation authority (C12, 7 findings) and the S2S transport (C13, 5 findings) and closed them. Outbox expiry deletes only rows without a live lease, and an earlier row blocks its successor while it is unexpired or leased; admission carries an explicit stanza identity (server-assigned, the room's or channel's own archive id, or none for errors) and returns a typed outcome; given-up stanzas bounce through the local router to users and components; a supervised federation outbox task drains the outbox and still expires it when federation is disabled; replies on streams without bidi leave through the outbox; one guard drops errors that answer errors; valid S2S acks apply before the deadline; stanza error conditions are typed; the dialback verification stream closes gracefully; dispositions, hosted domains and the host-meta cache each have one owner, and host-meta HTTP framing lives in the S2S edge; S2S and component listeners classify accept errors; the runtime pool turns PostgreSQL JIT off. | Rooms and channels do not learn of bounces; peer interop of the room stanza-ids, unidirectional replies and IQ error types against fixed Prosody and ejabberd versions. | [Target architecture](architecture/target-architecture.zh-TW.md), `ARCH-FEDERATION-AUTHORITY` and `EXT-FEDERATION` in [known issues](KNOWN_ISSUES.md) |
| C14/C15 Upload | Moved into context crates by S19. S55 audited upload write authority (C14, 7 findings) and upload cleanup (C15, 3 findings) and closed them. Reservation and claim refuse a disabled owner (migration 0172) while committed replays are unchanged; reservation outcomes are typed, so lock contention is no longer reported as exhausted quota; the post-body stage and release handoffs retry a bounded number of lock collisions; PUT releases its claim when lease renewal gives up and checks the storage backend before reading the body; downloads are cacheable only privately; S3 attempts that never recorded a version are resolved with HEAD and deleted at that exact version. The claim row shape (C14-06), the legal-hold scope (C15-02) and quota counting of deleting slots (C15-03) are documented. | Unversioned providers and incomplete multipart qualification remain `PROVIDER-S3`. | [Upload storage](UPLOAD_STORAGE.md), `ARCH-UPLOAD-WRITE-AUTHORITY` and `PROVIDER-S3` in [known issues](KNOWN_ISSUES.md) |
| C16/C17 Abuse/operations | Moved into context crates by S23 and S25. S56 audited anti-abuse state (C16, 4 findings) and operations (C17, 5 findings) and closed them. A busy anti-abuse actor state is a retryable outcome at every edge (HTTP 503, XMPP `wait`), not a server fault. First-use rows removed by cleanup are recreated and locked again. Reports, appeals, administrator mutations and retention policy changes reserve their idempotency record in a short committed transaction and renew it in the business transaction, and a reservation never waits for another transaction while it holds the cluster-wide capacity row. The moderation purge re-checks eligibility after it locks its candidates, and moderation times use `clock_timestamp()`. The welcome claim is idempotent and the MOTD ledger cleanup skips locked rows. Proof consumption timing (C16-03), the key retirement fence (C16-04) and appeal decisions (C17-05) are documented. | The TLS reload, panic disconnect and registration SQL capabilities still reserve and complete in one short transaction. | [Anti-abuse and moderation](ABUSE_AND_MODERATION_PRODUCTION_AUDIT.md), `ARCH-ABUSE-OPERATIONS-AUTHORITY` in [known issues](KNOWN_ISSUES.md) |
| Service capabilities | Narrow HTTP, worker and host capabilities; root composition. S58 audited every worker and transport entry: the cluster listener runtime is built once, port methods without a production caller are removed and a gate requires a caller for each. | Nothing for capabilities; per-domain database roles continue as `ARCH-DB-ROLE`. | `ARCH-SVC` |
| Database roles | Separate storage, runtime/migrator and typed command roles. S59 moved FAST tokens and REST API sessions behind typed capabilities (migrations 0173, 0174) and gates runtime writes on the relation manifest; S60 moved login epochs, account deletion leases and invitations (migrations 0175–0177); S61 moved OMEMO recovery (migration 0178); S62 moved push registrations and MAM preferences (migrations 0179, 0180); S63 moved replay leases, resumption queues and BOSH fences (migrations 0181–0183); S64 moved message identity admissions and service message deliveries (migrations 0184–0188); S65 moved personal retractions, MIX deliveries, the offline spool and the personal archive (migrations 0194, 0196–0200); S67 clamped retention cutoffs to the database clock, limited offline clearing and the SHARE barriers to administrators, and moved personal display overlays into one capability (migration 0201); S68 moved the first eight MUC tables (migration 0202); S69 moved the cluster MUC operation journal, outbox, delivery items, dead letters and their capacity ledgers (migration 0203), then cluster MUC occupancies (migrations 0204, 0205); S71 moved PEP nodes, items and subscriptions (migrations 0206, 0207); S72 moved abuse reports, evidence and appeals (migration 0208) actor states, proof-of-work challenges and issue windows (migration 0218) rated-message proof admissions (migration 0222) the key deployment authority (migration 0223) and the audit log append (migration 0224); S74 moved MIX channels, roles, access lists, invitations and MUC mirrors (migration 0211); S75 moved MIX participants, subscriptions, preferences and registered nicknames (migration 0214); S73 moved account retention policies, legal holds and their targets (migration 0209), governance export leases and display cutoffs (migration 0210), API idempotency records and the admission capacity row (migration 0213), and the API operation journal, kinds and targets (migration 0216). Admin runtime settings moved in migration 0227; cluster signing-key authority, node-instance leases and their append-only history moved in migration 0229. Deployment capacity limits, shards, allocations and account counters moved in migration 0232. Rosters and pending presence subscriptions moved in migration 0212. XEP-0191 blocklists and their revision journal moved in migration 0217. XEP-0016 privacy lists, default lists and active selections moved in migration 0219. XEP-0054 vCards and XEP-0049 private XML moved in migration 0221. The PubSub event outbox, its ordering streams, capacity counters and dead letters moved in migration 0225. The S2S outbox and its enqueue generation row moved in migration 0226. S76 moved PubSub nodes, items, collection edges and redirects (migration 0215). S77 moved MIX channel events and fixed nickname changes against registered nicknames (migration 0220). S78 moved PubSub affiliations, subscriptions and the digest queue and fixed the per-account subscription limit race between resources (migration 0228). S79 moved the MIX delivery queue: events, recipient sequences, the capacity ledger, dead letters and remote-node hand-off fences (migration 0230). S80 moved MIX business-intent replay, federated MIX IQ results and MIX source retraction facts (migration 0231). S81 moved the MIX PAM membership projection and its subscriptions (migration 0233). S82 moved the MIX PAM operation journal (migration 0234), so no MIX table is writable by the runtime. S84 bound the REST administrator and owner capabilities for legal holds, governance exports, offline clearing and retention policies to the caller's API session bearer (migration 0236). S85 bound the remaining REST administrator capabilities (invitations, moderation, runtime settings, manual reconciliation, account status, credential revocation and upload dead-letter retry) to the bearer and made the five unused administrator SHARE barriers private (migration 0237). S86 bound the account owner's REST capabilities (password change, recovery generation, passkeys, OMEMO recovery) and the session hold to the bearer, and the role reconciler keeps bound parameters out of the runtime role's statement logs (migration 0238). S88 bound the API operation journal's enqueue and cancels to the administrator's bearer, so the workers read only a proven actor (migration 0241). S89 made registration consume a one-time grant from the authentication login and moved the invitation requirement and hourly limit into a policy only that login sets (migration 0242); S90 bound C2S MUC changes to an actor proven by its stream credential in the same transaction and recorded the hosted XMPP domain from the migrator (migration 0243); S91 bound PEP and PubSub changes to the actor's own stream credential (migration 0244); S92 bound MIX channel, participant and MIX-PAM changes the same way (migration 0245); S93 bound abuse report and appeal creation to the reporter's REST bearer (migration 0246). S94 folds spellings of the hosted domain before deciding that an actor is remote and refuses non-canonical remote domains (migration 0247); S95 makes remote MUC actors present the peer-domain credential the authentication login issued for the verified S2S or component connection (migration 0248); S96 does the same for remote PubSub, PEP and MIX actors (migration 0249), so every bound capability takes a proven actor. S98 adds the per-room groupchat sequence and its bounded repair reads as runtime capabilities (migration 0250); S99 adds the bounded roster and subscription reconcile read (migration 0251); S100 adds the MUC private delivery outbox behind five runtime capabilities (migration 0252); S101 adds the bounded session lease liveness read (migration 0253); S105 adds the ungranted roster version of resumable streams behind two runtime capabilities (migration 0254). | S2S and component actors; upgrade and restore acceptance on the target. | `ARCH-DB-ROLE`, [database roles](DATABASE_ROLES.md) |
| Cluster and projections | Atomic legal MUC batches; shared local and federated PostgreSQL application. | Fault matrix across nodes and projections. | `ARCH-CLU-DEGRADE`, `EXT-CLUSTER` |
| R1 Restore/backup | Recovery command, journal and recorded fixture and VM slices. | Encrypted old objects and cutover storage, independent key and off-site recovery, target layout, interruption evidence on the final candidate. | `ARCH-RESTORE`, `OPS-BACKUP-COMPAT`, [local VM qualification](LOCAL_VM_QUALIFICATION.md) |
| R2 Revocation | Operator-supplied stapling for Northstar's own certificate; strict outbound PKIX staple checks. | Full interop with independent peers in VMs. | `PROFILE-REVOCATION`, [OCSP matrix](LOCAL_VM_OCSP_MATRIX.md) |
| R3 WASM provenance | Deployed-byte and package verification. | Two isolated, pinned builds from source that reproduce the deployed bytes. Signature, SBOM and package matching do not satisfy this. | `SUPPLY-WASM`, [web crypto supply chain](WEB_CRYPTO_SUPPLY_CHAIN.md) |

These rules constrain the open packets. They are kept here because no other
document states them in full:

- **PubSub.** A publish captures authorization, audience and durable outbox
  intents inside its PostgreSQL transaction and lock order. The post-commit
  plan dispatches those intents and never recomputes recipients from newer
  state. Measure before changing lock or work bounds; CQRS alone does not
  remove contention, and commands and queries may share one database.
- **Archive.** Admission, visibility and the rows of one MAM page use the same
  authorized snapshot where the path requires it, including federated room
  streams. Pure RSM policy must not turn a page into separate reads. Keep the
  legacy occupant-ID secret initialization and the federated outbox behavior.
- **MUC batches.** An item that carries both `role` and `affiliation` is still
  rejected (XEP-0045). Legal batches need duplicate and conflicting-target
  rules, authorization against the original authority, final-state validation
  and a consistent room/occupancy lock order. The operation identity depends
  on the authenticated stream and IQ identity, and the canonical request digest
  detects a reused identity with new content.
- **Storage migration.** After new writes begin on the destination, rolling
  back requires a fresh reverse migration.
- **Restore.** An old or missing XID outcome without matching transaction
  evidence, a damaged journal or conflicting evidence keeps the fence and the
  recovery artifacts in place.
- **Revocation.** No mode fetches a URL supplied by a peer certificate, and the
  documented operating profile fetches no OCSP responses at all. An online
  source would be a separate decision. It would need an operator allowlist,
  address and redirect controls, bounded time, size and cache, and a stated
  policy for missing responses.

## Release qualification

The next heading keeps its original number so links into it still resolve.

### 8.2 Isolated VM qualification on a frozen release candidate

Freeze the candidate commit. For every run, record the binary or container
digest, schema, configuration, topology, dependency and client versions, and
raw logs. Set pass thresholds and RPO/RTO targets before testing. A failure
opens a code or operations packet, followed by a new candidate and a rerun of
the affected gates. Federation and infrastructure tests run on an isolated
libvirt network with no route to the public Internet. Northstar nodes and
independently implemented XMPP peers run in separate VMs; two Northstar VMs
alone do not establish interoperability.

The lab layout and evidence format are in
[LOCAL_VM_QUALIFICATION.md](LOCAL_VM_QUALIFICATION.md). The test cases are in
the [federation matrix](LOCAL_VM_FEDERATION_MATRIX.md), the
[client matrix](LOCAL_VM_CLIENT_MATRIX.md) and the
[OCSP matrix](LOCAL_VM_OCSP_MATRIX.md). Current status and remaining work for
each gate are in its [known issues](KNOWN_ISSUES.md) row and the
[release checklist](RELEASE_CHECKLIST.md). A gate closes only for the tested
lab profile:

| Gate | Required target-environment evidence |
| --- | --- |
| `EXT-CLUSTER` | PostgreSQL, Redis and S3/MinIO multi-node tests with asymmetric partition, failover, lease loss, rolling upgrade and hard kill; verify MUC occupancy, presence, delivery and measured RPO/RTO. Multi-node stays `Experimental` until this passes. |
| `EXT-FEDERATION` | An authoritative DNSSEC/SRV/TLSA zone, an IPv4/IPv6 network and a lab PKI; PKIX/DANE and bidirectional S2S against fixed Prosody and ejabberd versions, including certificate rotation and negative cases. |
| `EXT-COMPONENT` | Real XEP-0114 accept/connect and XEP-0225 peers, with STARTTLS where it applies, restart, backpressure, retries and duplicate boundaries. |
| `EXT-CLIENT` | Fixed browser, Gajim and Dino versions on the lab network with a trusted lab CA, and Conversations in an Android VM if available. Monal stays untested until an Apple device can join the isolated network. Check the supported login, OMEMO 2 and trust, Carbons, CSI/SM and MAM, recording each deviation. |
| `EXT-OPERATIONS` | Alert delivery, encrypted backup, restore, upgrade and rollback in the lab, with named operators and measured recovery times. A backup on another VM of the same host is not off-site evidence. |
| `EXT-CAPACITY` | Representative presence, OMEMO, MUC, MAM, upload, Push and S2S workloads, including a 24–72 hour soak; capture RSS, queue lag, database WAL/IOPS, p95/p99 and saturation limits. The result qualifies only that host and VM allocation. |
| `EXT-SECURITY` | An independent reviewer receives the frozen candidate, threat model, privileges, browser crypto and exposed protocol topology for review and a lab penetration test; findings are triaged and retested. Internal tests do not close this gate. |

These gates qualify only the tested VM topology and feature profile. The lab
does not validate public DNS propagation, public CA issuance, Internet routing
or real off-site disaster independence; record those as untested deployment
boundaries. Closing all seven gates does not close separate product gaps such
as `PROFILE-REVOCATION`, `SUPPLY-WASM`, `OPS-BACKUP-COMPAT` or `PROVIDER-S3`.
A production-readiness claim names its supported deployment mode and its
remaining exceptions.

## Optional product scope

These profiles come after core qualification. Their advertised support must
match the implemented profile and its interop evidence; the
[XEP matrix](XEP_MATRIX.md) and `PROFILE-XEP` govern the claims.

- **XEP-0357.** The server role publishes to client-selected XMPP push
  services. End-to-end registration, retry, privacy and offline-spool evidence
  is still open. An FCM/APNs/WebPush gateway is a separate, opt-in product,
  and push wakeups never replace durable message storage.
- **XEP-0447/0448.** The browser, slot and ciphertext subset is implemented.
  Broader source, client and S3 provider interop is open (`PROVIDER-S3`).
  Resumable chunked upload is a separate transport feature that needs its own
  integrity, quota and cleanup design.
- **XEP-0487.** The host-metadata endpoint and S2S consumer exist. Qualify
  them with public deployment URLs and real clients, keeping the existing DNS
  and TLS fallbacks. Endpoint presence does not count as adoption.
