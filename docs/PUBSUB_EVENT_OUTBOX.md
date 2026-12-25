# Durable PubSub and PEP event delivery

Northstar projects every immediate XEP-0060 and XEP-0163 notification into
PostgreSQL in the same transaction as the mutation which created the event.
The authoritative tables are introduced by migration `0085`:

- `pubsub_event_outbox` stores one immutable row per recipient;
- `pubsub_event_streams` assigns a monotonic sequence to each
  source/recipient stream;
- sharded, per-domain and per-publisher capacity tables fail the originating
  mutation closed before an unbounded queue can be accepted;
- `pubsub_event_dead_letters` retains terminal metadata and the SHA-256 payload
  digest, but deliberately does not retain another copy of the stanza body.

Each delivery row contains a stable event ID and delivery ID, exact payload
bytes plus their SHA-256 digest, canonical recipient and target domain, source
and delivery kind, event-time subscription options, expiry, and a monotonic
source-plus-recipient ordering key/sequence. The recipient component is a
SHA-256 scope, so an offline subscriber cannot head-of-line block every other
subscriber of the node. The worker verifies the payload binding before routing. Local
socket, cluster and federated S2S retries reuse the same stanza/event ID, so an
acknowledgement race may duplicate an ID but cannot silently create a different
event. XMPP still has at-least-once edges; clients should deduplicate stable
IDs where duplicate presentation matters.

## Commit and subscription ordering

The recipient and option snapshot is frozen while the request is evaluated,
then stored by the mutation transaction. That snapshot is the event's audience
and is never re-resolved by a retry worker: a later unsubscribe, affiliation
change, node delete, presence change, or capability change neither adds nor
removes a durable recipient, and the worker never substitutes a recipient or
payload. Delivery can still drop (acknowledge without sending) an accepted PEP
row. Before routing, every PEP row rechecks live communication authority: a
disabled or renamed sender or recipient account, a block, or a privacy-list
denial drops it. Publish and last-item events of security-sensitive PEP nodes
(OMEMO and legacy Axolotl device lists, bundles and pre-keys; see
`security_sensitive_pep_node`) use the live-node-access mode and also
re-evaluate the node's current access model, notification setting and roster
or whitelist access, so a newer ACL decision drops them too. State-removal
events (retract, purge, delete, configuration, subscription and affiliation
state) always keep their causal audience. Conversely, a later subscribe
does not receive earlier events except through the separately specified
last-item behavior. Optimistic snapshots whose exact generated identity or
compatibility projection can race (subscription SubIDs, affiliation-driven
transitions, legacy bookmark projection) are revalidated while the mutation is
locked; a changed snapshot aborts instead of committing mismatched event bytes.

Event acceptance fixes its audience before later subscription mutations.
Unrelated nodes have no shared user-visible total order.

## Worker and failure behavior

Workers claim bounded batches using `FOR UPDATE SKIP LOCKED`. Only the head of
a source/recipient ordering stream is eligible, and candidates are interleaved by target domain
to prevent a large domain from monopolizing a batch. Claims have fenced UUID
leases that the database draws, and since migration `0265` two workers never
lease the same delivery at once. An expired lease can be taken over by another
process; an obsolete worker cannot acknowledge, retry or dead-letter it, and a
lapsed lease is never renewed. Since migration `0225` the runtime role
reaches these tables only through the capabilities described in
[database roles](DATABASE_ROLES.md). Routing failures use bounded exponential backoff.
A notification for an address of this server that has no session on any node is
retried until it is one minute older than `SM_RESUME_TIMEOUT_SECONDS` (six
minutes by default), so that a client that resumes its stream still gets it, and
is then dropped without a dead letter; the time starts no earlier than the start
of the delivering process. Later notifications for the same recipient wait
behind it and do not wait again. A session that exists but does not take the
notification (a full queue, a presence state the subscriber did not choose)
keeps all attempts. A notification for another server is handed to the
federation outbox. When the queue to that domain has no room and the
notification has waited for 30 seconds, or when this server does not federate
with the domain, the notification is dropped: a server that is gone fills its
own queue and not the share of the publisher. When the federation outbox as a
whole is full, the notification keeps all attempts.
Expired rows and rows reaching the attempt limit move to dead-letter metadata.
Payload-binding failures are terminal immediately.

Digest subscriptions remain a distinct mechanism. The immediate outbox
atomically preserves the event first, then idempotently projects it into the
digest queue using the source delivery ID. The digest queue stores the
event-time `show_values` snapshot and does not re-resolve or cancel it after a
later unsubscribe. Existing legacy digest rows retain their compatibility
live-subscription check.

Redis is only a live-routing/wakeup optimization. Losing Redis cannot delete or
acknowledge a PostgreSQL event row.

## Capacity, retention and coalescing

The schema bounds each of 64 uniformly selected shards to 10,000 rows and
64 MiB. Per-domain accounting uses the same 64 shards with 781 rows each, for
a hard 49,984-row target-domain maximum without forcing every concurrent
publisher to wait on one domain-wide PostgreSQL row lock.

Within these limits nobody can take the place of the others:

- Each publisher has a share. The publisher of a PEP event is the account; for a
  node of the PubSub service it is the creator of the node; and all nodes that
  users of one other server created have one share together. PEP and the PubSub
  service are counted apart, because others can publish into an open node of the
  same person. A publish is refused when earlier publishes of the publisher
  still hold 97 rows (an eighth of the 781 of a target domain) or 8 MiB (an
  eighth) in one of the shards it needs, about 6,200 rows in all. The size of
  the publish itself does not count, so one publish to the 10,000 subscribers of
  a full node passes; with it a publisher holds at most 390 rows and 32 MiB in a
  shard.
- What a subscriber causes counts for the subscriber and not for the publisher:
  the last item of the node and the notices about a subscription. A subscriber
  of another server uses one share with everybody else of that server.
- All nodes of the PubSub service together hold at most half: 5,000 rows and
  32 MiB of a shard, and 390 of the 781 rows of a target domain. The other half
  is always left to PEP.

A share is free again when its rows are delivered, dropped, expired or
dead-lettered. A capacity error rolls back the originating mutation, and the
publisher gets `resource-constraint` with type `wait`. Event payloads are capped
at 4 MiB and
default to a seven-day TTL. Dead-letter metadata is purged after 30 days.
Idle ordering-stream counters with no queued recipient are likewise removed
after 30 days, so churn through deleted node names cannot grow metadata forever.

No node is coalesced by default. A future coalescing policy must opt in a
specific node and preserve its XEP semantics. Node identifiers associated with
OMEMO device lists, bundles, prekeys or legacy Axolotl are classified as
security-sensitive in both application and database state; they cannot carry a
coalescing key.

## Operations

Alert on any dead letter or capacity rejection. A sustained pending row/byte
increase indicates downstream socket, cluster, federation, policy or database
health trouble. A rejection without such a backlog is one publisher over its
share; this query shows who holds the outbox:

```sql
SELECT publisher, sum(queued_rows) AS rows, sum(queued_bytes) AS bytes
  FROM pubsub_event_outbox_publisher_capacity
 GROUP BY publisher ORDER BY rows DESC LIMIT 20;
```

Relevant metrics are:

- `xmpp_pubsub_event_outbox_pending_rows`;
- `xmpp_pubsub_event_outbox_pending_bytes`;
- `xmpp_pubsub_event_outbox_dead_letter_rows`;
- `xmpp_pubsub_event_outbox_retries_total`;
- `xmpp_pubsub_event_outbox_dead_letters_total`;
- `xmpp_pubsub_event_outbox_lease_lost_total`;
- `xmpp_pubsub_event_outbox_capacity_rejections_total`.

The ignored isolated-PostgreSQL test and `scripts/pubsub-outbox-db-wsl.sh`
exercise commit, claim, payload binding, lease takeover, stale-token rejection
and exact acknowledgement. Runtime transport validation remains a release gate;
the implementation work which introduced this document intentionally ran only
static, unit and isolated database checks.
