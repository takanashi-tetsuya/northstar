//! Migration 0225 moves every runtime write and row lock on the PubSub event
//! outbox, its ordering streams, its capacity counters and its dead letters
//! behind capability functions. Runtime keeps only SELECT on those tables, so
//! these tests call the routines directly with the arguments a compromised
//! runtime could choose, and pin the invariants the routines now own: a
//! delivery's structured identity is checked before anything is written, the
//! database derives the capacity shard and counts the shard and domain under
//! the same row locks the capacity trigger takes, a claim skips locked rows
//! and the database draws its lease token, and every later write matches
//! that token without bringing a lapsed lease back. Each publisher has a share
//! of the outbox, and the PubSub service leaves half of it to PEP.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

#[derive(Clone)]
struct Delivery {
    delivery_id: Uuid,
    event_id: Uuid,
    ordering_key: String,
    sequence: Option<i64>,
    source_kind: &'static str,
    source_node: &'static str,
    delivery_kind: &'static str,
    target_domain: String,
    payload_digest: Vec<u8>,
    coalesce_key: Option<&'static str>,
    created_offset_seconds: Option<i32>,
    expires_offset_seconds: i32,
    pep_sender: Option<Uuid>,
}

impl Delivery {
    fn direct(shard: u8) -> Self {
        let mut bytes = *Uuid::new_v4().as_bytes();
        bytes[0] = shard;
        Self {
            delivery_id: Uuid::from_bytes(bytes),
            event_id: Uuid::new_v4(),
            ordering_key: format!("pubsub:it:{}", Uuid::new_v4().simple()),
            sequence: None,
            source_kind: "pubsub",
            source_node: "urn:example:outbox",
            delivery_kind: "pubsub-direct",
            target_domain: "outbox.example".to_owned(),
            payload_digest: vec![7; 32],
            coalesce_key: None,
            created_offset_seconds: None,
            expires_offset_seconds: 3600,
            pep_sender: None,
        }
    }
}

async fn enqueue(
    connection: &mut PgConnection,
    delivery: &Delivery,
) -> Result<(Option<bool>, Option<i64>), sqlx::Error> {
    sqlx::query_as(
        "SELECT stored,event_sequence FROM northstar_pubsub_outbox_enqueue(
             $1,$2,$3,$4,$5,$6,$7,'subscriber@outbox.example',$8,
             '<message><event/></message>',$9,NULL,NULL,NULL,FALSE,$10,
             CASE WHEN $11::INTEGER IS NULL THEN NULL
                  ELSE clock_timestamp()+$11::INTEGER*INTERVAL '1 second' END,
             clock_timestamp()+$12::INTEGER*INTERVAL '1 second',
             $13,CASE WHEN $13::UUID IS NULL THEN NULL ELSE 'owner@outbox.example' END,
             NULL,NULL,CASE WHEN $13::UUID IS NULL THEN NULL ELSE FALSE END,
             CASE WHEN $13::UUID IS NULL THEN NULL ELSE 'publish' END,
             CASE WHEN $13::UUID IS NULL THEN NULL ELSE 'causal-audience' END,NULL)",
    )
    .bind(delivery.delivery_id)
    .bind(delivery.event_id)
    .bind(&delivery.ordering_key)
    .bind(delivery.sequence)
    .bind(delivery.source_kind)
    .bind(delivery.source_node)
    .bind(delivery.delivery_kind)
    .bind(&delivery.target_domain)
    .bind(&delivery.payload_digest)
    .bind(delivery.coalesce_key)
    .bind(delivery.created_offset_seconds)
    .bind(delivery.expires_offset_seconds)
    .bind(delivery.pep_sender)
    .fetch_one(&mut *connection)
    .await
}

async fn claim(connection: &mut PgConnection, limit: i32, lease: i32) -> Vec<(Uuid, Uuid)> {
    sqlx::query_as("SELECT delivery_id,lease_token FROM northstar_pubsub_outbox_claim($1,$2)")
        .bind(limit)
        .bind(lease)
        .fetch_all(&mut *connection)
        .await
        .unwrap()
}

async fn call(
    connection: &mut PgConnection,
    statement: &'static str,
    id: Uuid,
    token: Uuid,
) -> Option<bool> {
    sqlx::query_scalar(statement)
        .bind(id)
        .bind(token)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn queued(connection: &mut PgConnection, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pubsub_event_outbox WHERE delivery_id=$1)")
        .bind(id)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn set_shard_rows(pool: &PgPool, shard: u8, rows: i64) {
    sqlx::query("UPDATE pubsub_event_outbox_capacity SET queued_rows=$2 WHERE shard=$1")
        .bind(i16::from(shard))
        .bind(rows)
        .execute(pool)
        .await
        .unwrap();
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned())
}

const ACK: &str = "SELECT northstar_pubsub_outbox_acknowledge($1,$2)";
const RENEW: &str = "SELECT northstar_pubsub_outbox_renew($1,$2,30)";
const RETRY: &str = "SELECT northstar_pubsub_outbox_retry($1,$2,5,'route failed')";
const DEAD: &str = "SELECT northstar_pubsub_outbox_dead_letter($1,$2,'payload-integrity','bad')";

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_capabilities_check_identity_capacity_and_tokens() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;

    // The first delivery of an event draws the stream sequence; another
    // recipient of the same event reuses it, and the database derives the
    // capacity shard from the delivery id.
    let first = Delivery::direct(0x85);
    assert_eq!(enqueue(tx, &first).await.unwrap(), (Some(true), Some(1)));
    let shard: i16 =
        sqlx::query_scalar("SELECT capacity_shard FROM pubsub_event_outbox WHERE delivery_id=$1")
            .bind(first.delivery_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(shard, 0x85 & 63);
    let same_event = Delivery {
        delivery_id: Uuid::new_v4(),
        sequence: Some(1),
        ..first.clone()
    };
    assert_eq!(
        enqueue(tx, &same_event).await.unwrap(),
        (Some(true), Some(1))
    );
    let next_event = Delivery {
        delivery_id: Uuid::new_v4(),
        event_id: Uuid::new_v4(),
        ..first.clone()
    };
    assert_eq!(
        enqueue(tx, &next_event).await.unwrap(),
        (Some(true), Some(2))
    );
    // A reused sequence must name an earlier delivery of the same event.
    let borrowed = Delivery {
        delivery_id: Uuid::new_v4(),
        event_id: Uuid::new_v4(),
        sequence: Some(1),
        ..first.clone()
    };
    assert_eq!(enqueue(tx, &borrowed).await.unwrap(), (Some(false), None));
    // A delivery id is accepted once.
    assert_eq!(enqueue(tx, &first).await.unwrap(), (Some(false), None));

    // Structured identity is checked before anything is written.
    let invalid = [
        Delivery {
            source_kind: "pep",
            ..Delivery::direct(1)
        },
        Delivery {
            delivery_kind: "pep-stanza",
            ..Delivery::direct(1)
        },
        Delivery {
            payload_digest: vec![7; 31],
            ..Delivery::direct(1)
        },
        Delivery {
            created_offset_seconds: Some(60),
            ..Delivery::direct(1)
        },
        Delivery {
            created_offset_seconds: Some(-10),
            expires_offset_seconds: -20,
            ..Delivery::direct(1)
        },
        Delivery {
            source_node: "urn:xmpp:omemo:2:devices",
            coalesce_key: Some("latest"),
            ..Delivery::direct(1)
        },
        Delivery {
            sequence: Some(0),
            ..Delivery::direct(1)
        },
        Delivery {
            pep_sender: Some(Uuid::new_v4()),
            ..Delivery::direct(1)
        },
    ];
    for delivery in &invalid {
        assert_eq!(enqueue(tx, delivery).await.unwrap(), (None, None));
        assert!(!queued(tx, delivery.delivery_id).await);
    }
    // A PEP subject must name existing accounts.
    let pep = Delivery {
        source_kind: "pep",
        delivery_kind: "pep-stanza",
        pep_sender: Some(Uuid::new_v4()),
        ..Delivery::direct(1)
    };
    assert_eq!(enqueue(tx, &pep).await.unwrap(), (Some(false), None));

    // A full shard or a full target domain refuses with FALSE and writes
    // nothing; the 0085 limits are 10,000 rows per shard and 781 per domain
    // in a shard.
    sqlx::query("UPDATE pubsub_event_outbox_capacity SET queued_rows=10000 WHERE shard=2")
        .execute(&mut *tx)
        .await
        .unwrap();
    let full_shard = Delivery::direct(2);
    assert_eq!(enqueue(tx, &full_shard).await.unwrap(), (Some(false), None));
    assert!(!queued(tx, full_shard.delivery_id).await);
    sqlx::query(
        "INSERT INTO pubsub_event_outbox_domain_capacity(target_domain,capacity_shard,queued_rows)
         VALUES('full.example',3,781)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let full_domain = Delivery {
        target_domain: "full.example".to_owned(),
        ..Delivery::direct(3)
    };
    assert_eq!(
        enqueue(tx, &full_domain).await.unwrap(),
        (Some(false), None)
    );
    assert!(!queued(tx, full_domain.delivery_id).await);

    // The database draws the lease token; bad bounds claim nothing.
    assert!(claim(tx, 0, 30).await.is_empty());
    assert!(claim(tx, 10, 301).await.is_empty());
    let claimed = claim(tx, 10, 30).await;
    let (_, token) = *claimed
        .iter()
        .find(|(id, _)| *id == first.delivery_id)
        .expect("the stream head is claimable");
    assert!(claimed.iter().all(|(_, other)| *other == token));
    assert!(!claimed.iter().any(|(id, _)| *id == next_event.delivery_id));
    let stored_token: Uuid =
        sqlx::query_scalar("SELECT lease_token FROM pubsub_event_outbox WHERE delivery_id=$1")
            .bind(first.delivery_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(stored_token, token);

    // Every later write matches the token.
    let stranger = Uuid::new_v4();
    for statement in [ACK, RENEW, RETRY, DEAD] {
        assert_eq!(
            call(tx, statement, first.delivery_id, stranger).await,
            Some(false),
            "{statement}"
        );
    }
    let bogus: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_pubsub_outbox_dead_letter($1,$2,'operator-said-so','x')",
    )
    .bind(first.delivery_id)
    .bind(token)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(bogus, None);
    assert_eq!(call(tx, RENEW, first.delivery_id, token).await, Some(true));

    // A lapsed lease is never renewed, though its holder may still settle it.
    sqlx::query(
        "UPDATE pubsub_event_outbox SET lease_until=clock_timestamp()-INTERVAL '1 second'
          WHERE delivery_id=$1",
    )
    .bind(first.delivery_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(call(tx, RENEW, first.delivery_id, token).await, Some(false));
    assert_eq!(call(tx, RETRY, first.delivery_id, token).await, Some(true));
    let cleared: Option<Uuid> =
        sqlx::query_scalar("SELECT lease_token FROM pubsub_event_outbox WHERE delivery_id=$1")
            .bind(first.delivery_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(cleared, None);

    // An expired delivery moves to the dead letters.
    let expired = Delivery {
        created_offset_seconds: Some(-10),
        expires_offset_seconds: -1,
        ..Delivery::direct(4)
    };
    assert_eq!(enqueue(tx, &expired).await.unwrap(), (Some(true), Some(1)));
    for statement in [
        "SELECT northstar_pubsub_outbox_expire($1)",
        "SELECT northstar_pubsub_dead_letters_purge($1)",
        "SELECT northstar_pubsub_event_streams_cleanup($1)",
    ] {
        for bad in [0, 10_001] {
            let result: Option<i64> = sqlx::query_scalar(statement)
                .bind(bad)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            assert_eq!(result, None, "{statement} {bad}");
        }
    }
    let moved: Option<i64> = sqlx::query_scalar("SELECT northstar_pubsub_outbox_expire(100)")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(moved, Some(1));
    let reason: String = sqlx::query_scalar(
        "SELECT terminal_reason FROM pubsub_event_dead_letters WHERE delivery_id=$1",
    )
    .bind(expired.delivery_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(reason, "expired");
    transaction.rollback().await.unwrap();
}

/// Shard capacity is counted under the shard's capacity row FOR UPDATE, the
/// row the 0085 trigger updates, so an enqueue waits for a concurrent one in
/// the same shard and then counts its row.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_enqueues_serialize_on_the_shard_capacity_row() {
    let pool = crate::support::operation_mutation_pool().await;
    const SHARD: u8 = 9;
    set_shard_rows(&pool, SHARD, 9_999).await;

    let mut first = pool.begin().await.unwrap();
    let held = Delivery::direct(SHARD);
    assert_eq!(
        enqueue(&mut first, &held).await.unwrap(),
        (Some(true), Some(1))
    );

    let mut waiting = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *waiting)
        .await
        .unwrap();
    let racer = Delivery {
        target_domain: "other.example".to_owned(),
        ..Delivery::direct(SHARD)
    };
    let error = enqueue(&mut waiting, &racer)
        .await
        .expect_err("a concurrent enqueue in the same shard must wait for its capacity row");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    waiting.rollback().await.unwrap();

    // Without a timeout the second enqueue waits, and once the first commits
    // it counts the first row and refuses instead of failing the statement.
    let second_pool = pool.clone();
    let second_racer = racer.clone();
    let second = tokio::spawn(async move {
        let mut second = second_pool.begin().await.unwrap();
        let result = enqueue(&mut second, &second_racer).await.unwrap();
        second.commit().await.unwrap();
        result
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), (Some(false), None));
    let mut check = pool.acquire().await.unwrap();
    assert!(queued(&mut check, held.delivery_id).await);
    assert!(!queued(&mut check, racer.delivery_id).await);
    let rows: i64 =
        sqlx::query_scalar("SELECT queued_rows FROM pubsub_event_outbox_capacity WHERE shard=$1")
            .bind(i16::from(SHARD))
            .fetch_one(&mut *check)
            .await
            .unwrap();
    assert_eq!(rows, 10_000);
    sqlx::query("DELETE FROM pubsub_event_outbox WHERE delivery_id=$1")
        .bind(held.delivery_id)
        .execute(&mut *check)
        .await
        .unwrap();
    drop(check);
    set_shard_rows(&pool, SHARD, 0).await;
}

/// Concurrent claims skip each other's locked rows, each claim gets its own
/// database token, and only the holder's token settles a delivery.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_claims_skip_locked_rows_and_fence_their_token() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let one = Delivery::direct(11);
    let two = Delivery::direct(12);
    for delivery in [&one, &two] {
        assert_eq!(
            enqueue(&mut setup, delivery).await.unwrap(),
            (Some(true), Some(1))
        );
    }
    drop(setup);

    let mut holder = pool.begin().await.unwrap();
    let held = claim(&mut holder, 1, 30).await;
    assert_eq!(held.len(), 1);
    let (held_id, held_token) = held[0];

    let mut other = pool.acquire().await.unwrap();
    let taken = claim(&mut other, 10, 30).await;
    let mine: Vec<_> = taken
        .iter()
        .filter(|(id, _)| *id == one.delivery_id || *id == two.delivery_id)
        .collect();
    assert_eq!(mine.len(), 1, "the locked row is skipped, not waited for");
    let (other_id, other_token) = *mine[0];
    assert_ne!(other_id, held_id);
    assert_ne!(other_token, held_token);
    holder.commit().await.unwrap();

    assert_eq!(
        call(&mut other, ACK, held_id, other_token).await,
        Some(false)
    );
    assert_eq!(
        call(&mut other, ACK, other_id, held_token).await,
        Some(false)
    );
    assert_eq!(call(&mut other, ACK, held_id, held_token).await, Some(true));
    assert_eq!(
        call(&mut other, DEAD, other_id, other_token).await,
        Some(true)
    );
    assert!(!queued(&mut other, held_id).await);
    assert!(!queued(&mut other, other_id).await);
}

/// Whose deliveries a test enqueues.
#[derive(Clone)]
struct Source {
    node: String,
    pep_account: Option<Uuid>,
    /// The subscriber that caused the deliveries.
    payer: Option<String>,
}

impl Source {
    fn paid_by(&self, subscriber: &str) -> Self {
        Self {
            payer: Some(subscriber.to_owned()),
            ..self.clone()
        }
    }
}

/// A node of the PubSub service that `creator` made.
async fn node_of(pool: &PgPool, creator: &str) -> Source {
    let id = Uuid::new_v4();
    let node = format!("urn:example:share:{}", id.simple());
    sqlx::query("INSERT INTO pubsub_nodes(id,node,creator_jid) VALUES($1,$2,$3)")
        .bind(id)
        .bind(&node)
        .bind(creator)
        .execute(pool)
        .await
        .unwrap();
    Source {
        node,
        pep_account: None,
        payer: None,
    }
}

async fn pep_of(pool: &PgPool, bare_jid: &str) -> Source {
    Source {
        node: "urn:example:share:pep".to_owned(),
        pep_account: Some(crate::support::local_account(pool, bare_jid).await),
        payer: None,
    }
}

fn local_jid(prefix: &str) -> String {
    format!("{prefix}-{}@local.test", Uuid::new_v4().simple())
}

/// Delivery ids of one shard.
fn ids_in(shard: u8, count: usize) -> Vec<Uuid> {
    (0..count)
        .map(|_| Delivery::direct(shard).delivery_id)
        .collect()
}

/// The ids of one publish: the shards of random ids, evenly.
fn publish_ids(count: usize) -> Vec<Uuid> {
    (0..count)
        .map(|index| Delivery::direct(u8::try_from(index % 256).unwrap()).delivery_id)
        .collect()
}

/// Enqueues one delivery per id, each with its own ordering key, and returns
/// how many were stored. Without a domain each recipient has their own, so
/// that no domain limit is reached.
async fn enqueue_all(
    connection: &mut PgConnection,
    source: &Source,
    ids: &[Uuid],
    domain: Option<&str>,
    payload_bytes: i32,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FILTER (WHERE result.stored)
           FROM (SELECT requested.id,
                        COALESCE($2,'d'||requested.n||'.example') AS domain,
                        'share:'||pg_catalog.gen_random_uuid() AS ordering_key
                   FROM pg_catalog.unnest($1::UUID[]) WITH ORDINALITY requested(id,n)) delivery
          CROSS JOIN LATERAL northstar_pubsub_outbox_enqueue(
                delivery.id,delivery.id,delivery.ordering_key,NULL,
                CASE WHEN $4::UUID IS NULL THEN 'pubsub' ELSE 'pep' END,$3,
                CASE WHEN $4::UUID IS NULL THEN 'pubsub-direct' ELSE 'pep-stanza' END,
                'subscriber@'||delivery.domain,delivery.domain,pg_catalog.repeat('x',$5),
                pg_catalog.decode(pg_catalog.repeat('07',32),'hex'),NULL,NULL,NULL,FALSE,NULL,
                NULL,clock_timestamp()+INTERVAL '1 hour',
                $4,CASE WHEN $4::UUID IS NOT NULL THEN 'owner@local.test' END,NULL,NULL,
                CASE WHEN $4::UUID IS NOT NULL THEN FALSE END,
                CASE WHEN $4::UUID IS NOT NULL THEN 'publish' END,
                CASE WHEN $4::UUID IS NOT NULL THEN 'causal-audience' END,$6) result",
    )
    .bind(ids)
    .bind(domain)
    .bind(&source.node)
    .bind(source.pep_account)
    .bind(payload_bytes)
    .bind(&source.payer)
    .fetch_one(&mut *connection)
    .await
}

/// One more delivery, in a transaction of its own.
async fn one_more(pool: &PgPool, source: &Source, shard: u8) -> bool {
    let mut transaction = pool.begin().await.unwrap();
    let stored = enqueue_all(&mut transaction, source, &ids_in(shard, 1), None, 10)
        .await
        .unwrap();
    if stored == 1 {
        transaction.commit().await.unwrap();
    } else {
        transaction.rollback().await.unwrap();
    }
    stored == 1
}

/// An empty outbox: the tests of this suite run one after another.
async fn empty_outbox(pool: &PgPool) {
    for statement in [
        "DELETE FROM pubsub_event_outbox",
        "UPDATE pubsub_event_outbox_capacity
            SET queued_rows=0,queued_bytes=0,generic_rows=0,generic_bytes=0",
        "DELETE FROM pubsub_event_outbox_domain_capacity",
        "DELETE FROM pubsub_event_outbox_publisher_capacity",
    ] {
        sqlx::query(statement).execute(pool).await.unwrap();
    }
}

/// Every counter is the sum of the rows that are queued.
async fn assert_counters_match(pool: &PgPool) {
    for statement in [
        "SELECT pg_catalog.count(*) FROM pubsub_event_outbox_capacity held
           LEFT JOIN (SELECT capacity_shard,pg_catalog.count(*) AS row_count,
                             pg_catalog.sum(pg_catalog.octet_length(payload_xml)) AS byte_count,
                             pg_catalog.count(*) FILTER (WHERE source_kind='pubsub') AS generic_rows,
                             pg_catalog.sum(pg_catalog.octet_length(payload_xml))
                                 FILTER (WHERE source_kind='pubsub') AS generic_bytes
                        FROM pubsub_event_outbox GROUP BY capacity_shard) queued
             ON queued.capacity_shard=held.shard
          WHERE held.queued_rows<>COALESCE(queued.row_count,0)
             OR held.queued_bytes<>COALESCE(queued.byte_count,0)
             OR held.generic_rows<>COALESCE(queued.generic_rows,0)
             OR held.generic_bytes<>COALESCE(queued.generic_bytes,0)",
        "SELECT pg_catalog.count(*) FROM pubsub_event_outbox_domain_capacity held
           FULL JOIN (SELECT target_domain,capacity_shard,pg_catalog.count(*) AS row_count,
                             pg_catalog.count(*) FILTER (WHERE source_kind='pubsub') AS generic_rows
                        FROM pubsub_event_outbox GROUP BY target_domain,capacity_shard) queued
          USING (target_domain,capacity_shard)
          WHERE COALESCE(held.queued_rows,0)<>COALESCE(queued.row_count,0)
             OR COALESCE(held.generic_rows,0)<>COALESCE(queued.generic_rows,0)",
        "SELECT pg_catalog.count(*) FROM pubsub_event_outbox_publisher_capacity held
           FULL JOIN (SELECT publisher,capacity_shard,pg_catalog.count(*) AS row_count,
                             pg_catalog.sum(pg_catalog.octet_length(payload_xml)) AS byte_count
                        FROM pubsub_event_outbox GROUP BY publisher,capacity_shard) queued
          USING (publisher,capacity_shard)
          WHERE COALESCE(held.queued_rows,0)<>COALESCE(queued.row_count,0)
             OR COALESCE(held.queued_bytes,0)<>COALESCE(queued.byte_count,0)",
    ] {
        let wrong: i64 = sqlx::query_scalar(statement).fetch_one(pool).await.unwrap();
        assert_eq!(wrong, 0, "{statement}");
    }
}

/// A publisher whose earlier publishes still hold their share waits until some
/// are delivered; everybody else, and the same person's PEP, publishes on.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_gives_each_publisher_a_share() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    empty_outbox(&pool).await;
    let creator = local_jid("share-one");
    let one = node_of(&pool, &creator).await;
    let other_node_of_one = node_of(&pool, &creator).await;
    let two = node_of(&pool, &local_jid("share-two")).await;
    let pep = pep_of(&pool, &creator).await;
    const SHARD: u8 = 20;

    // 96 deliveries and one whose time is up already.
    let ids = ids_in(SHARD, 96);
    let mut setup = pool.begin().await.unwrap();
    assert_eq!(
        enqueue_all(&mut setup, &one, &ids, None, 10).await.unwrap(),
        96
    );
    setup.commit().await.unwrap();
    let expired = ids_in(SHARD, 1)[0];
    let stored: Option<bool> = sqlx::query_scalar(
        "SELECT stored FROM northstar_pubsub_outbox_enqueue(
             $1,$1,'share:'||$1,NULL,'pubsub',$2,'pubsub-direct','late@outbox.example',
             'outbox.example','<message/>',pg_catalog.decode(pg_catalog.repeat('07',32),'hex'),
             NULL,NULL,NULL,FALSE,NULL,clock_timestamp()-INTERVAL '10 seconds',
             clock_timestamp()-INTERVAL '1 second',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)",
    )
    .bind(expired)
    .bind(&one.node)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, Some(true));
    assert_counters_match(&pool).await;

    // The share is full for all nodes of this creator, and only for them.
    assert!(!one_more(&pool, &one, SHARD).await);
    assert!(!one_more(&pool, &other_node_of_one, SHARD).await);
    assert!(one_more(&pool, &two, SHARD).await);
    assert!(one_more(&pool, &pep, SHARD).await);

    // Each way a delivery ends gives its place back; a retry does not.
    let mut connection = pool.acquire().await.unwrap();
    let tokens: std::collections::HashMap<Uuid, Uuid> = claim(&mut connection, 1_000, 30)
        .await
        .into_iter()
        .collect();
    let retried = call(&mut connection, RETRY, ids[0], tokens[&ids[0]]).await;
    assert_eq!(retried, Some(true));
    assert!(!one_more(&pool, &one, SHARD).await);
    for (statement, id) in [(ACK, ids[1]), (DEAD, ids[2])] {
        assert_eq!(
            call(&mut connection, statement, id, tokens[&id]).await,
            Some(true)
        );
        assert_counters_match(&pool).await;
        assert!(one_more(&pool, &one, SHARD).await, "{statement}");
        assert!(!one_more(&pool, &one, SHARD).await, "{statement}");
    }
    let moved: Option<i64> = sqlx::query_scalar("SELECT northstar_pubsub_outbox_expire(100)")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    assert_eq!(moved, Some(1));
    assert_counters_match(&pool).await;
    assert!(one_more(&pool, &one, SHARD).await);
    assert!(!one_more(&pool, &one, SHARD).await);

    // Bytes count as well: two payloads of 4 MiB are an eighth of a shard.
    let mut large = pool.begin().await.unwrap();
    assert_eq!(
        enqueue_all(&mut large, &two, &ids_in(21, 2), None, 4_194_304)
            .await
            .unwrap(),
        2
    );
    large.commit().await.unwrap();
    assert!(!one_more(&pool, &two, 21).await);
    assert!(one_more(&pool, &one, 21).await);

    // One transaction can hold more, but not more than half of what a target
    // domain has in the shard.
    let mut huge = pool.begin().await.unwrap();
    assert_eq!(
        enqueue_all(&mut huge, &one, &ids_in(22, 391), None, 10)
            .await
            .unwrap(),
        390
    );
    huge.rollback().await.unwrap();
    empty_outbox(&pool).await;
}

/// What a subscriber causes uses the share of the subscriber, or of the
/// subscriber's server when this one does not host it, and never that of the
/// publisher.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_charges_a_subscriber_for_what_it_causes() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    empty_outbox(&pool).await;
    let hosted: String = sqlx::query_scalar("SELECT northstar_hosted_domain()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let node = node_of(&pool, &local_jid("payer-node")).await;
    let pep = pep_of(&pool, &local_jid("payer-pep")).await;
    const SHARD: u8 = 24;
    for (source, payer, same, others) in [
        (
            &pep,
            "mallory@remote.test/1".to_owned(),
            "eve@remote.test".to_owned(),
            ["mallory@other.test".to_owned(), format!("bob@{hosted}")],
        ),
        (
            &node,
            format!("mallory@{hosted}/1"),
            format!("mallory@{hosted}/2"),
            ["eve@remote.test".to_owned(), format!("bob@{hosted}")],
        ),
    ] {
        empty_outbox(&pool).await;
        let mut filling = pool.begin().await.unwrap();
        assert_eq!(
            enqueue_all(
                &mut filling,
                &source.paid_by(&payer),
                &ids_in(SHARD, 97),
                None,
                10
            )
            .await
            .unwrap(),
            97
        );
        filling.commit().await.unwrap();
        assert_counters_match(&pool).await;
        assert!(
            !one_more(&pool, &source.paid_by(&payer), SHARD).await,
            "{payer}"
        );
        assert!(
            !one_more(&pool, &source.paid_by(&same), SHARD).await,
            "{same}"
        );
        for other in others {
            assert!(
                one_more(&pool, &source.paid_by(&other), SHARD).await,
                "{other}"
            );
        }
        for publisher in [&pep, &node] {
            assert!(one_more(&pool, publisher, SHARD).await, "{payer}");
        }
        assert_counters_match(&pool).await;
    }
    empty_outbox(&pool).await;
}

/// All nodes of the PubSub service together hold half of a shard and of a
/// target domain at most; PEP can use the rest.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_leaves_half_of_the_capacity_to_pep() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let generic = node_of(&pool, &local_jid("half")).await;
    let pep = pep_of(&pool, &local_jid("half-pep")).await;
    for (preset, domain) in [
        (
            "UPDATE pubsub_event_outbox_capacity SET generic_rows=5000,queued_rows=5000
              WHERE shard=23",
            "any.example",
        ),
        (
            "UPDATE pubsub_event_outbox_capacity
                SET generic_bytes=33554432,queued_bytes=33554432 WHERE shard=23",
            "any.example",
        ),
        (
            "INSERT INTO pubsub_event_outbox_domain_capacity(
                 target_domain,capacity_shard,queued_rows,generic_rows)
             VALUES('half.example',23,390,390)",
            "half.example",
        ),
    ] {
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query(preset)
            .execute(&mut *transaction)
            .await
            .unwrap();
        for (source, expected) in [(&generic, 0), (&pep, 1)] {
            assert_eq!(
                enqueue_all(&mut transaction, source, &ids_in(23, 1), Some(domain), 10)
                    .await
                    .unwrap(),
                expected,
                "{preset}"
            );
        }
        transaction.rollback().await.unwrap();
    }
}

/// One publish to every place of a full node fits into an empty outbox, also
/// when all subscribers are on this server, and PEP can do the same beside it.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_takes_one_publish_to_a_full_node() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    empty_outbox(&pool).await;
    let creator = local_jid("full");
    let one = node_of(&pool, &creator).await;
    let two = node_of(&pool, &local_jid("full-other")).await;
    let pep = pep_of(&pool, &creator).await;
    for source in [&one, &pep] {
        let mut publish = pool.begin().await.unwrap();
        assert_eq!(
            enqueue_all(
                &mut publish,
                source,
                &publish_ids(10_000),
                Some("local.test"),
                100
            )
            .await
            .unwrap(),
            10_000
        );
        publish.commit().await.unwrap();
    }
    assert_counters_match(&pool).await;
    // Now both shares are used in every shard, and other publishers are not
    // concerned.
    let mut connection = pool.acquire().await.unwrap();
    for (source, expected) in [(&one, 0), (&pep, 0), (&two, 64)] {
        assert_eq!(
            enqueue_all(
                &mut connection,
                source,
                &publish_ids(64),
                Some("local.test"),
                100
            )
            .await
            .unwrap(),
            expected,
            "{}",
            source.node
        );
    }
    drop(connection);
    empty_outbox(&pool).await;
}

/// All users of one other server have one share together.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_gives_one_share_to_each_other_server() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    empty_outbox(&pool).await;
    const SHARD: u8 = 24;
    let first = node_of(&pool, "first@other.test").await;
    let second = node_of(&pool, "second@other.test").await;
    let service = node_of(&pool, "other.test").await;
    let elsewhere = node_of(&pool, "first@remote.test").await;
    let mut setup = pool.begin().await.unwrap();
    assert_eq!(
        enqueue_all(&mut setup, &first, &ids_in(SHARD, 97), None, 10)
            .await
            .unwrap(),
        97
    );
    setup.commit().await.unwrap();
    for (source, accepted) in [
        (&first, false),
        (&second, false),
        (&service, false),
        (&elsewhere, true),
    ] {
        assert_eq!(
            one_more(&pool, source, SHARD).await,
            accepted,
            "{}",
            source.node
        );
    }
    empty_outbox(&pool).await;
}

/// A worker that waits for nothing still must not take a delivery that another
/// one leased after its statement began.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_claims_give_a_delivery_to_one_worker() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    empty_outbox(&pool).await;
    let source = node_of(&pool, &local_jid("claimed-once")).await;
    let ids: Vec<Uuid> = (0..1_500).map(|_| Uuid::new_v4()).collect();
    let mut setup = pool.begin().await.unwrap();
    assert_eq!(
        enqueue_all(&mut setup, &source, &ids, None, 10)
            .await
            .unwrap(),
        1_500
    );
    setup.commit().await.unwrap();
    // The pool has four connections.
    let mut connections = Vec::new();
    for _ in 0..4 {
        connections.push(pool.acquire().await.unwrap());
    }
    let mut workers = Vec::new();
    for mut connection in connections {
        workers.push(tokio::spawn(async move {
            let mut taken = Vec::new();
            for _ in 0..60 {
                taken.extend(claim(&mut connection, 20, 300).await);
            }
            taken
        }));
    }
    let mut claimed = Vec::new();
    for worker in workers {
        claimed.extend(worker.await.unwrap());
    }
    let distinct: std::collections::HashSet<Uuid> = claimed.iter().map(|(id, _)| *id).collect();
    assert_eq!(claimed.len(), distinct.len());
    assert_eq!(distinct.len(), 1_500);
    empty_outbox(&pool).await;
}

/// Publishes to many recipients, deliveries and an expiry run at the same
/// time without waiting for each other in a circle, and the counters stay
/// the sum of the rows, also when an account with deliveries is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_counters_stay_right_under_concurrency() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    empty_outbox(&pool).await;
    let pep_jid = local_jid("race-pep");
    let sources = [
        node_of(&pool, &local_jid("race-one")).await,
        node_of(&pool, &local_jid("race-two")).await,
        node_of(&pool, "race@other.test").await,
        pep_of(&pool, &pep_jid).await,
    ];
    let mut tasks = Vec::new();
    for source in sources.clone() {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..25 {
                let ids: Vec<Uuid> = (0..60).map(|_| Uuid::new_v4()).collect();
                let mut transaction = pool.begin().await.unwrap();
                let locked: Option<bool> =
                    sqlx::query_scalar("SELECT northstar_pubsub_outbox_shards_lock($1)")
                        .bind(&ids)
                        .fetch_one(&mut *transaction)
                        .await
                        .unwrap();
                assert_eq!(locked, Some(true));
                enqueue_all(&mut transaction, &source, &ids, Some("race.example"), 50)
                    .await
                    .unwrap();
                transaction.commit().await.unwrap();
            }
        }));
    }
    for _ in 0..2 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            let mut connection = pool.acquire().await.unwrap();
            for _ in 0..20 {
                for (index, (id, token)) in
                    claim(&mut connection, 40, 30).await.into_iter().enumerate()
                {
                    let statement = [ACK, DEAD, RETRY][index % 3];
                    assert_eq!(
                        call(&mut connection, statement, id, token).await,
                        Some(true)
                    );
                }
            }
        }));
    }
    let expiring = pool.clone();
    tasks.push(tokio::spawn(async move {
        for _ in 0..20 {
            // One statement that takes rows of many shards, as an expiry does.
            sqlx::query(
                "DELETE FROM pubsub_event_outbox WHERE delivery_id IN (
                     SELECT delivery_id FROM pubsub_event_outbox
                      WHERE lease_token IS NULL ORDER BY delivery_id DESC LIMIT 50
                        FOR UPDATE SKIP LOCKED)",
            )
            .execute(&expiring)
            .await
            .unwrap();
        }
    }));
    for task in tasks {
        task.await.unwrap();
    }
    assert_counters_match(&pool).await;

    let account = sources[3].pep_account.unwrap();
    let ids = publish_ids(64);
    let mut last = pool.begin().await.unwrap();
    enqueue_all(&mut last, &sources[3], &ids, None, 50)
        .await
        .unwrap();
    last.commit().await.unwrap();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(account)
        .execute(&pool)
        .await
        .unwrap();
    assert_counters_match(&pool).await;
    let held: i64 = sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM pubsub_event_outbox_publisher_capacity
          WHERE publisher='pep:'||$1::UUID AND queued_rows>0",
    )
    .bind(account)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(held, 0);
    empty_outbox(&pool).await;
}

/// The lock of a batch holds the shard of every id, and only those.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_outbox_shards_lock_holds_the_shards_of_a_batch() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut holder = pool.begin().await.unwrap();
    for invalid in [None, Some(vec![]), Some(vec![Some(Uuid::new_v4()), None])] {
        let locked: Option<bool> =
            sqlx::query_scalar("SELECT northstar_pubsub_outbox_shards_lock($1::UUID[])")
                .bind(invalid)
                .fetch_one(&mut *holder)
                .await
                .unwrap();
        assert_eq!(locked, None);
    }
    let batch = [Delivery::direct(41), Delivery::direct(40)];
    let locked: Option<bool> = sqlx::query_scalar("SELECT northstar_pubsub_outbox_shards_lock($1)")
        .bind(batch.each_ref().map(|delivery| delivery.delivery_id))
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    assert_eq!(locked, Some(true));
    for (shard, waits) in [(40, true), (41, true), (42, false)] {
        let mut other = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '300ms'")
            .execute(&mut *other)
            .await
            .unwrap();
        let result = enqueue(&mut other, &Delivery::direct(shard)).await;
        match result {
            Err(error) if waits => {
                assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
            }
            result => {
                assert!(!waits, "shard {shard} was not locked");
                assert_eq!(result.unwrap(), (Some(true), Some(1)));
            }
        }
        other.rollback().await.unwrap();
    }
    holder.rollback().await.unwrap();
}
