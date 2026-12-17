//! Migration 0225 moves every runtime write and row lock on the PubSub event
//! outbox, its ordering streams, its capacity counters and its dead letters
//! behind capability functions. Runtime keeps only SELECT on those tables, so
//! these tests call the routines directly with the arguments a compromised
//! runtime could choose, and pin the invariants the routines now own: a
//! delivery's structured identity is checked before anything is written, the
//! database derives the capacity shard and counts the shard and domain under
//! the same row locks the capacity trigger takes, a claim skips locked rows
//! and the database draws its lease token, and every later write matches
//! that token without bringing a lapsed lease back.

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
             CASE WHEN $13::UUID IS NULL THEN NULL ELSE 'causal-audience' END)",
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
