//! Migration 0228 moves every runtime write and row lock on the MIX delivery
//! queue (events, recipient sequences, the capacity ledger, dead letters and
//! remote-node hand-off fences) behind capability functions. Runtime keeps
//! only SELECT on those tables, so these tests call the routines directly with
//! the arguments a compromised runtime could choose, and pin the invariants
//! the routines now own. Single-transaction tests roll back.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const ROW_LIMIT: i64 = 100_000;

async fn isolated_pool() -> PgPool {
    crate::support::operation_mutation_pool().await
}

async fn flag(connection: &mut PgConnection, sql: &'static str) -> Option<bool> {
    sqlx::query_scalar(sql)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn count(connection: &mut PgConnection, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn sender(connection: &mut PgConnection, sql: &'static str, event: Uuid) -> String {
    sqlx::query_scalar(sql)
        .bind(event)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

/// Queue one leased recipient through the capabilities and return
/// `(event, delivery, lease token)`.
async fn leased_delivery(connection: &mut PgConnection, recipient: &str) -> (Uuid, Uuid, Uuid) {
    let event = Uuid::new_v4();
    let created: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_mix_delivery_event_insert($1,$2,'queue@mix.example.test',
                '<message xmlns=''jabber:client'' type=''groupchat''/>',NULL,FALSE,FALSE,
                'sender@remote.test')",
    )
    .bind(event)
    .bind(Uuid::new_v4())
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(created, Some(true));
    let sequence: i64 = sqlx::query_scalar(
        "SELECT delivery_sequence FROM northstar_mix_delivery_sequences_allocate(ARRAY[$1])",
    )
    .bind(recipient)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    let delivery = Uuid::new_v4();
    let inserted: i64 = sqlx::query_scalar(
        "SELECT northstar_mix_delivery_recipients_insert(
             $1,ARRAY[$2]::uuid[],ARRAY[$3]::uuid[],ARRAY[$4]::text[],
             ARRAY[$5]::int8[],ARRAY[NULL]::uuid[],NULL)",
    )
    .bind(event)
    .bind(delivery)
    .bind(Uuid::new_v4())
    .bind(recipient)
    .bind(sequence)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(inserted, 1);
    // Charge the outbox as the producer does, so the release facts that the
    // recipient and the event leave behind balance the ledger.
    let charged: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_mix_delivery_capacity_reserve(
                    array_agg(bucket ORDER BY bucket),array_agg(row_delta ORDER BY bucket),
                    array_agg(byte_delta ORDER BY bucket))
           FROM (SELECT bucket,sum(row_delta)::int8 AS row_delta,sum(byte_delta)::int8 AS byte_delta
                   FROM (VALUES ((get_byte(uuid_send($1),0)%64)::int2,1::int8,octet_length($2)+128),
                                ((get_byte(uuid_send($3),0)%64)::int2,0::int8,
                                 (SELECT octet_length(stanza_template) FROM mix_delivery_events WHERE event_id=$3)))
                        AS delta(bucket,row_delta,byte_delta)
                  GROUP BY bucket) grouped",
    )
    .bind(delivery)
    .bind(recipient)
    .bind(event)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(charged, Some(true));
    // The fixture owner stands in for the claim worker's lease.
    let token = Uuid::new_v4();
    sqlx::query(
        "UPDATE mix_delivery_recipients
            SET lease_token=$2,lease_until=clock_timestamp()+interval '60 seconds'
          WHERE delivery_id=$1",
    )
    .bind(delivery)
    .bind(token)
    .execute(&mut *connection)
    .await
    .unwrap();
    (event, delivery, token)
}

/// Charge the capacity ledger up to exactly the row limit and return the
/// number of rows charged.
async fn fill_to_row_limit(connection: &mut PgConnection, bucket: i16) -> i64 {
    // A zero charge takes the admission fence and folds the release journal,
    // so the total read next cannot move until this transaction ends.
    let fenced: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_mix_delivery_capacity_reserve(ARRAY[$1]::int2[],ARRAY[0]::int8[],ARRAY[0]::int8[])",
    )
    .bind(bucket)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(fenced, Some(true));
    let queued: i64 =
        sqlx::query_scalar("SELECT COALESCE(sum(queued_rows),0)::int8 FROM mix_delivery_capacity")
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    let fill = ROW_LIMIT - queued;
    assert!(fill > 0, "the shared outbox is already full");
    let charged: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_mix_delivery_capacity_reserve(ARRAY[$1]::int2[],ARRAY[$2]::int8[],ARRAY[0]::int8[])",
    )
    .bind(bucket)
    .bind(fill)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(charged, Some(true));
    fill
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_delivery_queue_capabilities_refuse_malformed_input() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let connection = &mut *transaction;

    // Invalid input answers NULL or an empty set and writes nothing.
    for sql in [
        "SELECT northstar_mix_delivery_event_insert(NULL,gen_random_uuid(),'m@x.test','<m/>',NULL,FALSE,FALSE,NULL)",
        "SELECT northstar_mix_delivery_event_insert(gen_random_uuid(),gen_random_uuid(),'m','<m/>',NULL,FALSE,FALSE,NULL)",
        "SELECT northstar_mix_delivery_event_insert(gen_random_uuid(),gen_random_uuid(),'m@x.test','',NULL,FALSE,FALSE,NULL)",
        "SELECT northstar_mix_delivery_event_insert(gen_random_uuid(),gen_random_uuid(),'m@x.test','<m/>',NULL,TRUE,FALSE,NULL)",
        "SELECT northstar_mix_delivery_event_insert(gen_random_uuid(),gen_random_uuid(),'m@x.test','<m/>',gen_random_uuid(),FALSE,FALSE,NULL)",
        "SELECT northstar_mix_delivery_event_insert(gen_random_uuid(),gen_random_uuid(),'m@x.test','<m/>',NULL,FALSE,FALSE,'s@x.test/pc')",
        "SELECT northstar_mix_delivery_capacity_reserve(ARRAY[]::int2[],ARRAY[]::int8[],ARRAY[]::int8[])",
        "SELECT northstar_mix_delivery_capacity_reserve(ARRAY[64]::int2[],ARRAY[1]::int8[],ARRAY[1]::int8[])",
        "SELECT northstar_mix_delivery_capacity_reserve(ARRAY[3,3]::int2[],ARRAY[1,1]::int8[],ARRAY[1,1]::int8[])",
        "SELECT northstar_mix_delivery_capacity_reserve(ARRAY[3]::int2[],ARRAY[1,1]::int8[],ARRAY[1]::int8[])",
        "SELECT northstar_mix_delivery_capacity_reserve(ARRAY[3]::int2[],ARRAY[1]::int8[],ARRAY[-1]::int8[])",
        "SELECT northstar_mix_delivery_dead_letter_move(gen_random_uuid(),gen_random_uuid(),'','error')",
        "SELECT northstar_mix_delivery_dead_letter_move(gen_random_uuid(),gen_random_uuid(),'expired',NULL)",
        "SELECT northstar_mix_cluster_fence_consume(NULL,gen_random_uuid())",
        "SELECT northstar_mix_cluster_fence_remove_expired(NULL)",
        "SELECT northstar_mix_cluster_fence_create(gen_random_uuid(),gen_random_uuid(),'',gen_random_uuid(),60)",
        "SELECT northstar_mix_cluster_fence_create(gen_random_uuid(),gen_random_uuid(),E'node\\nb',gen_random_uuid(),60)",
        "SELECT northstar_mix_cluster_fence_create(gen_random_uuid(),gen_random_uuid(),'node-a',gen_random_uuid(),0)",
        "SELECT northstar_mix_cluster_fence_create(gen_random_uuid(),gen_random_uuid(),'node-a',gen_random_uuid(),301)",
        "SELECT northstar_mix_cluster_fence_release(gen_random_uuid(),gen_random_uuid(),NULL,gen_random_uuid())",
    ] {
        assert_eq!(flag(connection, sql).await, None, "{sql}");
    }
    let requeue: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_delivery_dead_letter_requeue(NULL)")
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(requeue, None);
    for sql in [
        "SELECT count(*) FROM northstar_mix_delivery_sequences_allocate(ARRAY[]::text[])",
        "SELECT count(*) FROM northstar_mix_delivery_sequences_allocate(ARRAY['a@x.test','a@x.test'])",
        "SELECT count(*) FROM northstar_mix_delivery_sequences_allocate(ARRAY['a@x.test',NULL])",
        "SELECT count(*) FROM northstar_mix_delivery_sequences_allocate(ARRAY['x'])",
        "SELECT count(*) FROM northstar_mix_delivery_sequences_allocate(array_fill('a@x.test'::text,ARRAY[5001]))",
        "SELECT count(*) FROM northstar_mix_delivery_events_prune(0)",
        "SELECT count(*) FROM northstar_mix_delivery_events_prune(4097)",
        "SELECT count(*) FROM northstar_mix_delivery_sequences_prune(1025)",
        "SELECT count(*) FROM northstar_mix_cluster_fence_lock(NULL)",
    ] {
        assert_eq!(count(connection, sql).await, 0, "{sql}");
    }

    // Preconditions that fail answer FALSE or an outcome, never a write.
    for sql in [
        "SELECT northstar_mix_delivery_dead_letter_move(gen_random_uuid(),gen_random_uuid(),'expired','error')",
        "SELECT northstar_mix_cluster_fence_consume(gen_random_uuid(),gen_random_uuid())",
        "SELECT northstar_mix_cluster_fence_remove_expired(gen_random_uuid())",
        "SELECT northstar_mix_cluster_fence_create(gen_random_uuid(),gen_random_uuid(),'node-a',gen_random_uuid(),60)",
        "SELECT northstar_mix_cluster_fence_release(gen_random_uuid(),gen_random_uuid(),'node-a',gen_random_uuid())",
    ] {
        assert_eq!(flag(connection, sql).await, Some(false), "{sql}");
    }
    let missing: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_delivery_dead_letter_requeue(gen_random_uuid())")
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(missing.as_deref(), Some("missing"));

    // Prune refuses to run outside READ COMMITTED, where its recheck would
    // reuse the first statement's snapshot.
    transaction.rollback().await.unwrap();
    let mut repeatable = pool.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *repeatable)
        .await
        .unwrap();
    for sql in [
        "SELECT count(*) FROM northstar_mix_delivery_events_prune(10)",
        "SELECT count(*) FROM northstar_mix_delivery_sequences_prune(10)",
    ] {
        assert_eq!(count(&mut repeatable, sql).await, 0, "{sql}");
    }
    repeatable.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_delivery_events_sequences_and_dead_letters_follow_the_queue() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let connection = &mut *transaction;
    let recipient = format!("queue-{}@example.test", Uuid::new_v4().simple());

    // Sequences are issued per recipient and in canonical order.
    let other = format!("aaa-{}@example.test", Uuid::new_v4().simple());
    let issued: Vec<(String, i64)> = sqlx::query_as(
        "SELECT recipient_jid,delivery_sequence FROM northstar_mix_delivery_sequences_allocate(ARRAY[$1,$2])",
    )
    .bind(&recipient)
    .bind(&other)
    .fetch_all(&mut *connection)
    .await
    .unwrap();
    let mut expected = vec![(recipient.clone(), 1), (other.clone(), 1)];
    expected.sort();
    let mut issued_sorted = issued.clone();
    issued_sorted.sort();
    assert_eq!(issued_sorted, expected);

    let (event, delivery, token) = leased_delivery(connection, &recipient).await;
    let again: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_mix_delivery_event_insert($1,gen_random_uuid(),'queue@mix.example.test','<m/>',NULL,FALSE,FALSE,NULL)",
    )
    .bind(event)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(again, Some(false), "an event id is created once");

    // A dead letter needs the live lease and then removes the recipient.
    let moved = |token: Uuid| {
        sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_mix_delivery_dead_letter_move($1,$2,'expired','gone')",
        )
        .bind(delivery)
        .bind(token)
    };
    assert_eq!(
        moved(Uuid::new_v4())
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        moved(token).fetch_one(&mut *connection).await.unwrap(),
        Some(true)
    );
    let letter: Uuid = sqlx::query_scalar(
        "SELECT dead_letter_id FROM mix_delivery_dead_letters WHERE delivery_id=$1",
    )
    .bind(delivery)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(
        sender(
            connection,
            "SELECT sender_jid::text FROM mix_delivery_dead_letters WHERE event_id=$1",
            event
        )
        .await,
        "sender@remote.test"
    );
    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mix_delivery_recipients WHERE event_id=$1")
            .bind(event)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(live, 0);

    // A full outbox refuses the requeue before anything is written.
    sqlx::query("SAVEPOINT full_outbox")
        .execute(&mut *connection)
        .await
        .unwrap();
    fill_to_row_limit(connection, 5).await;
    let refused: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_delivery_dead_letter_requeue($1)")
            .bind(letter)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(refused.as_deref(), Some("capacity"));
    let state: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM mix_delivery_dead_letters WHERE dead_letter_id=$1),
                (SELECT count(*) FROM mix_delivery_recipients WHERE event_id=$2)",
    )
    .bind(letter)
    .bind(event)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(state, (1, 0), "a refused requeue wrote to the queue");
    sqlx::query("ROLLBACK TO SAVEPOINT full_outbox")
        .execute(&mut *connection)
        .await
        .unwrap();

    // The requeue lands at the recipient's queue tail and is consumed once.
    let requeued: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_delivery_dead_letter_requeue($1)")
            .bind(letter)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(requeued.as_deref(), Some("requeued"));
    assert_eq!(
        sender(
            connection,
            "SELECT sender_jid::text FROM mix_delivery_events WHERE event_id=$1",
            event
        )
        .await,
        "sender@remote.test"
    );
    let tail: i64 = sqlx::query_scalar(
        "SELECT delivery_sequence FROM mix_delivery_recipients WHERE event_id=$1 AND recipient_jid=$2",
    )
    .bind(event)
    .bind(&recipient)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(tail, 3, "the requeue takes the next sequence after 1 and 2");
    let gone: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_delivery_dead_letter_requeue($1)")
            .bind(letter)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(gone.as_deref(), Some("missing"));

    // A sequence with a queued recipient is kept by the collector.
    let pruned: Vec<String> =
        sqlx::query_scalar("SELECT northstar_mix_delivery_sequences_prune(1024)")
            .fetch_all(&mut *connection)
            .await
            .unwrap();
    assert!(!pruned.contains(&recipient));
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_cluster_fences_follow_the_recipient_lease() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let connection = &mut *transaction;
    let recipient = format!("fence-{}@example.test", Uuid::new_v4().simple());
    let (_event, delivery, token) = leased_delivery(connection, &recipient).await;
    let request = Uuid::new_v4();

    let create = |token: Uuid, request: Uuid| {
        sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_mix_cluster_fence_create($1,$2,'node-a',$3,60)",
        )
        .bind(delivery)
        .bind(token)
        .bind(request)
    };
    assert_eq!(
        create(Uuid::new_v4(), request)
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        create(token, request)
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        create(token, Uuid::new_v4())
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(false)
    );
    let locked: (Uuid, String, Uuid, bool) = sqlx::query_as(
        "SELECT lease_token,node_id,request_id,active FROM northstar_mix_cluster_fence_lock($1)",
    )
    .bind(delivery)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(locked, (token, "node-a".to_owned(), request, true));
    let remove_expired: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_cluster_fence_remove_expired($1)")
            .bind(delivery)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(
        remove_expired,
        Some(false),
        "a live fence was removed as expired"
    );

    // Release needs all four values; consume needs the recipient lease.
    let release = |node: &'static str, request: Uuid| {
        sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_mix_cluster_fence_release($1,$2,$3,$4)",
        )
        .bind(delivery)
        .bind(token)
        .bind(node)
        .bind(request)
    };
    assert_eq!(
        release("node-b", request)
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        release("node-a", Uuid::new_v4())
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        release("node-a", request)
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        create(token, request)
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(true)
    );
    let consume = |token: Uuid| {
        sqlx::query_scalar::<_, Option<bool>>("SELECT northstar_mix_cluster_fence_consume($1,$2)")
            .bind(delivery)
            .bind(token)
    };
    assert_eq!(
        consume(Uuid::new_v4())
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        consume(token).fetch_one(&mut *connection).await.unwrap(),
        Some(true)
    );
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mix_cluster_delivery_fences WHERE delivery_id=$1")
            .bind(delivery)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(left, 0);
    assert_eq!(
        consume(token).fetch_one(&mut *connection).await.unwrap(),
        Some(true),
        "no fence to consume"
    );

    // A fence that outlived its lifetime is removed; an expired lease
    // cannot create one.
    assert_eq!(
        create(token, request)
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(true)
    );
    sqlx::query("UPDATE mix_cluster_delivery_fences SET expires_at=clock_timestamp()-interval '1 second' WHERE delivery_id=$1")
        .bind(delivery)
        .execute(&mut *connection)
        .await
        .unwrap();
    let expired: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_cluster_fence_remove_expired($1)")
            .bind(delivery)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(expired, Some(true));
    sqlx::query("UPDATE mix_delivery_recipients SET lease_until=clock_timestamp()-interval '1 second' WHERE delivery_id=$1")
        .bind(delivery)
        .execute(&mut *connection)
        .await
        .unwrap();
    assert_eq!(
        create(token, request)
            .fetch_one(&mut *connection)
            .await
            .unwrap(),
        Some(false)
    );
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_delivery_capacity_reserve_counts_under_the_admission_fence() {
    let pool = isolated_pool().await;
    // The first producer holds the admission fence and charges the outbox
    // up to its row limit.
    let mut first = pool.begin().await.unwrap();
    let fill = fill_to_row_limit(&mut first, 7).await;
    let first_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *first)
        .await
        .unwrap();

    // A second producer's reservation waits on the same advisory fence
    // rather than counting a snapshot taken before the first one commits.
    let second_pool = pool.clone();
    let second = tokio::spawn(async move {
        let mut transaction = second_pool.begin().await.unwrap();
        let charged: Option<bool> = sqlx::query_scalar(
            "SELECT northstar_mix_delivery_capacity_reserve(ARRAY[8]::int2[],ARRAY[1]::int8[],ARRAY[0]::int8[])",
        )
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        transaction.rollback().await.unwrap();
        charged
    });
    let waiting = crate::support::blocked_backend(&pool, first_pid).await;
    let advisory: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND NOT granted)",
    )
    .bind(waiting)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        advisory,
        "the capacity check did not wait on the admission fence"
    );
    first.commit().await.unwrap();
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), second)
        .await
        .unwrap()
        .unwrap();

    // Undo the fixture charge before asserting, so a failure leaves the
    // shared outbox usable.
    sqlx::query("UPDATE mix_delivery_capacity SET queued_rows=queued_rows-$1 WHERE bucket=7")
        .bind(fill)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        Some(false),
        "the waiting reservation missed the committed charge"
    );
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_cluster_fence_consume_waits_for_the_fence_row_lock() {
    let pool = isolated_pool().await;
    let recipient = format!("fence-wait-{}@example.test", Uuid::new_v4().simple());
    let mut setup = pool.begin().await.unwrap();
    let (event, delivery, token) = leased_delivery(&mut setup, &recipient).await;
    let created: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_mix_cluster_fence_create($1,$2,'node-a',gen_random_uuid(),60)",
    )
    .bind(delivery)
    .bind(token)
    .fetch_one(&mut *setup)
    .await
    .unwrap();
    assert_eq!(created, Some(true));
    setup.commit().await.unwrap();

    let result: anyhow::Result<()> = async {
        // A transfer holds the fence row; the local consume must wait for it.
        let mut transfer = pool.begin().await?;
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM northstar_mix_cluster_fence_lock($1)")
                .bind(delivery)
                .fetch_one(&mut *transfer)
                .await?;
        anyhow::ensure!(rows == 1);
        let transfer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *transfer)
            .await?;
        let consumer_pool = pool.clone();
        let consumer = tokio::spawn(async move {
            sqlx::query_scalar::<_, Option<bool>>(
                "SELECT northstar_mix_cluster_fence_consume($1,$2)",
            )
            .bind(delivery)
            .bind(token)
            .fetch_one(&consumer_pool)
            .await
        });
        crate::support::blocked_backend(&pool, transfer_pid).await;
        transfer.commit().await?;
        let consumed =
            tokio::time::timeout(std::time::Duration::from_secs(5), consumer).await???;
        anyhow::ensure!(consumed == Some(true));
        Ok(())
    }
    .await;

    // Remove the fixture rows through the lease the test holds.
    let removed: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT event_id,recipient_jid FROM northstar_mix_delivery_remove($1,$2)")
            .bind(delivery)
            .bind(token)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(removed, vec![(event, recipient)]);
    result.unwrap();
    pool.close().await;
}
