//! Migration 0230 moves every runtime write and row lock on the hosted MIX
//! business-intent replay journal, the federated MIX IQ result journal and the
//! MIX source retraction facts behind capability functions. Runtime keeps only
//! SELECT on those tables, so these tests call the routines directly with the
//! arguments a compromised runtime could choose, and pin the invariants the
//! routines now own. Single-transaction tests roll back.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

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

/// A hosted channel row, inserted by the fixture owner.
async fn channel(connection: &mut PgConnection) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO mix_channels(id,service_domain,localpart,creator_jid)
         VALUES($1,'mix.example.test',$2,'owner@example.test')",
    )
    .bind(id)
    .bind(format!("replay-{}", id.simple()))
    .execute(&mut *connection)
    .await
    .unwrap();
    id
}

type Admission = (bool, Uuid, String, Vec<u8>, Option<Uuid>);

async fn admit(
    connection: &mut PgConnection,
    channel: Uuid,
    client: &str,
    key: &str,
    mac: u8,
    authoritative: Uuid,
) -> Option<Admission> {
    sqlx::query_as(
        "SELECT admitted,authoritative_id,semantic_key_id,semantic_mac,target_id
           FROM northstar_mix_business_intent_admit($1,'actor@example.test','message',$2,$3,$4,$5,NULL)",
    )
    .bind(channel)
    .bind(client)
    .bind(key)
    .bind(vec![mac; 32])
    .bind(authoritative)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_replay_capabilities_refuse_malformed_input() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let channel = channel(&mut transaction).await;
    for (actor, operation, client, key, mac, target) in [
        (
            "Actor@example.test",
            "message",
            "c",
            "AAAAAAAAAAAAAAAA",
            32,
            false,
        ),
        (
            "actor@example.test/res",
            "message",
            "c",
            "AAAAAAAAAAAAAAAA",
            32,
            false,
        ),
        (
            "example.test",
            "message",
            "c",
            "AAAAAAAAAAAAAAAA",
            32,
            false,
        ),
        (
            "actor@example.test",
            "moderation",
            "c",
            "AAAAAAAAAAAAAAAA",
            32,
            false,
        ),
        (
            "actor@example.test",
            "message",
            "",
            "AAAAAAAAAAAAAAAA",
            32,
            false,
        ),
        ("actor@example.test", "message", "c", "AAAAAAAA", 32, false),
        (
            "actor@example.test",
            "message",
            "c",
            "AAAAAAAAAAAAAAA!",
            32,
            false,
        ),
        (
            "actor@example.test",
            "message",
            "c",
            "AAAAAAAAAAAAAAAA",
            31,
            false,
        ),
        (
            "actor@example.test",
            "message",
            "c",
            "AAAAAAAAAAAAAAAA",
            32,
            true,
        ),
        (
            "actor@example.test",
            "retraction",
            "c",
            "AAAAAAAAAAAAAAAA",
            32,
            false,
        ),
    ] {
        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM northstar_mix_business_intent_admit($1,$2,$3,$4,$5,$6,gen_random_uuid(),
                    CASE WHEN $7 THEN gen_random_uuid() END)",
        )
        .bind(channel)
        .bind(actor)
        .bind(operation)
        .bind(client)
        .bind(key)
        .bind(vec![7_u8; mac])
        .bind(target)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        assert_eq!(
            rows, 0,
            "admitted {actor} {operation} {client:?} {key} {mac} {target}"
        );
    }
    // An unknown channel is an authority failure, not a foreign-key error.
    assert!(admit(
        &mut transaction,
        Uuid::new_v4(),
        "c",
        "AAAAAAAAAAAAAAAA",
        1,
        Uuid::new_v4()
    )
    .await
    .is_none());
    assert_eq!(
        count(
            &mut transaction,
            "SELECT count(*) FROM northstar_mix_business_intent_lock(gen_random_uuid(),'actor@example.test','moderation','c')"
        )
        .await,
        0
    );
    for sql in [
        "SELECT northstar_mix_business_intents_prune(0)",
        "SELECT northstar_mix_business_intents_prune(2049)",
        "SELECT northstar_mix_federated_iq_results_prune(NULL)",
        "SELECT northstar_mix_federated_iq_results_prune(2049)",
    ] {
        let removed: Option<i64> = sqlx::query_scalar(sql)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(removed, None, "{sql}");
    }
    for sql in [
        "SELECT northstar_mix_federated_iq_result_insert('Remote.example.test','a@remote.example.test','iq',decode(repeat('00',32),'hex'),'<iq/>')",
        "SELECT northstar_mix_federated_iq_result_insert('remote.example.test','remote.example.test','iq',decode(repeat('00',32),'hex'),'<iq/>')",
        "SELECT northstar_mix_federated_iq_result_insert('remote.example.test','a@remote.example.test','',decode(repeat('00',32),'hex'),'<iq/>')",
        "SELECT northstar_mix_federated_iq_result_insert('remote.example.test','a@remote.example.test','iq',decode('00','hex'),'<iq/>')",
        "SELECT northstar_mix_federated_iq_result_insert('remote.example.test','a@remote.example.test','iq',decode(repeat('00',32),'hex'),'')",
        "SELECT northstar_mix_source_retraction_record('channel@mix.example.test','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000001','p')",
        "SELECT northstar_mix_source_retraction_record('mix.example.test','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002','p')",
        "SELECT northstar_mix_source_retraction_record('channel@mix.example.test','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002','p#1')",
        "SELECT northstar_mix_source_retraction_record('channel@mix.example.test','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002','')",
    ] {
        assert_eq!(flag(&mut transaction, sql).await, None, "{sql}");
    }
    assert_eq!(
        count(
            &mut transaction,
            "SELECT count(*) FROM northstar_mix_federated_iq_result_lock('remote.example.test','a@remote.example.test','')"
        )
        .await,
        0
    );
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_business_intents_replay_the_first_commitment() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let channel = channel(&mut transaction).await;
    let first = Uuid::new_v4();
    let admitted = admit(
        &mut transaction,
        channel,
        "c1",
        "AAAAAAAAAAAAAAAA",
        1,
        first,
    )
    .await
    .unwrap();
    assert_eq!(
        admitted,
        (true, first, "AAAAAAAAAAAAAAAA".into(), vec![1; 32], None)
    );
    // A retry with other evidence returns the original commitment unchanged.
    let retried = admit(
        &mut transaction,
        channel,
        "c1",
        "BBBBBBBBBBBBBBBB",
        2,
        Uuid::new_v4(),
    )
    .await
    .unwrap();
    assert_eq!(
        retried,
        (false, first, "AAAAAAAAAAAAAAAA".into(), vec![1; 32], None)
    );
    let locked: (Uuid, String) = sqlx::query_as(
        "SELECT authoritative_id,semantic_key_id
           FROM northstar_mix_business_intent_lock($1,'actor@example.test','message','c1')",
    )
    .bind(channel)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(locked, (first, "AAAAAAAAAAAAAAAA".into()));

    // An expired commitment no longer replays: the lock misses it and the
    // next admission replaces it. Replay identity is immutable, so the
    // fixture owner plants an already expired commitment for another client.
    sqlx::query(
        "INSERT INTO mix_business_intents(channel_id,actor_jid,client_id,operation,
                semantic_key_id,semantic_mac,authoritative_id,created_at,expires_at)
         VALUES($1,'actor@example.test','c2','message','DDDDDDDDDDDDDDDD',
                decode(repeat('04',32),'hex'),$2,
                clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour')",
    )
    .bind(channel)
    .bind(Uuid::new_v4())
    .execute(&mut *transaction)
    .await
    .unwrap();
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM northstar_mix_business_intent_lock($1,'actor@example.test','message','c2')",
    )
    .bind(channel)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(rows, 0, "an expired commitment was locked for replay");
    let second = Uuid::new_v4();
    let replaced = admit(
        &mut transaction,
        channel,
        "c2",
        "CCCCCCCCCCCCCCCC",
        3,
        second,
    )
    .await
    .unwrap();
    assert_eq!(
        replaced,
        (true, second, "CCCCCCCCCCCCCCCC".into(), vec![3; 32], None)
    );
    let removed: Option<i64> =
        sqlx::query_scalar("SELECT northstar_mix_business_intents_prune(2048)")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert!(removed.is_some_and(|removed| removed >= 0));
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_business_intent_admission_waits_for_the_uncommitted_commitment() {
    let pool = isolated_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let channel = channel(&mut setup).await;
    setup.commit().await.unwrap();

    let result: anyhow::Result<()> = async {
        let first = Uuid::new_v4();
        let mut holder = pool.begin().await?;
        let admitted = admit(&mut holder, channel, "race", "AAAAAAAAAAAAAAAA", 1, first).await;
        anyhow::ensure!(admitted.as_ref().is_some_and(|row| row.0));
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *holder)
            .await?;
        let racer_pool = pool.clone();
        let racer = tokio::spawn(async move {
            let mut connection = racer_pool.acquire().await.unwrap();
            admit(
                &mut connection,
                channel,
                "race",
                "BBBBBBBBBBBBBBBB",
                2,
                Uuid::new_v4(),
            )
            .await
        });
        crate::support::blocked_backend(&pool, holder_pid).await;
        holder.commit().await?;
        let raced = tokio::time::timeout(std::time::Duration::from_secs(5), racer).await??;
        anyhow::ensure!(
            raced == Some((false, first, "AAAAAAAAAAAAAAAA".into(), vec![1; 32], None)),
            "the racing admission did not replay the committed commitment: {raced:?}"
        );
        Ok(())
    }
    .await;

    sqlx::query("DELETE FROM mix_channels WHERE id=$1")
        .bind(channel)
        .execute(&pool)
        .await
        .unwrap();
    result.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_federated_iq_results_replay_under_the_key_lock() {
    let pool = isolated_pool().await;
    let request = format!("iq-{}", Uuid::new_v4().simple());
    let mut transaction = pool.begin().await.unwrap();
    let miss: (bool, Option<Vec<u8>>, Option<String>) = sqlx::query_as(
        "SELECT found,request_digest,response
           FROM northstar_mix_federated_iq_result_lock('remote.example.test','a@remote.example.test',$1)",
    )
    .bind(&request)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(miss, (false, None, None));
    for expected in [Some(true), Some(false)] {
        let inserted: Option<bool> = sqlx::query_scalar(
            "SELECT northstar_mix_federated_iq_result_insert(
                 'remote.example.test','a@remote.example.test',$1,decode(repeat('ab',32),'hex'),'<iq type=''result''/>')",
        )
        .bind(&request)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        assert_eq!(inserted, expected);
    }
    let hit: (bool, Option<Vec<u8>>, Option<String>) = sqlx::query_as(
        "SELECT found,request_digest,response
           FROM northstar_mix_federated_iq_result_lock('remote.example.test','a@remote.example.test',$1)",
    )
    .bind(&request)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(
        hit,
        (
            true,
            Some(vec![0xab; 32]),
            Some("<iq type='result'/>".into())
        )
    );
    // An expired result is removed when its key is taken.
    sqlx::query(
        "UPDATE mix_federated_iq_results SET created_at=clock_timestamp()-interval '8 days',
                expires_at=clock_timestamp()-interval '1 day'
          WHERE request_id=$1",
    )
    .bind(&request)
    .execute(&mut *transaction)
    .await
    .unwrap();
    let after: bool = sqlx::query_scalar(
        "SELECT found FROM northstar_mix_federated_iq_result_lock('remote.example.test','a@remote.example.test',$1)",
    )
    .bind(&request)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert!(!after, "an expired federated result was replayed");
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mix_federated_iq_results WHERE request_id=$1")
            .bind(&request)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(left, 0);
    let removed: Option<i64> =
        sqlx::query_scalar("SELECT northstar_mix_federated_iq_results_prune(2048)")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert!(removed.is_some_and(|removed| removed >= 0));
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_federated_iq_result_insert_waits_for_the_key_lock() {
    let pool = isolated_pool().await;
    let request = format!("iq-wait-{}", Uuid::new_v4().simple());
    let result: anyhow::Result<()> = async {
        // The mutation transaction holds the key lock from its replay lookup
        // until it journals its result.
        let mut mutation = pool.begin().await?;
        let found: bool = sqlx::query_scalar(
            "SELECT found FROM northstar_mix_federated_iq_result_lock('remote.example.test','a@remote.example.test',$1)",
        )
        .bind(&request)
        .fetch_one(&mut *mutation)
        .await?;
        anyhow::ensure!(!found);
        let mutation_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *mutation)
            .await?;
        // A caller that skips the lookup still serializes on the same key.
        let racer_pool = pool.clone();
        let racer_request = request.clone();
        let racer = tokio::spawn(async move {
            sqlx::query_scalar::<_, Option<bool>>(
                "SELECT northstar_mix_federated_iq_result_insert(
                     'remote.example.test','a@remote.example.test',$1,decode(repeat('cd',32),'hex'),'<iq type=''error''/>')",
            )
            .bind(racer_request)
            .fetch_one(&racer_pool)
            .await
        });
        let waiting = crate::support::blocked_backend(&pool, mutation_pid).await;
        let advisory: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND NOT granted)",
        )
        .bind(waiting)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(advisory, "the result insert did not wait on the key lock");
        let inserted: Option<bool> = sqlx::query_scalar(
            "SELECT northstar_mix_federated_iq_result_insert(
                 'remote.example.test','a@remote.example.test',$1,decode(repeat('ab',32),'hex'),'<iq type=''result''/>')",
        )
        .bind(&request)
        .fetch_one(&mut *mutation)
        .await?;
        anyhow::ensure!(inserted == Some(true));
        mutation.commit().await?;
        let raced = tokio::time::timeout(std::time::Duration::from_secs(5), racer).await???;
        anyhow::ensure!(raced == Some(false), "the waiting insert replaced the journaled result");
        let digest: Vec<u8> =
            sqlx::query_scalar("SELECT request_digest FROM mix_federated_iq_results WHERE request_id=$1")
                .bind(&request)
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(digest == vec![0xab; 32]);
        Ok(())
    }
    .await;

    sqlx::query("DELETE FROM mix_federated_iq_results WHERE request_id=$1")
        .bind(&request)
        .execute(&pool)
        .await
        .unwrap();
    result.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_source_retraction_record_requires_both_exclusive_source_locks() {
    let pool = isolated_pool().await;
    let source = format!("retract-{}@mix.example.test", Uuid::new_v4().simple());
    let target = Uuid::new_v4();
    let action = Uuid::new_v4();
    let later = Uuid::new_v4();
    let mut transaction = pool.begin().await.unwrap();
    let record = |action: Uuid, participant: &'static str| {
        sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_mix_source_retraction_record($1,$2,$3,$4)",
        )
        .bind(source.clone())
        .bind(target)
        .bind(action)
        .bind(participant)
    };
    let lock = |id: Uuid, exclusive: bool| {
        sqlx::query(if exclusive {
            "SELECT pg_advisory_xact_lock(('mix_source_retractions'::regclass)::oid::int4,hashtext($1||':'||$2::text))"
        } else {
            "SELECT pg_advisory_xact_lock_shared(('mix_source_retractions'::regclass)::oid::int4,hashtext($1||':'||$2::text))"
        })
        .bind(source.clone())
        .bind(id)
    };
    // Without the locks, or with only shared or one of the two, nothing is recorded.
    assert_eq!(
        record(action, "p1")
            .fetch_one(&mut *transaction)
            .await
            .unwrap(),
        Some(false)
    );
    lock(target, false)
        .execute(&mut *transaction)
        .await
        .unwrap();
    lock(action, false)
        .execute(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(
        record(action, "p1")
            .fetch_one(&mut *transaction)
            .await
            .unwrap(),
        Some(false)
    );
    lock(target, true).execute(&mut *transaction).await.unwrap();
    assert_eq!(
        record(action, "p1")
            .fetch_one(&mut *transaction)
            .await
            .unwrap(),
        Some(false)
    );
    let none: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mix_source_retractions WHERE source_by=$1")
            .bind(&source)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(none, 0);

    lock(action, true).execute(&mut *transaction).await.unwrap();
    assert_eq!(
        record(action, "p1")
            .fetch_one(&mut *transaction)
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        record(action, "p1")
            .fetch_one(&mut *transaction)
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        record(action, "p2")
            .fetch_one(&mut *transaction)
            .await
            .unwrap(),
        Some(false)
    );
    lock(later, true).execute(&mut *transaction).await.unwrap();
    assert_eq!(
        record(later, "p2")
            .fetch_one(&mut *transaction)
            .await
            .unwrap(),
        Some(true)
    );
    let primary: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT action_stanza_id,first_for_target FROM mix_source_retractions
          WHERE source_by=$1 ORDER BY first_for_target DESC",
    )
    .bind(&source)
    .fetch_all(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(primary, vec![(action, true), (later, false)]);
    transaction.rollback().await.unwrap();
    pool.close().await;
}
