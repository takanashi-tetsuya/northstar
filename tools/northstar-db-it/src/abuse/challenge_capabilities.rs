//! Migration 0218 moves every runtime write and lock on `abuse_actor_states`,
//! `abuse_pow_challenges` and `abuse_challenge_issue_windows` behind
//! capability functions. Runtime keeps only SELECT on the tables, so these
//! tests call the routines directly with the arguments a compromised runtime
//! could choose, and pin the invariants the routines now own: the actor
//! gate, the busy outcome, the capacity lock and the bounded inputs.

use sqlx::{PgConnection, Row};
use uuid::Uuid;

const ABUSE_STATE_ADVISORY_HASH_SEED: i64 = 5_841_153_820_082_015_233;

fn key(label: &str) -> String {
    format!("db-it:{label}:{}", Uuid::new_v4().simple())
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned())
}

async fn lock_states(connection: &mut PgConnection, keys: &[String]) -> Result<usize, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT state_key FROM northstar_abuse_actor_states_lock($1, clock_timestamp())",
    )
    .bind(keys)
    .fetch_all(&mut *connection)
    .await?;
    Ok(rows.len())
}

async fn stored_rows(connection: &mut PgConnection, keys: &[String]) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM abuse_actor_states WHERE state_key=ANY($1)")
        .bind(keys)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn persist(
    connection: &mut PgConnection,
    keys: &[String],
    event_counts: &[i32],
    penalties: &[i32],
    sequences: &[i64],
) -> Option<bool> {
    let events = event_counts
        .iter()
        .map(|count| *count as usize)
        .sum::<usize>();
    sqlx::query_scalar(
        "SELECT northstar_abuse_actor_states_persist(
             $1,
             ARRAY(SELECT clock_timestamp() - make_interval(secs => position)
                     FROM generate_series(1, $2) position)::timestamptz[],
             $3, $4,
             ARRAY(SELECT clock_timestamp() FROM unnest($1::text[])),
             ARRAY(SELECT clock_timestamp() FROM unnest($1::text[])),
             $5)",
    )
    .bind(keys)
    .bind(i32::try_from(events).unwrap())
    .bind(event_counts)
    .bind(penalties)
    .bind(sequences)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn reserve(
    connection: &mut PgConnection,
    issue_keys: &[String],
    issue_limit: i32,
    capacity_keys: &[String],
    capacity_limit: i32,
) -> Result<Option<i64>, sqlx::Error> {
    let capacity_sizes: Vec<i32> = if capacity_keys.is_empty() {
        Vec::new()
    } else {
        vec![i32::try_from(capacity_keys.len()).unwrap()]
    };
    let capacity_limits: Vec<i32> = if capacity_keys.is_empty() {
        Vec::new()
    } else {
        vec![capacity_limit]
    };
    sqlx::query_scalar(
        "SELECT northstar_abuse_challenge_issue_reserve(clock_timestamp(),60,$1,$2,$3,$4,$5,$6)",
    )
    .bind(issue_keys)
    .bind(vec![i32::try_from(issue_keys.len()).unwrap()])
    .bind(vec![issue_limit])
    .bind(capacity_keys)
    .bind(capacity_sizes)
    .bind(capacity_limits)
    .fetch_one(&mut *connection)
    .await
}

async fn insert_challenge(
    connection: &mut PgConnection,
    id: Uuid,
    key_id: &str,
    capacity_keys: &[String],
) -> Result<Option<bool>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT northstar_abuse_pow_challenge_insert(
             $1,'message',decode(repeat('ab',32),'hex'),$2,'db-it-prefix',4,
             now(),now()+INTERVAL '2 minutes',
             '{}'::jsonb,'{\"work_factor\":4}'::jsonb,$3,1::int2,NULL,NULL,NULL,
             'AAAAAAAAAAAAAAAAAAAAAA',now())",
    )
    .bind(id)
    .bind(key_id)
    .bind(capacity_keys)
    .fetch_one(&mut *connection)
    .await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_actor_states_are_written_only_under_their_gate_and_never_wound_back() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let first = key("first");
    let second = key("second");
    let keys = vec![first.clone(), second.clone()];

    // An actor without a row is an empty state. Neither the lock nor a
    // persist without a charge, whose sequence is still zero, stores one.
    let empty: Vec<(String, i64, i32, i64)> = sqlx::query_as(
        "SELECT state_key,cardinality(event_times)::int8,penalty_level,sequence
           FROM northstar_abuse_actor_states_lock($1, clock_timestamp())",
    )
    .bind(&keys)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    let mut expected = keys
        .iter()
        .map(|key| (key.clone(), 0, 0, 0))
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(empty, expected);
    assert_eq!(
        persist(tx, &keys, &[0, 0], &[0, 0], &[0, 0]).await,
        Some(true)
    );
    assert_eq!(stored_rows(tx, &keys).await, 0);

    // Events are sliced per key from the flat array, including an empty one.
    assert_eq!(
        persist(tx, &keys, &[2, 0], &[3, 0], &[5, 1]).await,
        Some(true)
    );
    let rows = sqlx::query(
        "SELECT state_key,cardinality(event_times) AS events,penalty_level,sequence
           FROM abuse_actor_states WHERE state_key=ANY($1)",
    )
    .bind(&keys)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    for row in rows {
        let state_key: String = row.get("state_key");
        let (events, penalty, sequence) = if state_key == first {
            (2, 3, 5)
        } else {
            (0, 0, 1)
        };
        assert_eq!(row.get::<Option<i32>, _>("events").unwrap_or(0), events);
        assert_eq!(row.get::<i32, _>("penalty_level"), penalty);
        assert_eq!(row.get::<i64, _>("sequence"), sequence);
    }

    // A smaller sequence, a key this transaction never gated, or bounds a
    // compromised runtime could choose are refused without a write.
    assert_eq!(persist(tx, &keys[..1], &[0], &[0], &[4]).await, Some(false));
    assert_eq!(
        persist(tx, &[key("ungated")], &[0], &[0], &[1]).await,
        Some(false)
    );
    assert_eq!(persist(tx, &keys[..1], &[0], &[11], &[6]).await, None);
    assert_eq!(persist(tx, &keys[..1], &[4097], &[0], &[6]).await, None);
    assert_eq!(
        persist(
            tx,
            &[first.clone(), first.clone()],
            &[0, 0],
            &[0, 0],
            &[6, 6]
        )
        .await,
        None
    );
    let mismatched: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_abuse_actor_states_persist($1,ARRAY[clock_timestamp()],ARRAY[2],ARRAY[0],
                ARRAY[clock_timestamp()],ARRAY[clock_timestamp()],ARRAY[6]::int8[])",
    )
    .bind(&keys[..1])
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(mismatched, None);
    let future: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_abuse_actor_states_persist($1,ARRAY[clock_timestamp()+INTERVAL '1 hour'],
                ARRAY[1],ARRAY[0],ARRAY[clock_timestamp()],ARRAY[clock_timestamp()],ARRAY[6]::int8[])",
    )
    .bind(&keys[..1])
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(future, None);
    let sequence: i64 =
        sqlx::query_scalar("SELECT sequence FROM abuse_actor_states WHERE state_key=$1")
            .bind(&first)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(sequence, 5);

    // Invalid lock input is an empty set and takes no lock or row.
    assert_eq!(lock_states(tx, &[String::new()]).await.unwrap(), 0);
    assert_eq!(lock_states(tx, &[]).await.unwrap(), 0);
    let stale_now: Vec<String> = sqlx::query_scalar(
        "SELECT state_key FROM northstar_abuse_actor_states_lock($1, clock_timestamp()-INTERVAL '2 hours')",
    )
    .bind(vec![key("stale")])
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(stale_now.is_empty());
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_actor_state_contention_is_a_retryable_busy_outcome_not_a_wait() {
    let pool = crate::support::operation_mutation_pool().await;
    let state = key("busy");

    // Another transaction holds the actor's advisory gate.
    let mut holder = pool.begin().await.unwrap();
    assert_eq!(
        lock_states(&mut holder, std::slice::from_ref(&state))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        persist(&mut holder, std::slice::from_ref(&state), &[1], &[0], &[1]).await,
        Some(true)
    );
    let mut contender = pool.begin().await.unwrap();
    let started = std::time::Instant::now();
    let error = lock_states(&mut contender, std::slice::from_ref(&state))
        .await
        .expect_err("a held actor gate must be busy");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    contender.rollback().await.unwrap();
    holder.commit().await.unwrap();

    // A row lock held without the gate (any other writer) is busy too:
    // the capability locks rows with NOWAIT.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM abuse_actor_states WHERE state_key=$1 FOR UPDATE")
        .bind(&state)
        .execute(&mut *holder)
        .await
        .unwrap();
    let mut contender = pool.begin().await.unwrap();
    let error = lock_states(&mut contender, std::slice::from_ref(&state))
        .await
        .expect_err("a locked actor row must be busy");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    contender.rollback().await.unwrap();
    holder.rollback().await.unwrap();

    // The gate is what persist checks. It alone keeps two first charges of
    // one actor apart: while one transaction holds it without a stored row,
    // another can neither read the empty state nor store its own.
    let mut writer = pool.begin().await.unwrap();
    let gated = [key("gated-without-row")];
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, $2))")
        .bind(&gated[0])
        .bind(ABUSE_STATE_ADVISORY_HASH_SEED)
        .execute(&mut *writer)
        .await
        .unwrap();
    let mut contender = pool.begin().await.unwrap();
    assert_eq!(
        persist(&mut contender, &gated, &[0], &[0], &[1]).await,
        Some(false)
    );
    let error = lock_states(&mut contender, &gated).await.unwrap_err();
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    contender.rollback().await.unwrap();
    assert_eq!(
        persist(&mut writer, &gated, &[1], &[0], &[1]).await,
        Some(true)
    );
    assert_eq!(stored_rows(&mut writer, &gated).await, 1);
    writer.rollback().await.unwrap();

    // After the holder ended, the same key locks at once.
    let mut later = pool.begin().await.unwrap();
    assert_eq!(
        lock_states(&mut later, std::slice::from_ref(&state))
            .await
            .unwrap(),
        1
    );
    later.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_actor_state_removed_by_cleanup_starts_empty_again() {
    let pool = crate::support::operation_mutation_pool().await;
    let state = key("relock");
    let mut setup = pool.begin().await.unwrap();
    assert_eq!(
        lock_states(&mut setup, std::slice::from_ref(&state))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        persist(&mut setup, std::slice::from_ref(&state), &[0], &[2], &[7]).await,
        Some(true)
    );
    setup.commit().await.unwrap();

    // The bounded cleanup deletes the row without the gate; the next lock
    // returns an empty state instead of leaving the caller without one.
    sqlx::query(
        "UPDATE abuse_actor_states SET last_activity=clock_timestamp()-INTERVAL '30 days',
                blocked_until=clock_timestamp()-INTERVAL '30 days' WHERE state_key=$1",
    )
    .bind(&state)
    .execute(&pool)
    .await
    .unwrap();
    let deleted: Option<i64> =
        sqlx::query_scalar("SELECT northstar_abuse_actor_states_delete_stale(86400)")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(deleted.unwrap() >= 1);
    let mut relock = pool.begin().await.unwrap();
    let (penalty, sequence): (i32, i64) = sqlx::query_as(
        "SELECT penalty_level,sequence FROM northstar_abuse_actor_states_lock($1, clock_timestamp())",
    )
    .bind(std::slice::from_ref(&state))
    .fetch_one(&mut *relock)
    .await
    .unwrap();
    assert_eq!((penalty, sequence), (0, 0));
    relock.rollback().await.unwrap();

    for invalid in [0_i64, 64_699_430_401] {
        let refused: Option<i64> =
            sqlx::query_scalar("SELECT northstar_abuse_actor_states_delete_stale($1)")
                .bind(invalid)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(refused, None);
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_challenge_issue_limits_are_checked_under_the_capacity_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    let issue = key("issue");
    let capacity = key("capacity");

    // Issue windows: the second issue past a limit of one is refused with a
    // retry time and leaves the window as the first issue wrote it.
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    assert_eq!(
        reserve(tx, std::slice::from_ref(&issue), 1, &[], 0)
            .await
            .unwrap(),
        Some(0)
    );
    let retry = reserve(tx, std::slice::from_ref(&issue), 1, &[], 0)
        .await
        .unwrap()
        .unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    let events: i32 = sqlx::query_scalar(
        "SELECT cardinality(event_times) FROM abuse_challenge_issue_windows WHERE actor_key=$1",
    )
    .bind(&issue)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(events, 1);

    // Per-actor active challenges: one stored challenge fills a limit of one.
    assert_eq!(
        reserve(tx, &[key("issue-2")], 5, std::slice::from_ref(&capacity), 1)
            .await
            .unwrap(),
        Some(0)
    );
    let challenge = Uuid::new_v4();
    assert_eq!(
        insert_challenge(
            tx,
            challenge,
            "db-it-key-01",
            std::slice::from_ref(&capacity)
        )
        .await
        .unwrap(),
        Some(true)
    );
    assert!(
        reserve(tx, &[key("issue-3")], 5, std::slice::from_ref(&capacity), 1)
            .await
            .unwrap()
            .unwrap()
            > 0
    );
    // Bounds a compromised runtime could pass are invalid, not a bypass.
    assert_eq!(
        reserve(tx, &[key("issue-4")], 0, &[], 0).await.unwrap(),
        None
    );
    assert_eq!(
        reserve(tx, &[String::new()], 5, &[], 0).await.unwrap(),
        None
    );
    transaction.rollback().await.unwrap();

    // Global active limit: with 50,000 active challenges stored, neither the
    // reservation nor the insert lets one more in.
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    sqlx::query(
        "INSERT INTO abuse_pow_challenges(id,action,subject_hash,key_id,prefix,work_factor,
                                          not_before,expires_at,actor_sequences,requirement,
                                          capacity_actor_keys,protocol_version,issued_at)
         SELECT gen_random_uuid(),'message',decode(repeat('cd',32),'hex'),'db-it-key-01','p',1,
                now(),now()+INTERVAL '10 minutes','{}','{}','{}',1,
                now()
           FROM generate_series(1,50000)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    assert!(
        reserve(tx, &[key("global")], 5, &[], 0)
            .await
            .unwrap()
            .unwrap()
            > 0
    );
    assert_eq!(
        insert_challenge(tx, Uuid::new_v4(), "db-it-key-01", &[])
            .await
            .unwrap(),
        Some(false)
    );
    transaction.rollback().await.unwrap();

    // The reservation and the insert serialize on the same advisory lock:
    // a second issuer waits for the first one's transaction.
    let mut first = pool.begin().await.unwrap();
    assert_eq!(
        reserve(&mut first, &[key("serial-a")], 5, &[], 0)
            .await
            .unwrap(),
        Some(0)
    );
    let mut second = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *second)
        .await
        .unwrap();
    let error = reserve(&mut second, &[key("serial-b")], 5, &[], 0)
        .await
        .expect_err("a second reservation must wait for the capacity lock");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    second.rollback().await.unwrap();
    let mut third = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *third)
        .await
        .unwrap();
    let error = insert_challenge(&mut third, Uuid::new_v4(), "db-it-key-01", &[])
        .await
        .expect_err("an insert must wait for the capacity lock");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    third.rollback().await.unwrap();
    first.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_challenges_are_stored_whole_and_consumed_once() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let id = Uuid::new_v4();
    let repeated = key("a");
    let capacity = vec![key("b"), repeated.clone(), repeated];
    assert_eq!(
        insert_challenge(tx, id, "db-it-key-01", &capacity)
            .await
            .unwrap(),
        Some(true)
    );
    // A duplicate id is not stored twice.
    assert_eq!(
        insert_challenge(tx, id, "db-it-key-01", &capacity)
            .await
            .unwrap(),
        Some(false)
    );
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT capacity_actor_keys FROM abuse_pow_challenges WHERE id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(stored.len(), 2);
    assert!(stored[0] < stored[1]);

    // Fields that do not hold together are refused.
    for invalid in [
        // key id too short
        "SELECT northstar_abuse_pow_challenge_insert(gen_random_uuid(),'message',decode(repeat('ab',32),'hex'),'short','p',1,now(),now()+INTERVAL '2 minutes','{}','{}','{}',1::int2,NULL,NULL,NULL,NULL,now())",
        // expiry before the wait ends
        "SELECT northstar_abuse_pow_challenge_insert(gen_random_uuid(),'message',decode(repeat('ab',32),'hex'),'db-it-key-01','p',1,now()+INTERVAL '5 minutes',now()+INTERVAL '2 minutes','{}','{}','{}',1::int2,NULL,NULL,NULL,NULL,now())",
        // issue time in the future
        "SELECT northstar_abuse_pow_challenge_insert(gen_random_uuid(),'message',decode(repeat('ab',32),'hex'),'db-it-key-01','p',1,now()+INTERVAL '1 hour',now()+INTERVAL '2 hours','{}','{}','{}',1::int2,NULL,NULL,NULL,NULL,now()+INTERVAL '1 hour')",
        // a version 2 challenge without its intent
        "SELECT northstar_abuse_pow_challenge_insert(gen_random_uuid(),'message',decode(repeat('ab',32),'hex'),'db-it-key-01','p',1,now(),now()+INTERVAL '2 minutes','{}','{}','{}',2::int2,NULL,NULL,NULL,'AAAAAAAAAAAAAAAAAAAAAA',now())",
        // an unknown action
        "SELECT northstar_abuse_pow_challenge_insert(gen_random_uuid(),'bogus',decode(repeat('ab',32),'hex'),'db-it-key-01','p',1,now(),now()+INTERVAL '2 minutes','{}','{}','{}',1::int2,NULL,NULL,NULL,NULL,now())",
    ] {
        let refused: Option<bool> = sqlx::query_scalar(invalid).fetch_one(&mut *tx).await.unwrap();
        assert_eq!(refused, None, "{invalid}");
    }

    let consumed = sqlx::query(
        "SELECT action,key_id,work_factor FROM northstar_abuse_pow_challenge_consume($1)",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(consumed.len(), 1);
    assert_eq!(consumed[0].get::<String, _>("action"), "message");
    assert_eq!(consumed[0].get::<String, _>("key_id"), "db-it-key-01");
    assert_eq!(consumed[0].get::<i64, _>("work_factor"), 4);
    let again = sqlx::query("SELECT action FROM northstar_abuse_pow_challenge_consume($1)")
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    assert!(again.is_empty());
    transaction.rollback().await.unwrap();

    // Cleanup deletes only expired challenges and stale windows, in batches.
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let expired = Uuid::new_v4();
    let live = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO abuse_pow_challenges(id,action,subject_hash,key_id,prefix,work_factor,
                                          not_before,expires_at,actor_sequences,requirement,
                                          capacity_actor_keys,protocol_version,issued_at)
         VALUES ($1,'message',decode(repeat('cd',32),'hex'),'db-it-key-01','p',1,
                 now()-INTERVAL '10 minutes',now()-INTERVAL '1 minute',
                 '{}','{}','{}',1,now()-INTERVAL '10 minutes'),
                ($2,'message',decode(repeat('cd',32),'hex'),'db-it-key-01','p',1,
                 now(),now()+INTERVAL '10 minutes',
                 '{}','{}','{}',1,now())",
    )
    .bind(expired)
    .bind(live)
    .execute(&mut *tx)
    .await
    .unwrap();
    let deleted: i64 = sqlx::query_scalar("SELECT northstar_abuse_pow_challenges_delete_expired()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!((1..=1000).contains(&deleted));
    let remaining: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM abuse_pow_challenges WHERE id=ANY($1)")
            .bind(vec![expired, live])
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(remaining, vec![live]);
    let window = key("stale-window");
    let fresh = key("fresh-window");
    sqlx::query(
        "INSERT INTO abuse_challenge_issue_windows(actor_key,updated_at)
         VALUES ($1,clock_timestamp()-INTERVAL '2 hours'),($2,clock_timestamp())",
    )
    .bind(&window)
    .bind(&fresh)
    .execute(&mut *tx)
    .await
    .unwrap();
    let deleted: i64 =
        sqlx::query_scalar("SELECT northstar_abuse_challenge_issue_windows_delete_stale(3600)")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert!(deleted >= 1);
    let remaining: Vec<String> = sqlx::query_scalar(
        "SELECT actor_key FROM abuse_challenge_issue_windows WHERE actor_key=ANY($1)",
    )
    .bind(vec![window, fresh.clone()])
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(remaining, vec![fresh]);
    let refused: Option<i64> =
        sqlx::query_scalar("SELECT northstar_abuse_challenge_issue_windows_delete_stale(0)")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(refused, None);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_moderation_purge_selects_decided_reports_and_keeps_the_30_day_floor() {
    let pool = crate::support::operation_mutation_pool().await;
    let volatility: String = sqlx::query_scalar(
        "SELECT provolatile::text FROM pg_proc
          WHERE oid='northstar_abuse_moderation_purge_eligible(uuid,int8)'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(volatility, "v");
    let source: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc
          WHERE oid='northstar_abuse_moderation_purge_candidates(int8,int8)'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(source.contains("report.status IN ('actioned', 'rejected', 'closed')"));
    assert!(source.contains("report.resolved_at IS NOT NULL"));

    // An open report that is old enough is never a candidate.
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let reporter = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(reporter)
        .bind(format!("reporter-{}", &reporter.simple().to_string()[..12]))
        .execute(&mut *tx)
        .await
        .unwrap();
    let report = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO abuse_reports(id,reporter_id,reported_jid,category,description,status,created_at)
         VALUES($1,$2,'peer@example.test','spam','','submitted',clock_timestamp()-INTERVAL '900 days')",
    )
    .bind(report)
    .bind(reporter)
    .execute(&mut *tx)
    .await
    .unwrap();
    let candidates: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM northstar_abuse_moderation_purge_candidates(0,10000)")
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert!(!candidates.contains(&report));

    // A runtime cannot bring the ceiling below the 30-day floor of a
    // per-user moderation_evidence_days policy.
    let recent = Uuid::new_v4();
    let older = Uuid::new_v4();
    for (id, days) in [(recent, 10_i32), (older, 40)] {
        sqlx::query(
            "INSERT INTO abuse_reports(id,reporter_id,reported_jid,category,description,status,created_at,resolved_at)
             VALUES($1,$2,'peer@example.test','spam','','closed',
                    clock_timestamp()-make_interval(days=>$3),clock_timestamp()-make_interval(days=>$3))",
        )
        .bind(id)
        .bind(reporter)
        .bind(days)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    for below_floor in [1_i64, 7, 29] {
        let candidates: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM northstar_abuse_moderation_purge_candidates($1,10000)",
        )
        .bind(below_floor)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        assert!(candidates.is_empty(), "ceiling {below_floor} was accepted");
        let removed: Option<i64> =
            sqlx::query_scalar("SELECT northstar_abuse_moderation_purge_delete($1,$2)")
                .bind(below_floor)
                .bind(vec![recent, older])
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(removed, None, "ceiling {below_floor} was accepted");
    }
    let candidates: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM northstar_abuse_moderation_purge_candidates(30,10000)")
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert!(candidates.contains(&older));
    assert!(!candidates.contains(&recent));
    transaction.rollback().await.unwrap();

    let error =
        northstar_operations_postgres::reports::purge_resolved_moderation_batch(&pool, 7, 100)
            .await
            .unwrap_err();
    assert!(error.to_string().contains("between 30 and 36500"));
}
