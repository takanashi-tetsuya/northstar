use crate::*;
use northstar_federation_core::{
    FederationAdmission, FederationStanzaIdentity, OutboxFailureDisposition, S2sOutboxPolicy,
};
use northstar_telemetry::delivery_counters::s2s_outbox_capacity_rejections_total;
use sqlx::PgPool;
use uuid::Uuid;

async fn route_recovery_test_pool() -> (PgPool, PgPool, String) {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let schema = format!("s2s_route_recovery_test_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    eprintln!("isolated_schema_created={schema}");
    let connection_schema = schema.clone();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(6)
        .after_connect(move |connection, _| {
            let statement = format!("SET search_path TO {connection_schema}");
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    northstar_postgres::MIGRATOR.run(&pool).await.unwrap();
    (admin, pool, schema)
}

async fn close_route_recovery_test_pool(admin: PgPool, pool: PgPool, schema: String) {
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
}

async fn recovery_row_except_due(pool: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar(
        "SELECT (to_jsonb(outbox) - 'next_attempt_at')::TEXT
             FROM s2s_outbox AS outbox WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn sm_ack_accepts_terminal_pam_cleanup_without_losing_other_claim_fences() {
    let (admin, pool, schema) = route_recovery_test_pool().await;
    let user_id = Uuid::new_v4();
    let username = format!("pam-sm-{}", Uuid::new_v4().simple());
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user_id)
        .bind(&username)
        .execute(&pool)
        .await
        .unwrap();

    let request_id = enqueue_s2s_outbox(
        &pool,
        &FederationAdmission::server_assigned(
            "remote.test",
            "<iq from='user@local.test/device' to='remote.test' id='pam-request'/>".to_owned(),
        ),
        S2sOutboxPolicy::new(300, 100, 1_000_000, 100),
    )
    .await
    .unwrap();
    let claim = claim_due_s2s_outbox(&pool, 1, 120).await.unwrap().remove(0);
    assert_eq!(claim.id, request_id);
    sqlx::query(
        "INSERT INTO mix_pam_operations(
                 operation_id,user_id,channel_jid,remote_domain,operation,
                 remote_request_id,client_request_id,requester_full_jid,
                 request_digest,request_outbox_id,deadline_at,expires_at
             ) VALUES($1,$2,'room@remote.test','remote.test','join',$3,
                      'client-request',$4,$5,$6,
                      clock_timestamp()+INTERVAL '1 hour',clock_timestamp()+INTERVAL '8 days')",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(format!("request-{}", Uuid::new_v4().simple()))
    .bind(format!("{username}@local.test/device"))
    .bind(vec![7_u8; 32])
    .bind(request_id)
    .execute(&pool)
    .await
    .unwrap();

    assert!(
        !complete_s2s_outbox_for_sm(&pool, request_id, Uuid::new_v4())
            .await
            .unwrap(),
        "a live claim still requires its exact lock token"
    );
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM s2s_outbox WHERE id=$1")
        .bind(request_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE mix_pam_operations SET state='terminal',
                remote_response_digest=$2,response_xml='<iq type=\"result\"/>'
             WHERE request_outbox_id=$1",
    )
    .bind(request_id)
    .bind(vec![9_u8; 32])
    .execute(&mut *transaction)
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert!(
        complete_s2s_outbox_for_sm(&pool, request_id, claim.lock_token)
            .await
            .unwrap(),
        "a terminal PAM response already settled this exact request"
    );
    assert!(
        !complete_s2s_outbox_for_sm(&pool, Uuid::new_v4(), claim.lock_token)
            .await
            .unwrap(),
        "an unrelated missing row is still a lost lease"
    );

    close_route_recovery_test_pool(admin, pool, schema).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn route_recovery_wakes_only_the_observed_fifo_head_and_attempt() {
    let (admin, pool, schema) = route_recovery_test_pool().await;
    let target = "recovery.remote.test";
    assert!(s2s_route_recovery_head(&pool, target)
        .await
        .unwrap()
        .is_none());
    let head_id = enqueue_s2s_outbox(
        &pool,
        &FederationAdmission::server_assigned(
            target,
            "<message from='sender@local.test' to='peer@recovery.remote.test' id='head'/>"
                .to_owned(),
        ),
        S2sOutboxPolicy::new(300, 100, 1_000_000, 100),
    )
    .await
    .unwrap();
    let successor_id = enqueue_s2s_outbox(
        &pool,
        &FederationAdmission::server_assigned(
            target,
            "<message from='sender@local.test' to='peer@recovery.remote.test' id='successor'/>"
                .to_owned(),
        ),
        S2sOutboxPolicy::new(300, 100, 1_000_000, 100),
    )
    .await
    .unwrap();
    // Make the successor independently eligible for a wake except for
    // FIFO. An already-due successor would not exercise that predicate.
    sqlx::query("UPDATE s2s_outbox SET next_attempt_at=NOW()+INTERVAL '10 minutes' WHERE id=$1")
        .bind(successor_id)
        .execute(&pool)
        .await
        .unwrap();
    let domains = vec![target.to_owned()];
    let mut claimed = claim_due_s2s_outbox_for_domains(&pool, 10, 120, &domains)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let first = claimed.remove(0);
    assert_eq!(first.id, head_id);
    assert_eq!(
        fail_s2s_outbox(&pool, &first, "injected route outage", 60, 60, 200, false)
            .await
            .unwrap(),
        OutboxFailureDisposition::RetryScheduled
    );
    let observed = s2s_route_recovery_head(&pool, target)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(observed.id, head_id);
    assert_eq!(observed.target_domain, target);
    assert!(observed.stanza.contains("id='head'"));
    assert_eq!(observed.attempt_count, first.attempt_count);
    assert!(!observed.retry_due);
    assert!(!observed.claim_in_flight);
    assert!(claim_due_s2s_outbox_for_domains(&pool, 10, 120, &domains)
        .await
        .unwrap()
        .is_empty());
    assert!(!wake_s2s_route_recovery_head(
        &pool,
        head_id,
        "other.remote.test",
        first.attempt_count
    )
    .await
    .unwrap());
    assert!(
        !wake_s2s_route_recovery_head(&pool, head_id, target, first.attempt_count + 1)
            .await
            .unwrap()
    );
    assert!(
        !wake_s2s_route_recovery_head(&pool, successor_id, target, 0)
            .await
            .unwrap()
    );
    let protected = recovery_row_except_due(&pool, head_id).await;
    assert!(
        wake_s2s_route_recovery_head(&pool, head_id, target, first.attempt_count)
            .await
            .unwrap()
    );
    assert_eq!(
        recovery_row_except_due(&pool, head_id).await,
        protected,
        "recovery must change only the due timestamp"
    );
    assert!(
        !wake_s2s_route_recovery_head(&pool, head_id, target, first.attempt_count)
            .await
            .unwrap(),
        "the same due head must not consume a second recovery write"
    );
    let mut claimed = claim_due_s2s_outbox_for_domains(&pool, 10, 120, &domains)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let recovered = claimed.remove(0);
    assert_eq!(recovered.id, head_id);
    assert_eq!(recovered.attempt_count, first.attempt_count + 1);
    assert_ne!(recovered.lock_token, first.lock_token);
    assert!(!complete_s2s_outbox(&pool, first.id, first.lock_token)
        .await
        .unwrap());
    assert_eq!(
        fail_s2s_outbox(&pool, &first, "stale owner", 60, 60, 200, false)
            .await
            .unwrap(),
        OutboxFailureDisposition::LeaseLost
    );
    assert_eq!(
        fail_s2s_outbox(
            &pool,
            &recovered,
            "later independent failure",
            60,
            60,
            200,
            false
        )
        .await
        .unwrap(),
        OutboxFailureDisposition::RetryScheduled
    );
    assert!(
        !wake_s2s_route_recovery_head(&pool, head_id, target, first.attempt_count)
            .await
            .unwrap(),
        "an old observation must not override a later attempt's backoff"
    );
    assert!(
        !s2s_route_recovery_head(&pool, target)
            .await
            .unwrap()
            .unwrap()
            .retry_due
    );
    // Only a new observation may authorize a new recovery opportunity.
    assert!(
        wake_s2s_route_recovery_head(&pool, head_id, target, recovered.attempt_count)
            .await
            .unwrap()
    );
    let mut claimed = claim_due_s2s_outbox_for_domains(&pool, 10, 120, &domains)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let final_head = claimed.remove(0);
    assert_eq!(final_head.id, head_id);
    assert!(
        complete_s2s_outbox(&pool, final_head.id, final_head.lock_token)
            .await
            .unwrap()
    );
    assert!(
        !wake_s2s_route_recovery_head(&pool, head_id, target, recovered.attempt_count)
            .await
            .unwrap(),
        "a completed head's hint must not move to its successor"
    );
    assert_eq!(
        s2s_route_recovery_head(&pool, target)
            .await
            .unwrap()
            .unwrap()
            .id,
        successor_id
    );
    assert!(wake_s2s_route_recovery_head(&pool, successor_id, target, 0)
        .await
        .unwrap());
    let mut claimed = claim_due_s2s_outbox_for_domains(&pool, 10, 120, &domains)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let successor = claimed.remove(0);
    assert_eq!(successor.id, successor_id);
    assert!(
        complete_s2s_outbox(&pool, successor.id, successor.lock_token)
            .await
            .unwrap()
    );
    assert!(s2s_route_recovery_head(&pool, target)
        .await
        .unwrap()
        .is_none());
    close_route_recovery_test_pool(admin, pool, schema).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn route_recovery_waits_for_lease_failure_commit_and_preserves_fencing() {
    let (admin, pool, schema) = route_recovery_test_pool().await;
    let target = "leased-recovery.remote.test";
    let head = "<message from='sender@local.test' to='peer@leased-recovery.remote.test' id='leased-head'/>";
    let head_id = enqueue_s2s_outbox(
        &pool,
        &FederationAdmission::server_assigned(target, head.to_owned()),
        S2sOutboxPolicy::new(300, 100, 1_000_000, 100),
    )
    .await
    .unwrap();
    let domains = vec![target.to_owned()];
    let mut claimed = claim_due_s2s_outbox_for_domains(&pool, 10, 120, &domains)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let first = claimed.remove(0);
    let mut blocker = pool.begin().await.unwrap();
    let locked: Uuid = sqlx::query_scalar("SELECT id FROM s2s_outbox WHERE id=$1 FOR UPDATE")
        .bind(head_id)
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    assert_eq!(locked, head_id);
    let fail_pool = pool.clone();
    let failing_item = first.clone();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let failing = tokio::spawn(async move {
        started_tx.send(()).unwrap();
        fail_s2s_outbox(
            &fail_pool,
            &failing_item,
            "failure commit held by row lock",
            60,
            60,
            200,
            false,
        )
        .await
    });
    started_rx.await.unwrap();
    // The row lock makes it impossible for the real failure operation to
    // commit before this route-recovery observation, without a sleep or
    // a test-only replacement for the production failure SQL.
    let observed = s2s_route_recovery_head(&pool, target)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(observed.id, head_id);
    assert_eq!(observed.attempt_count, first.attempt_count);
    assert!(observed.claim_in_flight);
    assert!(!failing.is_finished());
    assert!(!tokio::time::timeout(
        std::time::Duration::from_secs(5),
        wake_s2s_route_recovery_head(&pool, head_id, target, observed.attempt_count),
    )
    .await
    .expect("a leased head must be rejected without waiting for its blocked failure")
    .unwrap());
    let token_before_commit: Uuid =
        sqlx::query_scalar("SELECT lock_token FROM s2s_outbox WHERE id=$1")
            .bind(head_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(token_before_commit, first.lock_token);
    blocker.commit().await.unwrap();
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(5), failing)
            .await
            .expect("releasing the blocker must let the real failure commit")
            .unwrap()
            .unwrap(),
        OutboxFailureDisposition::RetryScheduled
    );
    let after_commit = s2s_route_recovery_head(&pool, target)
        .await
        .unwrap()
        .unwrap();
    assert!(!after_commit.claim_in_flight);
    assert!(!after_commit.retry_due);
    assert_eq!(after_commit.attempt_count, observed.attempt_count);
    let protected = recovery_row_except_due(&pool, head_id).await;
    assert!(
        wake_s2s_route_recovery_head(&pool, head_id, target, observed.attempt_count)
            .await
            .unwrap(),
        "a retained hint must work after the old lease's failure commits"
    );
    assert_eq!(recovery_row_except_due(&pool, head_id).await, protected);
    let mut claimed = claim_due_s2s_outbox_for_domains(&pool, 10, 120, &domains)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let recovered = claimed.remove(0);
    assert_eq!(recovered.id, head_id);
    assert_ne!(recovered.lock_token, first.lock_token);
    assert!(!complete_s2s_outbox(&pool, first.id, first.lock_token)
        .await
        .unwrap());
    // Even an expired timestamp is not permission to clear an old token.
    // Keep due in the future so this exercises fencing, not the no-op
    // guard for rows that are already eligible for an ordinary claim.
    sqlx::query("UPDATE s2s_outbox SET locked_until=NOW()-INTERVAL '1 second', next_attempt_at=NOW()+INTERVAL '10 minutes' WHERE id=$1")
        .bind(head_id).execute(&pool).await.unwrap();
    let expired_claim = s2s_route_recovery_head(&pool, target)
        .await
        .unwrap()
        .unwrap();
    assert!(expired_claim.claim_in_flight);
    assert!(!expired_claim.retry_due);
    let protected = recovery_row_except_due(&pool, head_id).await;
    assert!(
        !wake_s2s_route_recovery_head(&pool, head_id, target, recovered.attempt_count)
            .await
            .unwrap()
    );
    assert_eq!(recovery_row_except_due(&pool, head_id).await, protected);
    assert_eq!(
        fail_s2s_outbox(
            &pool,
            &recovered,
            "clear only the owning expired token",
            60,
            60,
            200,
            false
        )
        .await
        .unwrap(),
        OutboxFailureDisposition::RetryScheduled
    );
    // A fully unleased but expired row must remain invisible and cannot
    // be revived by an otherwise matching recovery observation.
    sqlx::query("UPDATE s2s_outbox SET created_at=NOW()-INTERVAL '2 hours', expires_at=NOW()-INTERVAL '1 hour' WHERE id=$1")
        .bind(head_id).execute(&pool).await.unwrap();
    assert!(s2s_route_recovery_head(&pool, target)
        .await
        .unwrap()
        .is_none());
    assert!(
        !wake_s2s_route_recovery_head(&pool, head_id, target, recovered.attempt_count)
            .await
            .unwrap()
    );
    close_route_recovery_test_pool(admin, pool, schema).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn claim_preserves_mam_results_before_fin() {
    use std::time::Duration;

    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(60))
        .connect(&url)
        .await
        .unwrap();
    let schema = format!("s2s_ordering_test_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    eprintln!("isolated_schema_created={schema}");
    let connection_schema = schema.clone();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(60))
        .after_connect(move |connection, _| {
            let statement = format!("SET search_path TO {connection_schema}");
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    northstar_postgres::MIGRATOR.run(&pool).await.unwrap();
    let domain = format!("ordering-{}.invalid", Uuid::new_v4());
    let admitted = [
        "<message from='archive@local.test' id='mam-result-1'/>",
        "<message from='archive@local.test' id='mam-result-2'/>",
        "<iq from='local.test' id='mam-fin'/>",
    ];
    for stanza in admitted {
        enqueue_s2s_outbox(
            &pool,
            &FederationAdmission::server_assigned(&domain, stanza.to_owned()),
            S2sOutboxPolicy::new(300, 100, 1024 * 1024, 100),
        )
        .await
        .unwrap();
    }
    for expected_id in ["mam-result-1", "mam-result-2", "mam-fin"] {
        let claimed = claim_due_s2s_outbox(&pool, 10_000, 60).await.unwrap();
        let ours = claimed
            .into_iter()
            .filter(|item| item.target_domain == domain)
            .collect::<Vec<_>>();
        assert_eq!(ours.len(), 1, "only the domain head may be leased");
        assert!(ours[0].stanza.contains(&format!("id='{expected_id}'")));
        assert!(complete_s2s_outbox(&pool, ours[0].id, ours[0].lock_token)
            .await
            .unwrap());
    }
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn scoped_claims_are_cross_worker_ordered_and_component_safe() {
    use std::time::Duration;

    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(60))
        .connect(&url)
        .await
        .unwrap();
    let schema = format!("s2s_outbox_test_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    eprintln!("isolated_schema_created={schema}");
    let connection_schema = schema.clone();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(6)
        .acquire_timeout(Duration::from_secs(60))
        .after_connect(move |connection, _| {
            let statement = format!("SET search_path TO {connection_schema}");
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    northstar_postgres::MIGRATOR.run(&pool).await.unwrap();
    let policy = S2sOutboxPolicy {
        ttl_seconds: 300,
        max_rows: 100,
        max_bytes: 1_000_000,
        max_per_domain: 100,
    };
    for (domain, stanza) in [
        (
            "a.remote.test",
            "<message from='sender@local.test' id='a1'/>",
        ),
        (
            "a.remote.test",
            "<message from='sender@local.test' id='a2'/>",
        ),
        (
            "b.remote.test",
            "<message from='sender@local.test' id='b1'/>",
        ),
        (
            "gateway.local.test",
            "<message from='sender@local.test' id='component'/>",
        ),
    ] {
        let mut transaction = pool.begin().await.unwrap();
        enqueue_s2s_outbox_in_transaction(
            &mut transaction,
            domain,
            stanza,
            None,
            FederationStanzaIdentity::ServerAssigned,
            policy,
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
    }

    let component_domains = vec!["gateway.local.test".to_owned()];
    let snapshot = s2s_outbox_snapshot(&pool, &component_domains)
        .await
        .unwrap();
    assert_eq!(snapshot.pending_rows, 4);
    assert!(snapshot.pending_bytes > 0);
    assert!(snapshot.oldest_age_seconds >= 0.0);
    assert_eq!(snapshot.due_rows, 3, "only one head per domain is due");
    assert_eq!(snapshot.locked_rows, 0);
    assert_eq!(snapshot.component_pending_rows, 1);
    let federated = claim_due_s2s_outbox_excluding_domains(&pool, 10, 60, &component_domains)
        .await
        .unwrap();
    assert_eq!(federated.len(), 2, "one head from each remote domain");
    assert!(federated.iter().any(|item| item.stanza.contains("id='a1'")));
    assert!(federated.iter().any(|item| item.stanza.contains("id='b1'")));
    assert!(!federated.iter().any(|item| item.stanza.contains("id='a2'")));
    assert!(!federated
        .iter()
        .any(|item| item.target_domain == "gateway.local.test"));

    let competing = claim_due_s2s_outbox_excluding_domains(&pool, 10, 60, &component_domains)
        .await
        .unwrap();
    assert!(
        competing.is_empty(),
        "another cluster worker must not overtake leased domain heads"
    );

    let a1 = federated
        .iter()
        .find(|item| item.target_domain == "a.remote.test")
        .unwrap();
    assert!(
        renew_s2s_outbox_lease(&pool, a1.id, a1.lock_token, 120)
            .await
            .unwrap(),
        "the owning worker must be able to fence and renew its lease"
    );
    assert!(
        !renew_s2s_outbox_lease(&pool, a1.id, Uuid::new_v4(), 120)
            .await
            .unwrap(),
        "a stale worker token must not revive another worker's lease"
    );
    sqlx::query("UPDATE s2s_outbox SET locked_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(a1.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !renew_s2s_outbox_lease(&pool, a1.id, a1.lock_token, 120)
            .await
            .unwrap(),
        "an expired claim must not be revived even when its old fencing token remains"
    );
    assert_eq!(
        fail_s2s_outbox(&pool, a1, "injected outage", 60, 60, 5, false)
            .await
            .unwrap(),
        OutboxFailureDisposition::RetryScheduled
    );
    let b1 = federated
        .iter()
        .find(|item| item.target_domain == "b.remote.test")
        .unwrap();
    assert!(complete_s2s_outbox(&pool, b1.id, b1.lock_token)
        .await
        .unwrap());

    let component = claim_due_s2s_outbox_for_domains(&pool, 10, 60, &component_domains)
        .await
        .unwrap();
    assert_eq!(component.len(), 1);
    assert_eq!(component[0].target_domain, "gateway.local.test");
    assert!(
        complete_s2s_outbox(&pool, component[0].id, component[0].lock_token)
            .await
            .unwrap()
    );

    // A scheduled retry is the domain head and therefore blocks a2.
    assert!(
        claim_due_s2s_outbox_excluding_domains(&pool, 10, 60, &component_domains,)
            .await
            .unwrap()
            .is_empty()
    );
    sqlx::query("UPDATE s2s_outbox SET next_attempt_at=NOW() WHERE target_domain='a.remote.test'")
        .execute(&pool)
        .await
        .unwrap();
    let retried = claim_due_s2s_outbox_excluding_domains(&pool, 10, 60, &component_domains)
        .await
        .unwrap();
    assert_eq!(retried.len(), 1);
    assert!(retried[0].stanza.contains("id='a1'"));
    assert!(
        complete_s2s_outbox(&pool, retried[0].id, retried[0].lock_token)
            .await
            .unwrap()
    );
    let successor = claim_due_s2s_outbox_excluding_domains(&pool, 10, 60, &component_domains)
        .await
        .unwrap();
    assert_eq!(successor.len(), 1);
    assert!(successor[0].stanza.contains("id='a2'"));
    assert!(
        complete_s2s_outbox(&pool, successor[0].id, successor[0].lock_token)
            .await
            .unwrap()
    );

    // Two user actions can legally produce byte-identical XML (including
    // stanzas without an id). They are two admissions, not a dedupe key.
    for _ in 0..2 {
        let mut transaction = pool.begin().await.unwrap();
        enqueue_s2s_outbox_in_transaction(
            &mut transaction,
            "duplicates.remote.test",
            "<message from='sender@local.test'><body>same</body></message>",
            None,
            FederationStanzaIdentity::ServerAssigned,
            policy,
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
    }
    let duplicates: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM s2s_outbox WHERE target_domain='duplicates.remote.test'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        duplicates, 2,
        "byte-identical stanzas must not be collapsed"
    );

    let rejected_before = s2s_outbox_capacity_rejections_total();
    let mut transaction = pool.begin().await.unwrap();
    let rejected = enqueue_s2s_outbox_in_transaction(
        &mut transaction,
        "capacity.remote.test",
        "<message from='sender@local.test'/>",
        None,
        FederationStanzaIdentity::ServerAssigned,
        S2sOutboxPolicy {
            max_rows: 0,
            ..policy
        },
    )
    .await;
    assert!(rejected.is_err());
    transaction.rollback().await.unwrap();
    assert!(s2s_outbox_capacity_rejections_total() > rejected_before);

    // A claimed head remains durable across a process/pool restart. Once
    // its lease expires, a new worker receives the same row with a fresh
    // fencing token; a stale pre-crash token can no longer complete it.
    let mut transaction = pool.begin().await.unwrap();
    enqueue_s2s_outbox_in_transaction(
        &mut transaction,
        "restart.remote.test",
        "<message from='sender@local.test' id='restart-head'/>",
        None,
        FederationStanzaIdentity::ServerAssigned,
        policy,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let before_restart = claim_due_s2s_outbox_excluding_domains(&pool, 10, 1, &component_domains)
        .await
        .unwrap()
        .into_iter()
        .find(|item| item.target_domain == "restart.remote.test")
        .expect("restart test head was not claimed");
    pool.close().await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let restart_schema = schema.clone();
    let restarted_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(6)
        .acquire_timeout(Duration::from_secs(60))
        .after_connect(move |connection, _| {
            let statement = format!("SET search_path TO {restart_schema}");
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    let after_restart =
        claim_due_s2s_outbox_excluding_domains(&restarted_pool, 10, 60, &component_domains)
            .await
            .unwrap()
            .into_iter()
            .find(|item| item.target_domain == "restart.remote.test")
            .expect("expired pre-restart lease was not reclaimed");
    assert_eq!(after_restart.id, before_restart.id);
    assert_ne!(after_restart.lock_token, before_restart.lock_token);
    assert!(
        !complete_s2s_outbox(
            &restarted_pool,
            before_restart.id,
            before_restart.lock_token,
        )
        .await
        .unwrap(),
        "a pre-restart fencing token completed a reclaimed row"
    );
    assert!(
        complete_s2s_outbox(&restarted_pool, after_restart.id, after_restart.lock_token)
            .await
            .unwrap()
    );
    restarted_pool.close().await;

    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn expired_row_under_a_live_lease_blocks_its_route_and_is_not_swept() {
    let (admin, pool, schema) = route_recovery_test_pool().await;
    let policy = S2sOutboxPolicy::new(300, 100, 1_000_000, 100);
    let domain = "lease.remote.test";
    for id in ["head", "next"] {
        let mut transaction = pool.begin().await.unwrap();
        enqueue_s2s_outbox_in_transaction(
            &mut transaction,
            domain,
            &format!("<message from='sender@local.test' id='{id}'/>"),
            None,
            FederationStanzaIdentity::ServerAssigned,
            policy,
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
    }
    let head = claim_due_s2s_outbox(&pool, 10, 60).await.unwrap();
    assert_eq!(head.len(), 1, "only the FIFO head is claimable");
    let head = head.into_iter().next().unwrap();
    assert!(head.stanza.contains("id='head'"));
    // s2s_outbox_valid_expiry requires expires_at > created_at.
    sqlx::query(
        "UPDATE s2s_outbox SET created_at = NOW() - INTERVAL '1 hour',
                expires_at = NOW() - INTERVAL '1 second'
         WHERE id = $1",
    )
    .bind(head.id)
    .execute(&pool)
    .await
    .unwrap();

    assert!(
        claim_due_s2s_outbox(&pool, 10, 60)
            .await
            .unwrap()
            .is_empty(),
        "a successor was claimed while the expired head was still being written"
    );
    let observed = s2s_route_recovery_head(&pool, domain)
        .await
        .unwrap()
        .expect("the leased expired head still owns the route");
    assert_eq!(observed.id, head.id);
    assert!(observed.claim_in_flight);
    let next_id: Uuid = sqlx::query_scalar(
        "UPDATE s2s_outbox SET next_attempt_at = NOW() + INTERVAL '1 hour'
         WHERE target_domain = $1 AND id <> $2 RETURNING id",
    )
    .bind(domain)
    .bind(head.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !wake_s2s_route_recovery_head(&pool, next_id, domain, 0)
            .await
            .unwrap(),
        "route recovery woke a successor behind a leased expired head"
    );
    assert!(
        expire_s2s_outbox(&pool, 10).await.unwrap().is_empty(),
        "expiry deleted a row whose lease owner may already have written it"
    );

    // The lease owner finishes the row itself and bounces exactly once.
    assert_eq!(
        fail_s2s_outbox(&pool, &head, "socket closed", 1, 60, 10, false)
            .await
            .unwrap(),
        OutboxFailureDisposition::Expired
    );
    sqlx::query("UPDATE s2s_outbox SET next_attempt_at = NOW() WHERE id = $1")
        .bind(next_id)
        .execute(&pool)
        .await
        .unwrap();
    let next = claim_due_s2s_outbox(&pool, 10, 60).await.unwrap();
    assert_eq!(next.len(), 1);
    let next = next.into_iter().next().unwrap();
    assert_eq!(next.id, next_id);

    // Once the lease lapses without its owner, expiry sweeps the row.
    sqlx::query(
        "UPDATE s2s_outbox SET created_at = NOW() - INTERVAL '1 hour',
                expires_at = NOW() - INTERVAL '1 second',
                locked_until = NOW() - INTERVAL '1 second'
         WHERE id = $1",
    )
    .bind(next.id)
    .execute(&pool)
    .await
    .unwrap();
    let swept = expire_s2s_outbox(&pool, 10).await.unwrap();
    assert_eq!(swept.len(), 1);
    assert_eq!(swept[0].id, next.id);
    assert!(s2s_route_recovery_head(&pool, domain)
        .await
        .unwrap()
        .is_none());

    close_route_recovery_test_pool(admin, pool, schema).await;
}

/// Fold the recorded usage and compare it with the stored outbox, per
/// target domain.
async fn assert_outbox_usage_is_exact(pool: &PgPool) {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT * FROM northstar_s2s_outbox_usage('fold.remote.test')")
        .fetch_all(&mut *transaction)
        .await
        .unwrap();
    let recorded: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT target_domain::TEXT, row_count, byte_count
         FROM s2s_outbox_usage ORDER BY target_domain",
    )
    .fetch_all(&mut *transaction)
    .await
    .unwrap();
    let stored: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT target_domain::TEXT, COUNT(*)::BIGINT,
                SUM(octet_length(stanza))::BIGINT
         FROM s2s_outbox GROUP BY target_domain ORDER BY target_domain",
    )
    .fetch_all(&mut *transaction)
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(recorded, stored);
}

async fn enqueue_usage_probe(
    pool: &PgPool,
    domain: &str,
    id: &str,
    policy: S2sOutboxPolicy,
) -> Result<()> {
    let mut transaction = pool.begin().await.unwrap();
    enqueue_s2s_outbox_in_transaction(
        &mut transaction,
        domain,
        &format!("<message from='sender@local.test' id='{id}'/>"),
        None,
        FederationStanzaIdentity::ServerAssigned,
        policy,
    )
    .await?;
    transaction.commit().await.unwrap();
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn outbox_usage_counters_follow_every_write_and_keep_the_live_quota() {
    let (admin, pool, schema) = route_recovery_test_pool().await;
    let policy = S2sOutboxPolicy::new(300, 4, 1_000_000, 2);

    enqueue_usage_probe(&pool, "a.remote.test", "a1", policy)
        .await
        .unwrap();
    enqueue_usage_probe(&pool, "a.remote.test", "a2", policy)
        .await
        .unwrap();
    enqueue_usage_probe(&pool, "b.remote.test", "b1", policy)
        .await
        .unwrap();
    assert_outbox_usage_is_exact(&pool).await;

    let per_domain = enqueue_usage_probe(&pool, "a.remote.test", "a3", policy)
        .await
        .unwrap_err();
    assert!(matches!(
        per_domain.downcast_ref::<S2sOutboxCapacityExceeded>(),
        Some(S2sOutboxCapacityExceeded::PerDomain)
    ));
    enqueue_usage_probe(&pool, "c.remote.test", "c1", policy)
        .await
        .unwrap();
    let global = enqueue_usage_probe(&pool, "d.remote.test", "d1", policy)
        .await
        .unwrap_err();
    assert!(matches!(
        global.downcast_ref::<S2sOutboxCapacityExceeded>(),
        Some(S2sOutboxCapacityExceeded::Global)
    ));

    // An expired row still counts in the recorded usage until the sweep
    // removes it, but the limit is on live rows: admission rereads them.
    sqlx::query(
        "UPDATE s2s_outbox SET created_at = NOW() - INTERVAL '1 hour',
                expires_at = NOW() - INTERVAL '1 second'
         WHERE target_domain = 'b.remote.test'",
    )
    .execute(&pool)
    .await
    .unwrap();
    enqueue_usage_probe(&pool, "c.remote.test", "c2", policy)
        .await
        .unwrap();
    assert_outbox_usage_is_exact(&pool).await;
    assert_eq!(expire_s2s_outbox(&pool, 10).await.unwrap().len(), 1);
    assert_outbox_usage_is_exact(&pool).await;

    // Delivery, a moved target domain and a rewritten stanza.
    let claimed = claim_due_s2s_outbox(&pool, 10, 60).await.unwrap();
    let delivered = claimed
        .iter()
        .find(|item| item.target_domain == "c.remote.test")
        .unwrap();
    assert!(
        complete_s2s_outbox(&pool, delivered.id, delivered.lock_token)
            .await
            .unwrap()
    );
    sqlx::query(
        "UPDATE s2s_outbox SET target_domain = 'd.remote.test',
                stanza = stanza || '<!-- moved -->'
         WHERE stanza LIKE '%id=''a1''%'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_outbox_usage_is_exact(&pool).await;

    // A row inserted and removed in one transaction leaves no usage.
    let mut transaction = pool.begin().await.unwrap();
    let id = enqueue_s2s_outbox_in_transaction(
        &mut transaction,
        "e.remote.test",
        "<message from='sender@local.test' id='e1'/>",
        None,
        FederationStanzaIdentity::ServerAssigned,
        policy,
    )
    .await
    .unwrap();
    sqlx::query("DELETE FROM s2s_outbox WHERE id = $1")
        .bind(id)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    assert_outbox_usage_is_exact(&pool).await;

    sqlx::query("TRUNCATE s2s_outbox CASCADE")
        .execute(&pool)
        .await
        .unwrap();
    assert_outbox_usage_is_exact(&pool).await;
    enqueue_usage_probe(&pool, "a.remote.test", "after-truncate", policy)
        .await
        .unwrap();
    assert_outbox_usage_is_exact(&pool).await;

    close_route_recovery_test_pool(admin, pool, schema).await;
}
