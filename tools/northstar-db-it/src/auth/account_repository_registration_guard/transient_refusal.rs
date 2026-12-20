//! C9-12: a registration refusal that clears on its own keeps the exact
//! request's committed proof marker, so its retry needs no fresh proof,
//! while no other request and no fenced worker can use that marker.

use super::{register_http_once, set_registration_closed, solve_pow, test_key};
use northstar_abuse_policy::{AbuseAction, AbuseConfig, PowIntent};
use northstar_auth_application::account::*;
use northstar_operations_core::api_mutations::{
    api_request_fingerprint, ApiPrincipalKind, IdempotencyRequest,
};
use northstar_operations_postgres::api_control::{self, IdempotencyAcquire};
use northstar_workflows::account_repository::WorkflowAccountRepository;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// The request's guard marker and whether a worker still holds its lease.
async fn idempotency_state(pool: &sqlx::PgPool, request_id: Uuid) -> (bool, bool) {
    sqlx::query_as(
        "SELECT guard_verified_at IS NOT NULL,lease_expires_at > clock_timestamp()
           FROM api_idempotency_records WHERE request_id=$1 AND state='started'",
    )
    .bind(request_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing at an isolated PostgreSQL database"]
async fn a_transient_refusal_after_the_proof_keeps_the_marker_for_the_exact_retry_only() {
    let url = std::env::var("TEST_DATABASE_URL").expect("set TEST_DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    northstar_operations_postgres::admin_commands::initialize_admin_runtime_settings(
        &pool, false, false, false,
    )
    .await
    .unwrap();
    let guard = Arc::new(northstar_workflows::abuse_effects::persistent_guard(
        AbuseConfig {
            base_work_factor: 2,
            max_work_factor: 64,
            window: Duration::from_secs(60),
            cooldown_step: Duration::from_secs(60),
            max_wait: Duration::from_secs(900),
            message_free_burst: 6,
            approximate_max_device_seconds: 8,
        },
        pool.clone(),
        Some(test_key().as_bytes()),
        None,
    ));
    let keys = Arc::new(api_control::ApiControlKeyring::new(test_key().as_bytes(), None).unwrap());
    let service = AccountService::new(
        WorkflowAccountRepository::new(
            pool.clone(),
            "example.test".into(),
            Arc::clone(&guard),
            northstar_workflows::roster::WorkflowRosterEffects,
        )
        .with_api_control(Arc::clone(&keys)),
        false,
        1_000_000,
        northstar_auth_core::MIN_SCRAM_ITERATIONS,
        false,
    );
    // Migration 0242: the registration policy is the database's.
    crate::support::apply_registration_policy(&pool, false, 1_000_000).await;
    set_registration_closed(&pool, false).await;
    let availability = HttpRegistrationAvailability::new(false, false);
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("transient-{suffix}");
    let key = format!("transient-{suffix}");
    let request_id = Uuid::new_v4();
    let scope = "registration:192.0.2.43";
    let actors = vec![scope.to_owned()];
    let body = serde_json::json!({
        "username": username,
        "password": "correct horse battery staple",
        "invitation_token": null,
    });
    let intent = PowIntent::http_json(AbuseAction::Registration, "/api/v1/register", &body);
    // Spend the free burst, then issue the body-bound proof the request
    // consumes before its password work.
    assert!(guard
        .verify_or_allow_v2(AbuseAction::Registration, scope, &actors, None, &intent)
        .await
        .unwrap()
        .is_ok());
    let challenge = guard
        .issue_v2(AbuseAction::Registration, scope, &actors, &intent)
        .await
        .unwrap();
    let proof = solve_pow(&challenge);

    // Every account shard is full, so the capability refuses the account
    // after the guard committed the proof and its marker.
    let capacities: Vec<(i16, i64)> = sqlx::query_as(
        "SELECT shard,capacity FROM deployment_capacity_shards
          WHERE resource_kind='account' ORDER BY shard",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(capacities.len(), 64);
    sqlx::query(
        "UPDATE deployment_capacity_shards SET capacity=used WHERE resource_kind='account'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        register_http_once(
            &service,
            &availability,
            &username,
            &key,
            request_id,
            scope,
            Some(&proof),
        )
        .await,
        HttpRegistrationOutcome::CapacityExhausted
    ));
    assert_eq!(
        idempotency_state(&pool, request_id).await,
        (true, false),
        "a capacity refusal must keep the marker and yield the lease"
    );
    let proof_retained: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM abuse_pow_challenges WHERE id=$1)")
            .bind(proof.challenge_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!proof_retained, "the proof is consumed with the marker");

    // Another request cannot borrow the marker: its own guard sees the
    // consumed proof. The same key with another body conflicts with the
    // stored fingerprint.
    let other_id = Uuid::new_v4();
    assert!(matches!(
        register_http_once(
            &service,
            &availability,
            &username,
            &format!("transient-other-{suffix}"),
            other_id,
            scope,
            Some(&proof),
        )
        .await,
        HttpRegistrationOutcome::AbuseDenied(_)
    ));
    assert!(matches!(
        register_http_once(
            &service,
            &availability,
            &format!("transient-renamed-{suffix}"),
            &key,
            Uuid::new_v4(),
            scope,
            Some(&proof),
        )
        .await,
        HttpRegistrationOutcome::IdempotencyConflict
    ));

    // A closure refuses the exact retry before its guard and still keeps
    // the marker it already holds.
    set_registration_closed(&pool, true).await;
    assert!(matches!(
        register_http_once(
            &service,
            &availability,
            &username,
            &key,
            request_id,
            scope,
            Some(&proof),
        )
        .await,
        HttpRegistrationOutcome::Closed
    ));
    assert_eq!(idempotency_state(&pool, request_id).await, (true, false));

    // Once registration reopens and capacity is freed, the exact retry
    // completes with the proof it consumed on its first attempt.
    set_registration_closed(&pool, false).await;
    for (shard, capacity) in &capacities {
        sqlx::query(
            "UPDATE deployment_capacity_shards SET capacity=$2
              WHERE resource_kind='account' AND shard=$1",
        )
        .bind(shard)
        .bind(capacity)
        .execute(&pool)
        .await
        .unwrap();
    }
    let HttpRegistrationOutcome::Created(created) = register_http_once(
        &service,
        &availability,
        &username,
        &key,
        request_id,
        scope,
        Some(&proof),
    )
    .await
    else {
        panic!("the exact retry must complete with its committed marker");
    };
    assert_eq!(
        created,
        serde_json::to_vec(&serde_json::json!({"jid": format!("{username}@example.test")}))
            .unwrap()
    );

    // A yielded lease fences its worker: a takeover rotates the token, and
    // the old token can neither resume the request nor yield it again.
    let fenced_key = format!("transient-fenced-{suffix}");
    let raw_body = serde_json::to_vec(&body).unwrap();
    let request = IdempotencyRequest {
        request_id: Uuid::new_v4(),
        actor_id: None,
        principal_scope: scope.as_bytes(),
        capacity_scope: actors[0].as_bytes(),
        target_scope: b"",
        principal_kind: ApiPrincipalKind::Anonymous,
        method: "POST",
        route: "/api/v1/register",
        idempotency_key: &fenced_key,
        request_fingerprint: api_request_fingerprint("application/json", &raw_body),
        ttl_seconds: 3_600,
        lease_seconds: 30,
    };
    let mut first = pool.begin().await.unwrap();
    let IdempotencyAcquire::Acquired(stale) =
        api_control::acquire_idempotency_in_tx(&keys, &mut first, &request)
            .await
            .unwrap()
    else {
        panic!("expected a fresh lease");
    };
    assert!(
        api_control::yield_idempotency_lease_in_tx(&mut first, &stale)
            .await
            .unwrap()
    );
    first.commit().await.unwrap();
    let mut takeover = pool.begin().await.unwrap();
    let IdempotencyAcquire::Acquired(current) =
        api_control::acquire_idempotency_in_tx(&keys, &mut takeover, &request)
            .await
            .unwrap()
    else {
        panic!("a yielded lease must be taken over at once");
    };
    takeover.commit().await.unwrap();
    assert_ne!(current.lease_token(), stale.lease_token());
    let mut old_worker = pool.begin().await.unwrap();
    assert!(
        !api_control::resume_idempotency_lease_in_tx(&mut old_worker, &stale, 30)
            .await
            .unwrap()
    );
    assert!(
        !api_control::yield_idempotency_lease_in_tx(&mut old_worker, &stale)
            .await
            .unwrap()
    );
    old_worker.rollback().await.unwrap();
    pool.close().await;
}
