//! A completed REST login key replays its recorded response without
//! repeating the password proof (C8-06). The session a login issues is the
//! repository's draw, and a replay draws nothing (C8-17).
//!
//! Acquisition authorizes the replay: the stored fingerprint covers the
//! password-bearing body and the exact recorded session must still be live.

use northstar_abuse_application::guard::AbuseGuard;
use northstar_abuse_policy::{AbuseAction, AbuseConfig, GuardError, PowIntent, PowProof};
use northstar_auth_application::http_login::{
    HttpLoginOutcome, HttpLoginPolicy, HttpLoginRepository, HttpLoginRequest, LoginFailureMetrics,
};
use northstar_operations_core::api_mutations::{
    api_request_fingerprint, ApiPrincipalKind, IdempotencyRequest,
};
use northstar_operations_postgres::api_control::ApiControlKeyring;
use northstar_workflows::http_login_repository::PostgresHttpLoginRepository;
use sqlx::PgPool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const PASSWORD: &str = "login-replay-password-0001";
const KEY: &str = "login-replay-key-0001";

/// Counts verifier integrity failures; a replay that ran the password proof
/// against a corrupt stored verifier would record one.
#[derive(Default)]
struct VerifierFailures(AtomicUsize);

impl LoginFailureMetrics for VerifierFailures {
    fn record_authentication_backend_failure(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl VerifierFailures {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

async fn replay_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    pool
}

fn abuse_guard(pool: &PgPool) -> AbuseGuard {
    northstar_workflows::abuse_effects::persistent_guard(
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
        Some(b"login-replay-test-abuse-key-0000001"),
        None,
    )
}

fn repository(pool: &PgPool, failures: Arc<VerifierFailures>) -> PostgresHttpLoginRepository {
    repository_with(pool, Arc::new(abuse_guard(pool)), failures)
}

fn repository_with(
    pool: &PgPool,
    guard: Arc<AbuseGuard>,
    failures: Arc<VerifierFailures>,
) -> PostgresHttpLoginRepository {
    PostgresHttpLoginRepository::new(
        pool.clone(),
        guard,
        Arc::new(ApiControlKeyring::new(b"login-replay-test-control-key-000001", None).unwrap()),
        HttpLoginPolicy {
            domain: "replay.test".to_owned(),
            scram_iterations: northstar_auth_core::MIN_SCRAM_ITERATIONS,
            scram_sha1_enabled: false,
            session_ttl_hours: 1,
        },
        failures,
    )
}

/// One `POST /api/v1/login` attempt under `KEY`, as the HTTP edge builds it.
async fn login(
    repository: &PostgresHttpLoginRepository,
    username: &str,
    password: &str,
) -> HttpLoginOutcome {
    try_login(repository, username, password).await.unwrap()
}

fn login_actors(username: &str) -> Vec<String> {
    vec!["ip:192.0.2.80".to_owned(), format!("account:{username}")]
}

async fn try_login(
    repository: &PostgresHttpLoginRepository,
    username: &str,
    password: &str,
) -> anyhow::Result<HttpLoginOutcome> {
    try_login_with(repository, username, password, KEY, None).await
}

fn login_intent(username: &str, password: &str) -> (Vec<u8>, PowIntent) {
    let body = serde_json::json!({ "password": password, "username": username });
    let intent = PowIntent::http_json(AbuseAction::Login, "/api/v1/login", &body);
    (serde_json::to_vec(&body).unwrap(), intent)
}

async fn try_login_with(
    repository: &PostgresHttpLoginRepository,
    username: &str,
    password: &str,
    key: &str,
    proof: Option<&PowProof>,
) -> anyhow::Result<HttpLoginOutcome> {
    let (bytes, intent) = login_intent(username, password);
    let subject = format!("account:{username}");
    let actors = login_actors(username);
    repository
        .login(HttpLoginRequest {
            idempotency: IdempotencyRequest {
                request_id: Uuid::new_v4(),
                actor_id: None,
                principal_scope: subject.as_bytes(),
                capacity_scope: b"ip:192.0.2.80",
                target_scope: b"",
                principal_kind: ApiPrincipalKind::Anonymous,
                method: "POST",
                route: "/api/v1/login",
                idempotency_key: key,
                request_fingerprint: api_request_fingerprint("application/json", &bytes),
                ttl_seconds: 3_600,
                lease_seconds: 30,
            },
            username,
            password,
            subject: &subject,
            actors: &actors,
            proof,
            intent: &intent,
        })
        .await
}

async fn sessions(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM api_sessions WHERE user_id=$1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_completed_login_replays_its_session_without_repeating_the_password_proof() {
    let pool = replay_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("replay{}", &suffix[..10]);
    let user = northstar_auth_postgres::users::create_user(
        &pool,
        &username,
        PASSWORD,
        false,
        true,
        northstar_auth_core::MIN_SCRAM_ITERATIONS,
        false,
    )
    .await
    .unwrap();
    let failures = Arc::new(VerifierFailures::default());
    let (recording, issuance) = crate::support::entropy::Recording::issuance();
    let repository = repository(&pool, failures.clone()).with_issuance_entropy(issuance);

    let HttpLoginOutcome::Committed(committed) = login(&repository, &username, PASSWORD).await
    else {
        panic!("the first login must commit a session");
    };
    assert_eq!(committed.status, 200);
    assert_eq!(sessions(&pool, user.id).await, 1);
    let token = serde_json::from_slice::<serde_json::Value>(&committed.body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let drawn = recording.replay_issuance().api_session();
    assert_eq!(token, drawn.token);
    let session_id: Uuid = sqlx::query_scalar("SELECT id FROM api_sessions WHERE user_id=$1")
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(session_id, drawn.id);
    let drawn_bytes = recording.drawn();

    // A password proof would now fail integrity validation and be counted.
    sqlx::query("UPDATE users SET password_hash='not-a-phc-verifier' WHERE id=$1")
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();

    let HttpLoginOutcome::Replay(replay) = login(&repository, &username, PASSWORD).await else {
        panic!("a completed key with a live session must replay");
    };
    assert_eq!(
        (replay.status, &replay.headers, &replay.body),
        (committed.status, &committed.headers, &committed.body)
    );
    assert_eq!(failures.count(), 0, "the replay ran the password verifier");
    assert_eq!(sessions(&pool, user.id).await, 1);
    assert_eq!(recording.drawn(), drawn_bytes, "the replay drew a session");

    // Another password is another request body; it never replays.
    assert!(matches!(
        login(&repository, &username, "another-password-00001").await,
        HttpLoginOutcome::IdempotencyConflict
    ));
    assert_eq!(failures.count(), 0);

    // Once the recorded session is revoked the key stops replaying, and no
    // session is minted in its place.
    let mut logout = pool.begin().await.unwrap();
    assert!(
        northstar_auth_postgres::users::delete_api_session_audited_in_tx(
            &mut logout,
            &token,
            Uuid::new_v4()
        )
        .await
        .unwrap()
    );
    logout.commit().await.unwrap();
    assert!(matches!(
        login(&repository, &username, PASSWORD).await,
        HttpLoginOutcome::ReplayInvalidated
    ));
    assert_eq!(sessions(&pool, user.id).await, 0);
    assert_eq!(failures.count(), 0);
}

/// Two people behind one address sign in at the same moment: the second login
/// finds the shared anti-abuse state held and is told to retry. That retry
/// repeats its key, so the failed attempt must not still own the request.
#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_login_that_met_contention_can_be_retried_at_once() {
    let pool = replay_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("retry{}", &suffix[..10]);
    let user = northstar_auth_postgres::users::create_user(
        &pool,
        &username,
        PASSWORD,
        false,
        true,
        northstar_auth_core::MIN_SCRAM_ITERATIONS,
        false,
    )
    .await
    .unwrap();
    let repository = repository(&pool, Arc::new(VerifierFailures::default()));

    let mut neighbour = pool.begin().await.unwrap();
    northstar_abuse_postgres::transaction::advance_requirement_in_tx(
        &mut neighbour,
        &abuse_guard(&pool),
        AbuseAction::Login,
        &login_actors(&username),
    )
    .await
    .unwrap();
    let Err(error) = try_login(&repository, &username, PASSWORD).await else {
        panic!("a held anti-abuse state must defer the login");
    };
    assert!(
        northstar_abuse_policy::message_admission::is_abuse_state_busy(&error),
        "{error:?}"
    );
    assert_eq!(sessions(&pool, user.id).await, 0);
    neighbour.rollback().await.unwrap();

    let HttpLoginOutcome::Committed(response) = login(&repository, &username, PASSWORD).await
    else {
        panic!("the retry must own the request");
    };
    assert_eq!(response.status, 200);
    assert_eq!(sessions(&pool, user.id).await, 1);
}

async fn login_user(pool: &PgPool, prefix: &str) -> (Uuid, String) {
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("{prefix}{}", &suffix[..10]);
    let user = northstar_auth_postgres::users::create_user(
        pool,
        &username,
        PASSWORD,
        false,
        true,
        northstar_auth_core::MIN_SCRAM_ITERATIONS,
        false,
    )
    .await
    .unwrap();
    (user.id, username)
}

async fn wait_until(pool: &PgPool, condition: &'static str) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !sqlx::query_scalar::<_, bool>(condition)
            .fetch_one(pool)
            .await
            .unwrap()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the login never got as far as: {condition}"));
}

async fn charged_failures(pool: &PgPool, username: &str) -> i64 {
    let account = [format!("account:{username}")];
    sqlx::query_scalar(
        "SELECT cardinality(event_times)::int8 FROM abuse_actor_states WHERE state_key=ANY($1)",
    )
    .bind(abuse_guard(pool).persistent_actor_state_keys(AbuseAction::Login, &account))
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Guesses that were admitted together finish their password work after the
/// first ones used the budget up. The right one among them is refused like the
/// wrong ones, and neither is charged. A login that proves work goes through.
#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_login_admitted_before_the_budget_was_spent_is_refused_unjudged() {
    let pool = replay_pool().await;
    for password in [PASSWORD, "wrong-password-0001"] {
        let (user_id, username) = login_user(&pool, "late").await;
        // Hold the login after its reservation, and then between its
        // admission and its password work, which starts by reading the
        // account.
        let guard = Arc::new(abuse_guard(&pool));
        let gates = guard
            .acquire_db_state_gates(AbuseAction::Login, &login_actors(&username))
            .await;
        let attempt = tokio::spawn({
            let repository = repository_with(
                &pool,
                Arc::clone(&guard),
                Arc::new(VerifierFailures::default()),
            );
            let username = username.clone();
            async move { login(&repository, &username, password).await }
        });
        wait_until(
            &pool,
            "SELECT EXISTS (SELECT 1 FROM api_idempotency_records WHERE state='started')",
        )
        .await;
        let mut accounts = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *accounts)
            .await
            .unwrap();
        drop(gates);
        wait_until(
            &pool,
            "SELECT EXISTS (SELECT 1 FROM pg_locks waiting
                              JOIN pg_stat_activity activity USING (pid)
                             WHERE waiting.relation='users'::regclass AND NOT waiting.granted
                               AND activity.query LIKE 'SELECT * FROM users WHERE username%')",
        )
        .await;
        for _ in 0..5 {
            let before = abuse_guard(&pool)
                .record_failure(AbuseAction::Login, &login_actors(&username))
                .await
                .unwrap();
            assert!(!before.is_pending());
        }
        accounts.rollback().await.unwrap();
        let outcome = attempt.await.unwrap();
        assert!(
            matches!(
                &outcome,
                HttpLoginOutcome::AbuseDenied(GuardError::Required(requirement))
                    if requirement.is_pending()
            ),
            "{password}"
        );
        assert_eq!(sessions(&pool, user_id).await, 0);
        assert_eq!(charged_failures(&pool, &username).await, 5);

        // The refusal left no record, so the same key works with a proof.
        let (_, intent) = login_intent(&username, password);
        let challenge = abuse_guard(&pool)
            .issue_v2(
                AbuseAction::Login,
                &format!("account:{username}"),
                &login_actors(&username),
                &intent,
            )
            .await
            .unwrap();
        let proof = solve(&challenge);
        let repository = repository(&pool, Arc::new(VerifierFailures::default()));
        let HttpLoginOutcome::Committed(response) =
            try_login_with(&repository, &username, password, KEY, Some(&proof))
                .await
                .unwrap()
        else {
            panic!("a login with an accepted proof must be judged");
        };
        let right = password == PASSWORD;
        assert_eq!(response.status, if right { 200 } else { 401 });
        assert_eq!(sessions(&pool, user_id).await, i64::from(right));
        assert_eq!(charged_failures(&pool, &username).await, 6);
    }
}

/// Ten wrong passwords at once: five are judged, the others only learn that
/// the budget is spent.
#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn parallel_logins_get_no_more_guesses_than_the_budget() {
    let pool = replay_pool().await;
    let (_, username) = login_user(&pool, "parallel").await;
    let repository = Arc::new(repository(&pool, Arc::new(VerifierFailures::default())));
    let mut guesses = tokio::task::JoinSet::new();
    for guess in 0..10 {
        let repository = Arc::clone(&repository);
        let username = username.clone();
        guesses.spawn(async move {
            let password = format!("wrong-password-{guess:04}");
            let key = format!("parallel-login-key-{guess:04}");
            loop {
                let outcome = try_login_with(&repository, &username, &password, &key, None)
                    .await
                    .unwrap();
                // Another reservation holds the capacity row; nothing ran.
                if !matches!(outcome, HttpLoginOutcome::Busy(_)) {
                    break outcome;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
    }
    let mut judged = 0;
    let mut refused = 0;
    for outcome in guesses.join_all().await {
        match outcome {
            HttpLoginOutcome::Committed(response) => {
                assert_eq!(response.status, 401);
                judged += 1;
            }
            HttpLoginOutcome::AbuseDenied(_) => refused += 1,
            HttpLoginOutcome::PasswordWorkOverloaded => panic!("password work is overloaded"),
            _ => panic!("unexpected outcome"),
        }
    }
    assert_eq!((judged, refused), (5, 5));
    assert_eq!(charged_failures(&pool, &username).await, 5);
}

fn solve(challenge: &northstar_abuse_policy::PowChallenge) -> PowProof {
    let work_factor = challenge.requirement.work_factor;
    let nonce = (0_u64..)
        .map(|nonce| nonce.to_string())
        .find(|nonce| {
            northstar_abuse_policy::verify_pow_nonce(&challenge.prefix, nonce, work_factor).is_ok()
        })
        .unwrap();
    PowProof {
        challenge_id: challenge.challenge_id,
        nonce,
    }
}
