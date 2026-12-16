//! Migration 0223 moves every runtime write and row lock on
//! `abuse_key_deployments` and `abuse_key_deployment_history` behind
//! capability functions. Runtime keeps only SELECT on the tables, so these
//! tests call the routines directly with the arguments a compromised runtime
//! could choose, and pin the invariants the routines now own: one transition
//! at a time under the deployment lock, the epoch and key fences, the
//! retirement deadline and the reference fence on the previous key.

use sqlx::{PgConnection, Postgres, Transaction};
use std::time::Duration;
use uuid::Uuid;

const OLD: &str = "dbit-key-0223-aa";
const NEW: &str = "dbit-key-0223-bb";
const WRONG: &str = "dbit-key-0223-cc";

fn domain() -> String {
    format!(
        "keys-{}.example.test",
        &Uuid::new_v4().simple().to_string()[..12]
    )
}

async fn initialize(
    connection: &mut PgConnection,
    domain: &str,
    epoch: i64,
    current: &str,
    previous: Option<&str>,
    retire_previous: bool,
    overlap_seconds: i64,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_abuse_key_deployment_initialize($1,$2,$3,$4,$5,$6)")
        .bind(domain)
        .bind(epoch)
        .bind(current)
        .bind(previous)
        .bind(retire_previous)
        .bind(overlap_seconds)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn begin_overlap(
    connection: &mut PgConnection,
    domain: &str,
    epoch: i64,
    current: &str,
    previous: &str,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_abuse_key_deployment_begin_overlap($1,$2,$3,$4)")
        .bind(domain)
        .bind(epoch)
        .bind(current)
        .bind(previous)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn begin_retirement(
    connection: &mut PgConnection,
    domain: &str,
    epoch: i64,
    current: &str,
    previous: &str,
    overlap_seconds: i64,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_abuse_key_deployment_begin_retirement($1,$2,$3,$4,$5)")
        .bind(domain)
        .bind(epoch)
        .bind(current)
        .bind(previous)
        .bind(overlap_seconds)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn finish_overlap(
    connection: &mut PgConnection,
    domain: &str,
    epoch: i64,
    current: &str,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_abuse_key_deployment_finish_overlap($1,$2,$3)")
        .bind(domain)
        .bind(epoch)
        .bind(current)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn locked_phase(connection: &mut PgConnection, domain: &str) -> Option<(i64, String)> {
    sqlx::query_as("SELECT epoch, phase FROM northstar_abuse_key_deployment_lock($1)")
        .bind(domain)
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
}

async fn history(connection: &mut PgConnection, domain: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT phase FROM abuse_key_deployment_history
          WHERE xmpp_domain=$1 ORDER BY sequence",
    )
    .bind(domain)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
}

async fn finished_within<T>(handle: &tokio::task::JoinHandle<T>, wait: Duration) -> bool {
    tokio::time::sleep(wait).await;
    handle.is_finished()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_key_capabilities_walk_bootstrap_overlap_and_retirement_with_null_and_false() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut connection = pool.acquire().await.unwrap();
    let domain = domain();

    // Invalid input is NULL; nothing exists yet, so nothing is locked.
    assert_eq!(
        initialize(&mut connection, &domain, 1, "short", None, false, 30).await,
        None
    );
    assert_eq!(
        initialize(&mut connection, &domain, 1, OLD, None, true, 30).await,
        None
    );
    assert_eq!(
        initialize(&mut connection, &domain, 1, OLD, Some(OLD), false, 30).await,
        None
    );
    assert_eq!(
        initialize(&mut connection, &domain, 1, OLD, None, false, 0).await,
        None
    );
    assert_eq!(locked_phase(&mut connection, &domain).await, None);

    assert_eq!(
        initialize(&mut connection, &domain, 1, OLD, None, false, 30).await,
        Some(true)
    );
    // A second bootstrap cannot replace the authority.
    assert_eq!(
        initialize(&mut connection, &domain, 7, WRONG, None, false, 30).await,
        Some(false)
    );
    assert_eq!(
        locked_phase(&mut connection, &domain).await,
        Some((1, "stable".to_owned()))
    );

    // The overlap needs exactly the next epoch and the current key as its
    // previous key, and a stable authority.
    assert_eq!(
        begin_overlap(&mut connection, &domain, 3, NEW, OLD).await,
        Some(false)
    );
    assert_eq!(
        begin_overlap(&mut connection, &domain, 2, NEW, WRONG).await,
        Some(false)
    );
    assert_eq!(
        begin_overlap(&mut connection, &domain, 2, NEW, NEW).await,
        None
    );
    assert_eq!(
        begin_retirement(&mut connection, &domain, 1, OLD, WRONG, 1).await,
        Some(false)
    );
    assert_eq!(
        begin_overlap(&mut connection, &domain, 2, NEW, OLD).await,
        Some(true)
    );
    assert_eq!(
        begin_overlap(&mut connection, &domain, 2, NEW, OLD).await,
        Some(false)
    );
    assert_eq!(
        finish_overlap(&mut connection, &domain, 2, NEW).await,
        Some(false)
    );

    // Sealing needs this overlap's epoch and keys.
    assert_eq!(
        begin_retirement(&mut connection, &domain, 2, NEW, WRONG, 1).await,
        Some(false)
    );
    assert_eq!(
        begin_retirement(&mut connection, &domain, 2, NEW, OLD, 1).await,
        Some(true)
    );
    // The deadline has not passed yet.
    assert_eq!(
        finish_overlap(&mut connection, &domain, 2, NEW).await,
        Some(false)
    );
    tokio::time::sleep(Duration::from_millis(1_200)).await;

    // A live durable row that still names the previous key blocks retirement.
    let actor = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(actor)
        .bind(format!("key-fence-{}", actor.simple()))
        .execute(&mut *connection)
        .await
        .unwrap();
    let admission_key = [*Uuid::new_v4().as_bytes(), *Uuid::new_v4().as_bytes()].concat();
    sqlx::query(
        "INSERT INTO abuse_message_admissions
             (admission_key, key_id, actor_id, capacity_shard, payload_mac,
              state, lease_token, lease_expires_at, expires_at)
         VALUES ($1, $2, $3, (get_byte($1, 8) % 64)::smallint, $1, 'pending',
                 gen_random_uuid(), clock_timestamp() + INTERVAL '1 minute',
                 clock_timestamp() + INTERVAL '30 minutes')",
    )
    .bind(&admission_key)
    .bind(OLD)
    .bind(actor)
    .execute(&mut *connection)
    .await
    .unwrap();
    assert_eq!(
        finish_overlap(&mut connection, &domain, 2, WRONG).await,
        Some(false)
    );
    assert_eq!(
        finish_overlap(&mut connection, &domain, 2, NEW).await,
        Some(false)
    );
    sqlx::query("DELETE FROM abuse_message_admissions WHERE admission_key=$1")
        .bind(&admission_key)
        .execute(&mut *connection)
        .await
        .unwrap();
    assert_eq!(
        finish_overlap(&mut connection, &domain, 2, NEW).await,
        Some(true)
    );
    assert_eq!(
        locked_phase(&mut connection, &domain).await,
        Some((2, "stable".to_owned()))
    );
    assert_eq!(
        history(&mut connection, &domain).await,
        ["stable", "overlap", "retiring", "stable"]
    );

    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(actor)
        .execute(&mut *connection)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_key_transition_waits_for_the_deployment_lock_and_then_sees_its_outcome() {
    let pool = crate::support::operation_mutation_pool().await;
    let domain = domain();
    let mut setup = pool.acquire().await.unwrap();
    assert_eq!(
        initialize(&mut setup, &domain, 1, OLD, None, false, 30).await,
        Some(true)
    );
    drop(setup);

    // The holder locks the authority as a reconciliation does, then begins
    // the overlap.  A contender asking for the same overlap queues behind the
    // deployment lock and then finds it already begun.
    let mut holder = pool.begin().await.unwrap();
    assert_eq!(
        locked_phase(&mut holder, &domain).await,
        Some((1, "stable".to_owned()))
    );
    let contender_pool = pool.clone();
    let contender_domain = domain.clone();
    let contender = tokio::spawn(async move {
        let mut contender: Transaction<'static, Postgres> = contender_pool.begin().await.unwrap();
        let began = begin_overlap(&mut contender, &contender_domain, 2, NEW, OLD).await;
        contender.commit().await.unwrap();
        began
    });
    assert!(
        !finished_within(&contender, Duration::from_millis(500)).await,
        "a transition must wait for the deployment lock"
    );
    assert_eq!(
        begin_overlap(&mut holder, &domain, 2, NEW, OLD).await,
        Some(true)
    );
    holder.commit().await.unwrap();
    let began = tokio::time::timeout(Duration::from_secs(10), contender)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(began, Some(false));

    let mut connection = pool.acquire().await.unwrap();
    assert_eq!(
        history(&mut connection, &domain).await,
        ["stable", "overlap"]
    );
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_key_concurrent_bootstraps_establish_exactly_one_authority() {
    let pool = crate::support::operation_mutation_pool().await;
    let domain = domain();
    let mut attempts = Vec::new();
    for current in [OLD, NEW, WRONG, OLD] {
        let pool = pool.clone();
        let domain = domain.clone();
        attempts.push(tokio::spawn(async move {
            let mut transaction = pool.begin().await.unwrap();
            let initialized =
                initialize(&mut transaction, &domain, 1, current, None, false, 30).await;
            transaction.commit().await.unwrap();
            initialized
        }));
    }
    let mut outcomes = Vec::new();
    for attempt in attempts {
        outcomes.push(
            tokio::time::timeout(Duration::from_secs(10), attempt)
                .await
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| **outcome == Some(true))
            .count(),
        1
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| **outcome == Some(false))
            .count(),
        3
    );
    let mut connection = pool.acquire().await.unwrap();
    assert_eq!(history(&mut connection, &domain).await, ["stable"]);
}
