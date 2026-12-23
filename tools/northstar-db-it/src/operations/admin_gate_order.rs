//! Every account-authority command takes the account-authority gate before
//! its command claim, API session or account rows (C9-05). Each race parks
//! two commands behind a transaction holding the gate, checks that neither
//! holds an account row or command claim while it waits, then releases them.
//! Before this order an HTTP status change held its actor's share lock and an
//! XEP-0133 command held its claim and actor while waiting for the gate, so
//! either could deadlock with the command that got the gate first.

use northstar_auth_application::account_admin::*;
use northstar_auth_core::api_session::ApiReadAuthority;
use northstar_auth_postgres::users::{lock_account_authority_gate_in_tx, ACCOUNT_AUTHORITY_GATE};
use northstar_operations_core::api_mutations::*;
use northstar_operations_postgres::admin_commands::*;
use northstar_workflows::account_admin_repository::PostgresAccountAdminRepository;
use northstar_workflows::admin_accounts::*;
use northstar_workflows::admin_mutations::AdminMutationStore;
use sha2::Digest;
use sqlx::{PgPool, Row};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

const DOMAIN: &str = "example.test";

struct Admin {
    id: Uuid,
    username: String,
    session: String,
}

async fn admin(pool: &PgPool, label: &str) -> Admin {
    let id = Uuid::new_v4();
    let username = format!("gate-{label}-{}", &id.simple().to_string()[..10]);
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin)
         VALUES($1,$2,'test-only-invalid',TRUE)",
    )
    .bind(id)
    .bind(&username)
    .execute(pool)
    .await
    .unwrap();
    let session = northstar_auth_postgres::users::create_api_session(pool, id, 1)
        .await
        .unwrap();
    Admin {
        id,
        username,
        session,
    }
}

async fn repository(pool: &PgPool) -> PostgresAccountAdminRepository {
    let cluster = northstar_cluster::ClusterManager::new(None, DOMAIN, None, None, None, None)
        .await
        .unwrap();
    let secret = Uuid::new_v4().simple().to_string();
    let keyring = Arc::new(
        northstar_operations_postgres::api_control::ApiControlKeyring::new(secret.as_bytes(), None)
            .unwrap(),
    );
    PostgresAccountAdminRepository::new(
        AdminMutationStore::new(pool.clone(), keyring, cluster.admission()),
        4_096,
        false,
    )
}

/// `PATCH /api/v1/admin/users/{target}` with `{"admin":true}`: a no-op for
/// an administrator target, so the race changes no authority.
async fn promote_again(
    repository: &PostgresAccountAdminRepository,
    actor: &Admin,
    target: Uuid,
) -> ApiMutationOutcome<StoredApiResponse> {
    let key = Uuid::new_v4().to_string();
    let admission = AdminMutationAdmission {
        authority: ApiReadAuthority {
            user_id: actor.id,
            auth_generation: 0,
            session_token: &actor.session,
        },
        idempotency: IdempotencyRequest {
            request_id: Uuid::new_v4(),
            actor_id: Some(actor.id),
            principal_scope: actor.id.as_bytes(),
            capacity_scope: actor.id.as_bytes(),
            target_scope: target.as_bytes(),
            principal_kind: ApiPrincipalKind::Admin,
            method: "PATCH",
            route: "/api/v1/admin/users/{id}",
            idempotency_key: &key,
            request_fingerprint: api_request_fingerprint("application/json", br#"{"admin":true}"#),
            ttl_seconds: 3600,
            lease_seconds: 180,
        },
    };
    repository
        .update_user(
            admission,
            target,
            UserStatusPatch {
                disabled: None,
                admin: Some(true),
            },
        )
        .await
        .unwrap()
}

fn assert_committed(outcome: &ApiMutationOutcome<StoredApiResponse>) {
    assert!(
        matches!(outcome, ApiMutationOutcome::Committed(response) if response.status == 200),
        "the status change must commit after waiting for the gate"
    );
}

/// One executing XEP-0133 command claim of `actor` for `node`.
struct Claim {
    token: zeroize::Zeroizing<String>,
    digest: Vec<u8>,
    node: &'static str,
}

impl Claim {
    async fn begin(pool: &PgPool, actor: &Admin, node: &'static str) -> Self {
        let owner = format!("{}@{DOMAIN}/console", actor.username);
        let bearer = create_admin_command_session(
            pool,
            actor.id,
            &owner,
            DOMAIN,
            0,
            node,
            "form",
            &crate::support::stream_credential(pool, actor.id, &owner, 0).await,
        )
        .await
        .unwrap()
        .expect("the test command session must be created");
        let digest = sha2::Sha256::digest(Uuid::new_v4().as_bytes()).to_vec();
        let token = match begin_admin_command_execution(
            pool,
            bearer.as_str(),
            actor.id,
            &owner,
            0,
            node,
            &digest,
        )
        .await
        .unwrap()
        {
            AdminCommandExecutionState::Started(claim) => claim.token,
            other => panic!("unexpected execution outcome: {other:?}"),
        };
        Self {
            token,
            digest,
            node,
        }
    }

    fn fence<'a>(&'a self, actor: &'a Admin) -> AdminCommandFence<'a> {
        AdminCommandFence {
            claim_token: self.token.as_str(),
            actor_id: actor.id,
            actor_username: &actor.username,
            actor_generation: 0,
            node: self.node,
            target_digest: &self.digest,
            result_payload: "<done/>",
        }
    }
}

async fn gate_waiters(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_catalog.pg_locks
          WHERE locktype='advisory' AND NOT granted AND objsubid=1
            AND database=(SELECT oid FROM pg_catalog.pg_database
                           WHERE datname=pg_catalog.current_database())
            AND ((classid::bigint<<32)|objid::bigint)=$1",
    )
    .bind(ACCOUNT_AUTHORITY_GATE)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Neither the accounts nor their command claims are locked by a command
/// that is still waiting for the gate.
async fn assert_unlocked(pool: &PgPool, accounts: &[Uuid]) {
    let mut probe = pool.begin().await.unwrap();
    let rows = sqlx::query("SELECT id FROM users WHERE id=ANY($1) FOR UPDATE NOWAIT")
        .bind(accounts)
        .fetch_all(&mut *probe)
        .await
        .expect("a command waiting for the gate must not hold an account row");
    assert_eq!(rows.len(), accounts.len());
    sqlx::query("SELECT id FROM admin_command_sessions WHERE owner_id=ANY($1) FOR UPDATE NOWAIT")
        .bind(accounts)
        .fetch_all(&mut *probe)
        .await
        .expect("a command waiting for the gate must not hold its command claim");
    probe.rollback().await.unwrap();
}

async fn wait_for_gate_waiters(pool: &PgPool, expected: i64, within: Duration) {
    let deadline = Instant::now() + within;
    loop {
        let waiting = gate_waiters(pool).await;
        assert!(waiting <= expected, "{waiting} commands wait for the gate");
        if waiting == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "only {waiting} of {expected} commands reached the gate before any other lock"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Run `first` and `second` while `observer` holds the gate. `second` starts
/// once `first` waits for the gate, so PostgreSQL grants the gate to `first`
/// first. The gate is released once both wait and neither holds a row of
/// `accounts` or a command claim.
async fn race<F: Future, S: Future>(
    observer: &PgPool,
    accounts: &[Uuid],
    first: F,
    second: S,
) -> (F::Output, S::Output) {
    let mut holder = observer.begin().await.unwrap();
    lock_account_authority_gate_in_tx(&mut holder)
        .await
        .unwrap();
    let (queued, first_queued) = tokio::sync::oneshot::channel::<()>();
    let release = async move {
        // The first command may hash a password before it reaches the gate.
        wait_for_gate_waiters(observer, 1, Duration::from_secs(30)).await;
        queued.send(()).unwrap();
        // XEP-0133 commands bound their lock waits at two seconds.
        wait_for_gate_waiters(observer, 2, Duration::from_secs(1)).await;
        assert_unlocked(observer, accounts).await;
        holder.commit().await.unwrap();
    };
    let queued_second = async move {
        first_queued.await.unwrap();
        second.await
    };
    let ((), first, second) = tokio::join!(release, first, queued_second);
    (first, second)
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn reciprocal_account_status_patches_queue_on_the_gate() {
    let pool = crate::support::operation_mutation_pool().await;
    let observer = crate::support::operation_mutation_pool().await;
    let repository = repository(&pool).await;
    let first = admin(&pool, "first").await;
    let second = admin(&pool, "second").await;

    let (left, right) = race(
        &observer,
        &[first.id, second.id],
        promote_again(&repository, &first, second.id),
        promote_again(&repository, &second, first.id),
    )
    .await;
    assert_committed(&left);
    assert_committed(&right);
    let generations: Vec<i64> =
        sqlx::query_scalar("SELECT auth_generation FROM users WHERE id=ANY($1)")
            .bind([first.id, second.id])
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        generations,
        [0, 0],
        "no-op status changes keep every session"
    );

    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind([first.id, second.id])
        .execute(&pool)
        .await
        .unwrap();
    observer.close().await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn xep_account_commands_queue_on_the_gate_before_their_claim() {
    let pool = crate::support::operation_mutation_pool().await;
    let observer = crate::support::operation_mutation_pool().await;
    let repository = repository(&pool).await;
    let xep = admin(&pool, "xep").await;
    let http = admin(&pool, "http").await;
    let accounts = [xep.id, http.id];

    // A batch command over the HTTP actor, while that actor changes the
    // command's actor. Re-enabling an enabled account changes nothing. The
    // batch is SERIALIZABLE and takes its snapshot when it starts waiting,
    // so it is queued first: a status change committed while it waited would
    // be a retryable serialization failure, not the deadlock fixed here.
    let claim = Claim::begin(
        &pool,
        &xep,
        "http://jabber.org/protocol/admin#reenable-user",
    )
    .await;
    let targets = [AdminAccountMutationTarget {
        id: http.id,
        username: http.username.clone(),
        exact_full_jid: None,
    }];
    let (batch, patch) = race(
        &observer,
        &accounts,
        mutate_admin_accounts_authorized(
            &northstar_workflows::roster::WorkflowRosterEffects,
            &pool,
            claim.fence(&xep),
            &targets,
            AdminAccountMutationAction::Reenable,
            DOMAIN,
        ),
        promote_again(&repository, &http, xep.id),
    )
    .await;
    assert!(matches!(
        batch.unwrap(),
        AdminBatchAccountWriteOutcome::Applied(_)
    ));
    assert_committed(&patch);

    // Replacing the administrator set with the current one changes nothing.
    let claim = Claim::begin(&pool, &xep, "http://jabber.org/protocol/admin#edit-admin").await;
    let current = sqlx::query("SELECT id,username FROM users WHERE is_admin AND NOT is_disabled")
        .fetch_all(&pool)
        .await
        .unwrap()
        .into_iter()
        .map(|row| AdminAccountIdentity {
            id: row.get("id"),
            username: row.get("username"),
        })
        .collect::<Vec<_>>();
    let (replace, patch) = race(
        &observer,
        &accounts,
        replace_admins_authorized(&pool, claim.fence(&xep), &current),
        promote_again(&repository, &http, xep.id),
    )
    .await;
    assert_eq!(replace.unwrap(), AdminAccountWriteOutcome::Applied);
    assert_committed(&patch);

    // Adding an account.
    let claim = Claim::begin(&pool, &xep, "http://jabber.org/protocol/admin#add-user").await;
    let added = format!("gate-added-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let (create, patch) = race(
        &observer,
        &accounts,
        create_admin_account_authorized(
            &pool,
            claim.fence(&xep),
            &added,
            "gate-order-test-password",
            northstar_auth_core::MIN_SCRAM_ITERATIONS,
            false,
        ),
        promote_again(&repository, &http, xep.id),
    )
    .await;
    assert_eq!(create.unwrap(), AdminCreateAccountOutcome::Created);
    assert_committed(&patch);

    // A password reset locks its actor and then its target, and the status
    // change locks both rows in UUID order: behind the gate they no longer
    // cross. The reset is queued first and revokes its target's sessions, so
    // the target's status change is then refused as stale authority.
    let claim = Claim::begin(
        &pool,
        &http,
        "http://jabber.org/protocol/admin#change-user-password",
    )
    .await;
    let target = AdminAccountIdentity {
        id: xep.id,
        username: xep.username.clone(),
    };
    let (reset, patch) = race(
        &observer,
        &accounts,
        reset_admin_account_password_authorized(
            &pool,
            claim.fence(&http),
            &target,
            "gate-order-reset-password",
            northstar_auth_core::MIN_SCRAM_ITERATIONS,
            false,
            &format!("{}@{DOMAIN}", xep.username),
        ),
        promote_again(&repository, &xep, http.id),
    )
    .await;
    assert_eq!(reset.unwrap(), AdminAccountWriteOutcome::Applied);
    assert!(matches!(
        patch,
        ApiMutationOutcome::Rejected(ApiMutationRejection::Forbidden)
    ));

    sqlx::query("DELETE FROM users WHERE id=ANY($1) OR username=$2")
        .bind(accounts)
        .bind(&added)
        .execute(&pool)
        .await
        .unwrap();
    observer.close().await;
    pool.close().await;
}
