//! Migration 0238 binds the account owner's own REST capabilities to the
//! caller's API session bearer: the API password change, the recovery
//! generation, the passkey registration challenge, registration and removal,
//! the exact-bearer session hold and the four OMEMO recovery mutations took
//! the session digest before, and now take the bearer and hash it in the
//! database. Runtime can read every account's id, generation and session
//! digest, so these tests call the routines directly with the arguments a
//! compromised runtime could choose.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::support::{fixture_bearer, issue_fixture_session};

/// One call of a migration 0238 capability. Each answers differently when
/// the binding refuses than when it admits the owner.
#[derive(Clone, Copy, Debug)]
enum Capability {
    HoldShared,
    HoldExclusive,
    OmemoSeal,
    OmemoConsume,
    OmemoRevoke,
    OmemoPrepare,
    PasskeyChallenge,
    PasskeyRegister,
    PasskeyRemove(Uuid),
    RecoveryGeneration,
    PasswordChange,
}

/// The capabilities an admitted call leaves callable again with the same
/// bearer and generation: the recovery mutations find no such transfer.
const REPEATABLE: [Capability; 5] = [
    Capability::HoldShared,
    Capability::HoldExclusive,
    Capability::OmemoSeal,
    Capability::OmemoConsume,
    Capability::OmemoRevoke,
];

/// The capabilities an admitted call changes something for, in an order in
/// which each still finds the account at the generation it was given: the
/// last three advance the generation, and the last two end every session.
const ONE_SHOT: [Capability; 3] = [
    Capability::OmemoPrepare,
    Capability::PasskeyChallenge,
    Capability::PasskeyRegister,
];

async fn account(pool: &PgPool, prefix: &str) -> (Uuid, i64) {
    let id = Uuid::new_v4();
    let generation = sqlx::query_scalar(
        "INSERT INTO users(id,username,password_hash,is_admin,is_disabled)
         VALUES($1,$2,'test-only',FALSE,FALSE) RETURNING auth_generation",
    )
    .bind(id)
    .bind(format!("{prefix}-{}", &id.simple().to_string()[..12]))
    .fetch_one(pool)
    .await
    .unwrap();
    issue_fixture_session(pool, id).await;
    (id, generation)
}

/// One passkey of `user`, written as the owning fixture role.
async fn passkey(pool: &PgPool, user: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO webauthn_credentials(user_id,credential_id,credential,label)
         VALUES($1,$2,'{}'::jsonb,'fixture') RETURNING id",
    )
    .bind(user)
    .bind(Uuid::new_v4().as_bytes().to_vec())
    .fetch_one(pool)
    .await
    .unwrap()
}

fn digest() -> Vec<u8> {
    Uuid::new_v4().as_bytes().repeat(2)
}

async fn admitted(
    connection: &mut PgConnection,
    capability: Capability,
    actor: Uuid,
    generation: i64,
    bearer: Option<&str>,
) -> bool {
    match capability {
        Capability::HoldShared | Capability::HoldExclusive => {
            sqlx::query_scalar::<_, bool>("SELECT northstar_api_session_hold($1,$2,$3)")
                .bind(actor)
                .bind(bearer)
                .bind(matches!(capability, Capability::HoldExclusive))
                .fetch_one(&mut *connection)
                .await
                .unwrap()
        }
        // No such transfer: an admitted owner learns only that it is
        // missing; NULL is the refusal.
        Capability::OmemoSeal => sqlx::query_scalar::<_, Option<String>>(
            "SELECT northstar_omemo_recovery_seal($1,$2,$3,$4,$5)",
        )
        .bind(actor)
        .bind(generation)
        .bind(bearer)
        .bind(Uuid::new_v4())
        .bind(digest())
        .fetch_one(&mut *connection)
        .await
        .unwrap()
        .is_some(),
        Capability::OmemoConsume => sqlx::query_scalar::<_, Option<String>>(
            "SELECT northstar_omemo_recovery_consume($1,$2,$3,$4,$5,$6)",
        )
        .bind(actor)
        .bind(generation)
        .bind(bearer)
        .bind(Uuid::new_v4())
        .bind(digest())
        .bind(digest())
        .fetch_one(&mut *connection)
        .await
        .unwrap()
        .is_some(),
        Capability::OmemoRevoke => sqlx::query_scalar::<_, Option<String>>(
            "SELECT northstar_omemo_recovery_revoke($1,$2,$3,$4)",
        )
        .bind(actor)
        .bind(generation)
        .bind(bearer)
        .bind(Uuid::new_v4())
        .fetch_one(&mut *connection)
        .await
        .unwrap()
        .is_some(),
        Capability::OmemoPrepare => sqlx::query_scalar::<_, Option<String>>(
            "SELECT northstar_omemo_recovery_prepare($1,$2,$3,$4,1,$5)",
        )
        .bind(actor)
        .bind(generation)
        .bind(bearer)
        .bind(Uuid::new_v4())
        .bind(digest())
        .fetch_one(&mut *connection)
        .await
        .unwrap()
        .is_some(),
        Capability::PasskeyChallenge => sqlx::query_scalar::<_, Option<Uuid>>(
            "SELECT northstar_passkey_challenge($1,$2,'register',$3,'{}'::jsonb)",
        )
        .bind(actor)
        .bind(generation)
        .bind(bearer)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
        .is_some(),
        Capability::PasskeyRegister => sqlx::query_scalar::<_, Option<Uuid>>(
            "SELECT northstar_passkey_register($1,$2,$3,$4,'{}'::jsonb,'binding')",
        )
        .bind(actor)
        .bind(generation)
        .bind(bearer)
        .bind(Uuid::new_v4().as_bytes().to_vec())
        .fetch_one(&mut *connection)
        .await
        .unwrap()
        .is_some(),
        Capability::PasskeyRemove(id) => {
            sqlx::query_scalar::<_, Option<i64>>("SELECT northstar_passkey_remove($1,$2,$3,$4)")
                .bind(actor)
                .bind(generation)
                .bind(bearer)
                .bind(id)
                .fetch_one(&mut *connection)
                .await
                .unwrap()
                .is_some()
        }
        Capability::RecoveryGeneration => sqlx::query_scalar::<_, Option<i64>>(
            "SELECT northstar_user_consume_recovery_generation($1,$2,$3)",
        )
        .bind(actor)
        .bind(generation)
        .bind(bearer)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
        .is_some(),
        // Well-formed replacement credentials; the account's verifier is the
        // fixture's 'test-only'.
        Capability::PasswordChange => sqlx::query_scalar::<_, bool>(
            "SELECT northstar_user_change_password_api(
                 $1,'test-only',$2,$3,$4,$5,4096,$6,$6,NULL,NULL,NULL,NULL,NULL)",
        )
        .bind(actor)
        .bind(generation)
        .bind(bearer)
        .bind(format!("$argon2id$v=19$m=19456,t=2,p=1${}", "A".repeat(40)))
        .bind(Uuid::new_v4().as_bytes().to_vec())
        .bind(digest())
        .fetch_one(&mut *connection)
        .await
        .unwrap(),
    }
}

async fn stored_digest_hex(connection: &mut PgConnection, user: Uuid) -> String {
    sqlx::query_scalar("SELECT encode(token_hash,'hex') FROM api_sessions WHERE user_id=$1 LIMIT 1")
        .bind(user)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn current_generation(connection: &mut PgConnection, user: Uuid) -> i64 {
    sqlx::query_scalar("SELECT auth_generation FROM users WHERE id=$1")
        .bind(user)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn wait_for_ungranted(connection: &mut PgConnection) -> bool {
    for _ in 0..100 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks
                            WHERE locktype='transactionid' AND NOT granted)",
        )
        .fetch_one(&mut *connection)
        .await
        .unwrap();
        if waiting {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn owner_capabilities_refuse_a_forged_digest_foreign_or_expired_bearer() {
    let pool = crate::support::operation_mutation_pool().await;
    let (owner, generation) = account(&pool, "owner-binding").await;
    let (other, other_generation) = account(&pool, "owner-binding-other").await;
    let (expired, expired_generation) = account(&pool, "owner-binding-expired").await;
    let (disabled, disabled_generation) = account(&pool, "owner-binding-disabled").await;
    sqlx::query(
        "UPDATE api_sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE user_id=$1",
    )
    .bind(expired)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(disabled)
        .execute(&pool)
        .await
        .unwrap();
    let owner_key = passkey(&pool, owner).await;
    let mut keys = vec![(owner, owner_key)];
    for user in [other, expired, disabled] {
        keys.push((user, passkey(&pool, user).await));
    }
    let mut connection = pool.acquire().await.unwrap();

    let forged = "A".repeat(64);
    let digest = stored_digest_hex(&mut connection, owner).await;
    assert_eq!(digest.len(), 64);
    let short = fixture_bearer(owner)[..63].to_owned();
    let other_bearer = fixture_bearer(other);
    let every = REPEATABLE
        .into_iter()
        .chain(ONE_SHOT)
        .chain([
            Capability::PasskeyRemove(owner_key),
            Capability::RecoveryGeneration,
            Capability::PasswordChange,
        ])
        .collect::<Vec<_>>();
    for capability in &every {
        let capability = *capability;
        // No bearer, a malformed or made-up one, the digest runtime can read
        // written as a bearer, and another account's live bearer do not act
        // for this owner.
        for bearer in [
            None,
            Some(short.as_str()),
            Some(forged.as_str()),
            Some(digest.as_str()),
            Some(other_bearer.as_str()),
        ] {
            assert!(
                !admitted(&mut connection, capability, owner, generation, bearer).await,
                "{capability:?} {bearer:?}"
            );
        }
        // This owner's bearer does not act for the other account.
        let crossed = match capability {
            Capability::PasskeyRemove(_) => Capability::PasskeyRemove(keys[1].1),
            other => other,
        };
        assert!(
            !admitted(
                &mut connection,
                crossed,
                other,
                other_generation,
                Some(&fixture_bearer(owner))
            )
            .await,
            "{capability:?} crossed"
        );
        // An expired session and a disabled account's live session are
        // refused. The hold only names a live session: its callers lock the
        // enabled account first.
        for (index, (actor, actor_generation)) in [
            (expired, expired_generation),
            (disabled, disabled_generation),
        ]
        .into_iter()
        .enumerate()
        {
            if actor == disabled
                && matches!(
                    capability,
                    Capability::HoldShared | Capability::HoldExclusive
                )
            {
                continue;
            }
            let own = match capability {
                Capability::PasskeyRemove(_) => Capability::PasskeyRemove(keys[index + 2].1),
                other => other,
            };
            assert!(
                !admitted(
                    &mut connection,
                    own,
                    actor,
                    actor_generation,
                    Some(&fixture_bearer(actor))
                )
                .await,
                "{capability:?} {actor}"
            );
        }
    }
    // Nothing above changed an account, a key or a session.
    let (generations, keys_left, sessions, challenges, transfers): (i64, i64, i64, i64, i64) =
        sqlx::query_as(
            "SELECT (SELECT sum(auth_generation)::bigint FROM users WHERE id=ANY($1)),
                    (SELECT count(*) FROM webauthn_credentials WHERE user_id=ANY($1)),
                    (SELECT count(*) FROM api_sessions WHERE user_id=ANY($1)),
                    (SELECT count(*) FROM webauthn_challenges WHERE user_id=ANY($1)),
                    (SELECT count(*) FROM omemo_recovery_transfers WHERE user_id=ANY($1))",
        )
        .bind(vec![owner, other, expired, disabled])
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    assert_eq!(
        (generations, keys_left, sessions, challenges, transfers),
        (
            generation + other_generation + expired_generation + disabled_generation,
            4,
            4,
            0,
            0
        )
    );

    // The owner's own live bearer passes every capability. The recovery
    // generation, the key removal and the password change each advance the
    // generation; the last two also end every session.
    let bearer = fixture_bearer(owner);
    for capability in REPEATABLE.into_iter().chain(ONE_SHOT) {
        assert!(
            admitted(
                &mut connection,
                capability,
                owner,
                generation,
                Some(&bearer)
            )
            .await,
            "{capability:?}"
        );
    }
    assert!(
        admitted(
            &mut connection,
            Capability::RecoveryGeneration,
            owner,
            generation,
            Some(&bearer)
        )
        .await
    );
    assert_eq!(
        current_generation(&mut connection, owner).await,
        generation + 1
    );
    assert!(
        admitted(
            &mut connection,
            Capability::PasskeyRemove(owner_key),
            owner,
            generation + 1,
            Some(&bearer)
        )
        .await
    );
    assert!(
        !admitted(
            &mut connection,
            Capability::HoldShared,
            owner,
            generation,
            Some(&bearer)
        )
        .await
    );
    issue_fixture_session(&mut *connection, owner).await;
    assert!(
        admitted(
            &mut connection,
            Capability::PasswordChange,
            owner,
            generation + 2,
            Some(&bearer)
        )
        .await
    );
    assert_eq!(
        current_generation(&mut connection, owner).await,
        generation + 3
    );
    // The other accounts kept their keys and sessions.
    let (keys_left, sessions): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM webauthn_credentials WHERE user_id=ANY($1)),
                (SELECT count(*) FROM api_sessions WHERE user_id=ANY($1))",
    )
    .bind(vec![other, expired, disabled])
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!((keys_left, sessions), (3, 3));
}

/// Every owner capability holds the owner's session until commit: a logout
/// that starts after the capability waits for it, and one already in
/// progress makes the capability wait and then refuse.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn concurrent_logout_waits_for_or_refuses_the_owner_capabilities() {
    let pool = crate::support::operation_mutation_pool().await;
    let (owner, generation) = account(&pool, "owner-binding-race").await;
    let bearer = fixture_bearer(owner);
    let digest = northstar_auth_core::api_session::BearerDigest::of(&bearer)
        .as_bytes()
        .to_vec();
    let mut probe = pool.acquire().await.unwrap();
    for capability in [
        Capability::HoldShared,
        Capability::OmemoRevoke,
        Capability::PasskeyChallenge,
    ] {
        // 1. The capability first: the logout waits for its session lock.
        let mut first = pool.begin().await.unwrap();
        assert!(
            admitted(&mut first, capability, owner, generation, Some(&bearer)).await,
            "{capability:?}"
        );
        let logout_pool = pool.clone();
        let logout_digest = digest.clone();
        let logout = tokio::spawn(async move {
            let mut tx = logout_pool.begin().await.unwrap();
            let ended: bool = sqlx::query_scalar("SELECT northstar_api_session_logout($1,$2)")
                .bind(logout_digest)
                .bind(Uuid::new_v4())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            ended
        });
        assert!(
            wait_for_ungranted(&mut probe).await,
            "the logout never waited for {capability:?}"
        );
        first.commit().await.unwrap();
        assert!(logout.await.unwrap());
        assert!(
            !admitted(&mut probe, capability, owner, generation, Some(&bearer)).await,
            "{capability:?} after logout"
        );

        // 2. A logout in progress: the capability waits, then refuses.
        issue_fixture_session(&mut *probe, owner).await;
        let mut revoking = pool.begin().await.unwrap();
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT northstar_api_session_logout($1,$2)")
                .bind(&digest)
                .bind(Uuid::new_v4())
                .fetch_one(&mut *revoking)
                .await
                .unwrap()
        );
        let waiting_pool = pool.clone();
        let waiting_bearer = bearer.clone();
        let waiting = tokio::spawn(async move {
            let mut tx = waiting_pool.begin().await.unwrap();
            let admitted = admitted(
                &mut tx,
                capability,
                owner,
                generation,
                Some(&waiting_bearer),
            )
            .await;
            tx.rollback().await.unwrap();
            admitted
        });
        assert!(
            wait_for_ungranted(&mut probe).await,
            "{capability:?} never waited for the uncommitted logout"
        );
        revoking.commit().await.unwrap();
        assert!(!waiting.await.unwrap(), "{capability:?}");
        issue_fixture_session(&mut *probe, owner).await;
    }
}
