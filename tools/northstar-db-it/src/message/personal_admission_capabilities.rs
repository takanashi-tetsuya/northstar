//! The migration 0187 personal message admission capabilities hold their
//! invariants against any caller, not only the Rust adapter: runtime has no
//! other way to write or lock `personal_message_admissions`, so each test
//! calls the routines directly with the arguments a compromised runtime could
//! choose. Rows a test needs in a state the capabilities never write, such as
//! legacy evidence or an old tombstone, are written as the fixture schema
//! owner. Every test runs in one transaction it rolls back.

use sqlx::PgConnection;
use uuid::Uuid;

const KEY: &str = "ci_key_012345678";

async fn account(connection: &mut PgConnection, prefix: &str) -> (Uuid, String) {
    let user = Uuid::new_v4();
    let username = format!("{prefix}-{}", &user.simple().to_string()[..10]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user)
        .bind(&username)
        .execute(&mut *connection)
        .await
        .unwrap();
    (user, username)
}

async fn spooled(connection: &mut PgConnection, user: Uuid) -> Uuid {
    let message = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO offline_messages(id,recipient_id,sender_jid,stanza,encrypted)
         VALUES($1,$2,'peer@remote.test','<message/>',FALSE)",
    )
    .bind(message)
    .bind(user)
    .execute(&mut *connection)
    .await
    .unwrap();
    message
}

fn digest() -> Vec<u8> {
    let mut identity = Uuid::new_v4().as_bytes().to_vec();
    identity.extend_from_slice(Uuid::new_v4().as_bytes());
    identity
}

/// The arguments of one `northstar_personal_admission_claim` call.
#[derive(Clone)]
struct Claim {
    id: Uuid,
    kind: Option<String>,
    actor_raw: Option<String>,
    actor: Option<String>,
    target: Option<String>,
    value: Option<String>,
    digest: Option<Vec<u8>>,
    key_id: Option<String>,
    mac: Option<Vec<u8>>,
    offline_message: Option<Uuid>,
}

impl Claim {
    fn new(actor: &str, target: &str, offline_message: Uuid) -> Self {
        Self {
            id: Uuid::new_v4(),
            kind: Some("local-origin".to_owned()),
            actor_raw: Some(format!("{actor}/console")),
            actor: Some(actor.to_owned()),
            target: Some(target.to_owned()),
            value: Some(format!("origin-{}", Uuid::new_v4().simple())),
            digest: Some(digest()),
            key_id: Some(KEY.to_owned()),
            mac: Some(vec![1; 32]),
            offline_message: Some(offline_message),
        }
    }
}

/// Whether the claim admitted, the admission it names, and the stored
/// identity value, key and authenticator of a conflicting row.
type Claimed = (
    bool,
    Uuid,
    Option<String>,
    Option<String>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

async fn claim(connection: &mut PgConnection, request: &Claim) -> Vec<Claimed> {
    sqlx::query_as(
        "SELECT admitted,admission_id,stored_value,stored_key_id,stored_mac,
                stored_legacy_digest
           FROM northstar_personal_admission_claim(
                $1,$2,$3,$4,$5,$6,$7,$8,$9,NULL,NULL,$10,NULL)",
    )
    .bind(request.id)
    .bind(request.kind.as_deref())
    .bind(request.actor_raw.as_deref())
    .bind(request.actor.as_deref())
    .bind(request.target.as_deref())
    .bind(request.value.as_deref())
    .bind(request.digest.as_deref())
    .bind(request.key_id.as_deref())
    .bind(request.mac.as_deref())
    .bind(request.offline_message)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
}

async fn admitted(connection: &mut PgConnection, request: &Claim) -> Uuid {
    let rows = claim(connection, request).await;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].0, "a fresh identity must be admitted");
    rows[0].1
}

async fn exists(connection: &mut PgConnection, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM personal_message_admissions WHERE id=$1)")
        .bind(id)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

/// The stored key, authenticator and legacy digest of one admission.
type Evidence = (Option<String>, Option<Vec<u8>>, Option<Vec<u8>>);

async fn evidence(connection: &mut PgConnection, id: Uuid) -> Evidence {
    sqlx::query_as(
        "SELECT payload_key_id::text,payload_mac,payload_digest
           FROM personal_message_admissions WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn upgrade(
    connection: &mut PgConnection,
    id: Uuid,
    legacy: &[u8],
    key_id: &str,
    mac: &[u8],
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_personal_admission_upgrade_legacy($1,$2,$3,$4)")
        .bind(id)
        .bind(legacy)
        .bind(key_id)
        .bind(mac)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

/// An administrator delete-user fence a compromised runtime could forge.
struct Fence<'a> {
    token: &'a str,
    actor: Option<Uuid>,
    actor_username: &'a str,
}

async fn release(
    connection: &mut PgConnection,
    user: Uuid,
    account: &str,
    fence: Option<&Fence<'_>>,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_personal_admissions_release_account($1,$2,$3,$4,$5,$6,$7)")
        .bind(user)
        .bind(account)
        .bind(fence.map(|fence| fence.token))
        .bind(fence.and_then(|fence| fence.actor))
        .bind(fence.map(|fence| fence.actor_username))
        .bind(fence.map(|_| 0_i64))
        .bind(fence.map(|_| vec![7_u8; 32]))
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn expire(
    connection: &mut PgConnection,
    cutoff: Option<&str>,
    limit: Option<i64>,
) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT northstar_personal_admissions_expire(
                clock_timestamp()+($1::text)::interval,$2)",
    )
    .bind(cutoff)
    .bind(limit)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

/// A keyed admission written by the owner whose projections ended at
/// `completed`, as the projection triggers leave a delivered message.
async fn tombstone(
    connection: &mut PgConnection,
    completed: &str,
    offline_message: Option<Uuid>,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO personal_message_admissions(
             id,identity_kind,actor_scope_raw,actor_scope,target_scope,
             identity_value,identity_digest,payload_key_id,payload_mac,
             offline_message_id,delivery_completed_at)
         VALUES($1,'local-origin','a@tomb.test/r','a@tomb.test','b@tomb.test',
             $2,$3,$4,$5,$6,clock_timestamp()+($7::text)::interval)",
    )
    .bind(id)
    .bind(format!("tomb-{}", id.simple()))
    .bind(digest())
    .bind(KEY)
    .bind(vec![2_u8; 32])
    .bind(offline_message)
    .bind(completed)
    .execute(&mut *connection)
    .await
    .unwrap();
    id
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn an_identity_is_admitted_once_and_a_replay_returns_the_stored_row() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (user, _) = account(tx, "personal-claim").await;
    let message = spooled(tx, user).await;

    let original = Claim::new("alice@example.test", "bob@example.test", message);
    let id = admitted(tx, &original).await;
    assert_eq!(id, original.id);

    // A replay under another id and value names the original row; the
    // caller, not the database, decides whether it is the same message.
    let replay = Claim {
        id: Uuid::new_v4(),
        value: Some("another-value".to_owned()),
        mac: Some(vec![9; 32]),
        ..original.clone()
    };
    assert_eq!(
        claim(tx, &replay).await,
        [(
            false,
            original.id,
            original.value.clone(),
            Some(KEY.to_owned()),
            Some(vec![1; 32]),
            None
        )]
    );
    assert!(!exists(tx, replay.id).await);

    // The same digest under another kind or scope is another identity.
    let remote = Claim {
        id: Uuid::new_v4(),
        kind: Some("remote-stanza".to_owned()),
        ..original.clone()
    };
    assert_eq!(admitted(tx, &remote).await, remote.id);
    let other_target = Claim {
        id: Uuid::new_v4(),
        target: Some("carol@example.test".to_owned()),
        ..original.clone()
    };
    assert_eq!(admitted(tx, &other_target).await, other_target.id);

    let fresh = || Claim::new("alice@example.test", "bob@example.test", message);
    let refused = [
        Claim {
            kind: Some("groupchat".to_owned()),
            ..fresh()
        },
        Claim {
            actor_raw: Some(String::new()),
            ..fresh()
        },
        Claim {
            actor: Some("a".repeat(3072)),
            ..fresh()
        },
        Claim {
            target: None,
            ..fresh()
        },
        Claim {
            value: Some("v".repeat(1025)),
            ..fresh()
        },
        Claim {
            digest: Some(vec![3; 31]),
            ..fresh()
        },
        Claim {
            key_id: Some("ci_key_01234567".to_owned()),
            ..fresh()
        },
        Claim {
            key_id: Some("ci key 012345678".to_owned()),
            ..fresh()
        },
        Claim {
            mac: Some(vec![1; 33]),
            ..fresh()
        },
        Claim {
            offline_message: None,
            ..fresh()
        },
    ];
    for request in &refused {
        assert!(claim(tx, request).await.is_empty());
        assert!(!exists(tx, request.id).await);
    }
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn only_the_exact_legacy_digest_upgrades_an_admission() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (user, _) = account(tx, "personal-legacy").await;
    let message = spooled(tx, user).await;

    // Evidence written before migration 0104 keyed it.
    let id = Uuid::new_v4();
    let legacy = digest();
    sqlx::query(
        "INSERT INTO personal_message_admissions(
             id,identity_kind,actor_scope_raw,actor_scope,target_scope,
             identity_value,identity_digest,payload_digest,offline_message_id)
         VALUES($1,'local-origin','a@legacy.test/r','a@legacy.test',
             'b@legacy.test','legacy-origin',$2,$3,$4)",
    )
    .bind(id)
    .bind(digest())
    .bind(&legacy)
    .bind(message)
    .execute(&mut *tx)
    .await
    .unwrap();

    assert_eq!(upgrade(tx, id, &digest(), KEY, &[4; 32]).await, Some(false));
    assert_eq!(
        upgrade(tx, Uuid::new_v4(), &legacy, KEY, &[4; 32]).await,
        Some(false)
    );
    assert_eq!(upgrade(tx, id, &legacy[..31], KEY, &[4; 32]).await, None);
    assert_eq!(upgrade(tx, id, &legacy, "short", &[4; 32]).await, None);
    assert_eq!(upgrade(tx, id, &legacy, KEY, &[4; 31]).await, None);
    assert_eq!(evidence(tx, id).await, (None, None, Some(legacy.clone())));

    assert_eq!(upgrade(tx, id, &legacy, KEY, &[4; 32]).await, Some(true));
    assert_eq!(
        evidence(tx, id).await,
        (Some(KEY.to_owned()), Some(vec![4; 32]), None)
    );
    // Keyed evidence is never replaced, not even by the old legacy digest.
    assert_eq!(
        upgrade(tx, id, &legacy, "ci_key_876543210", &[5; 32]).await,
        Some(false)
    );
    assert_eq!(
        evidence(tx, id).await,
        (Some(KEY.to_owned()), Some(vec![4; 32]), None)
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn an_account_releases_its_admissions_only_inside_its_deletion() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (user, username) = account(tx, "personal-release").await;
    let (admin, admin_name) = account(tx, "personal-release-admin").await;
    let message = spooled(tx, user).await;
    let account_jid = format!("{username}@example.test");
    let same_localpart = format!("{username}@elsewhere.test");

    let sent = admitted(tx, &Claim::new(&account_jid, "peer@example.test", message)).await;
    let received = admitted(tx, &Claim::new("peer@example.test", &account_jid, message)).await;
    let foreign = admitted(
        tx,
        &Claim::new(&same_localpart, "peer@example.test", message),
    )
    .await;
    let unrelated = admitted(
        tx,
        &Claim::new("peer@example.test", "other@example.test", message),
    )
    .await;
    let all = [sent, received, foreign, unrelated];

    for malformed in [
        format!("{account_jid}/console"),
        "example.test".to_owned(),
        format!("@{account_jid}"),
        format!("{username}@"),
        format!("{username}@a@example.test"),
    ] {
        assert_eq!(release(tx, user, &malformed, None).await, None);
    }
    // An enabled account is not being deleted.
    assert_eq!(release(tx, user, &account_jid, None).await, Some(false));
    // Neither a forged nor a self-issued administrator fence is a deletion.
    let forged = "f".repeat(43);
    for fence in [
        Fence {
            token: &forged,
            actor: Some(admin),
            actor_username: &admin_name,
        },
        Fence {
            token: &forged,
            actor: Some(user),
            actor_username: &username,
        },
        Fence {
            token: &forged,
            actor: None,
            actor_username: &admin_name,
        },
    ] {
        assert_eq!(
            release(tx, user, &account_jid, Some(&fence)).await,
            Some(false)
        );
    }
    for id in all {
        assert!(exists(tx, id).await);
    }

    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    // Disabled alone is not quiesced for deletion.
    assert_eq!(release(tx, user, &account_jid, None).await, Some(false));
    sqlx::query("INSERT INTO account_deletion_requests(user_id) VALUES($1)")
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    // The scope must name the account being deleted, not another localpart.
    assert_eq!(
        release(tx, user, "someone@example.test", None).await,
        Some(false)
    );
    assert_eq!(
        release(tx, Uuid::new_v4(), &account_jid, None).await,
        Some(false)
    );

    assert_eq!(release(tx, user, &account_jid, None).await, Some(true));
    assert!(!exists(tx, sent).await);
    assert!(!exists(tx, received).await);
    assert!(exists(tx, foreign).await);
    assert!(exists(tx, unrelated).await);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn retention_expires_only_detached_admissions_past_the_replay_grace() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (user, _) = account(tx, "personal-expire").await;
    let message = spooled(tx, user).await;

    let oldest = tombstone(tx, "-800 hours", None).await;
    let old = tombstone(tx, "-721 hours", None).await;
    let recent = tombstone(tx, "-719 hours", None).await;
    let projected = tombstone(tx, "-900 hours", Some(message)).await;

    for (cutoff, limit) in [
        (Some("0 hours"), Some(0)),
        (Some("0 hours"), Some(10_001)),
        (Some("0 hours"), None),
        (None, Some(1)),
    ] {
        assert_eq!(expire(tx, cutoff, limit).await, None);
    }
    // An earlier cutoff only narrows the batch.
    assert_eq!(expire(tx, Some("-1000 hours"), Some(10_000)).await, Some(0));
    assert!(exists(tx, oldest).await);

    // Oldest first, at most the batch.
    assert_eq!(expire(tx, Some("0 hours"), Some(1)).await, Some(1));
    assert!(!exists(tx, oldest).await);
    assert!(exists(tx, old).await);
    // A later cutoff never shortens the replay grace.
    assert_eq!(expire(tx, Some("8760 hours"), Some(10_000)).await, Some(1));
    assert!(!exists(tx, old).await);
    assert!(exists(tx, recent).await);
    assert!(exists(tx, projected).await);
    transaction.rollback().await.unwrap();
}
