//! The migration 0185 offline message admission capabilities hold their
//! invariants against any caller, not only the Rust adapter: runtime has no
//! other way to write `offline_message_admissions` or their capacity shards,
//! so each test calls the routines directly with the arguments a compromised
//! runtime could choose. Every test runs in one transaction it rolls back,
//! so the shared capacity shards stay exact for concurrent tests.

use sqlx::PgConnection;
use uuid::Uuid;

async fn account(connection: &mut PgConnection, prefix: &str) -> Uuid {
    let user = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user)
        .bind(format!("{prefix}-{}", &user.simple().to_string()[..10]))
        .execute(&mut *connection)
        .await
        .unwrap();
    user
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

/// A fresh 32-byte identity whose first byte selects capacity shard `shard`.
fn digest(shard: u8) -> Vec<u8> {
    let mut identity = Uuid::new_v4().as_bytes().to_vec();
    identity.extend_from_slice(Uuid::new_v4().as_bytes());
    identity[0] = shard;
    identity
}

fn mac(fill: u8) -> Vec<u8> {
    vec![fill; 32]
}

async fn reserve(
    connection: &mut PgConnection,
    identity: Option<&[u8]>,
    key_id: Option<&str>,
    user: Option<Uuid>,
    message: Option<Uuid>,
    payload_mac: Option<&[u8]>,
    ttl_days: Option<i64>,
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_offline_admission_reserve($1,$2,$3,$4,$5,$6)")
        .bind(identity)
        .bind(key_id)
        .bind(user)
        .bind(message)
        .bind(payload_mac)
        .bind(ttl_days)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn lock(
    connection: &mut PgConnection,
    identity: Option<&[u8]>,
) -> Vec<(Uuid, String, Vec<u8>)> {
    sqlx::query_as(
        "SELECT recipient_id,payload_key_id,payload_mac
           FROM northstar_offline_admission_lock($1)",
    )
    .bind(identity)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
}

async fn expire(connection: &mut PgConnection, limit: Option<i64>) -> Option<i64> {
    sqlx::query_scalar("SELECT northstar_offline_admissions_expire($1)")
        .bind(limit)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn capacity(connection: &mut PgConnection, shard: i16) -> i32 {
    sqlx::query_scalar(
        "SELECT active_records FROM offline_message_admission_capacity WHERE shard=$1",
    )
    .bind(shard)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

/// Expired admissions in `shard` that no longer name a spooled message; a
/// shared fixture schema may hold some left by other tests.
async fn expired_in(connection: &mut PgConnection, shard: i16) -> i64 {
    sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM offline_message_admissions
          WHERE capacity_shard=$1 AND offline_message_id IS NULL
            AND expires_at<=clock_timestamp()",
    )
    .bind(shard)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

/// The recipient, the spooled message, the stored lifetime and the remaining
/// lifetime in seconds of one admission.
type Admission = (Uuid, Option<Uuid>, Option<f64>, Option<f64>);

async fn admission(connection: &mut PgConnection, identity: &[u8]) -> Option<Admission> {
    sqlx::query_as(
        "SELECT recipient_id,offline_message_id,
                EXTRACT(EPOCH FROM expires_at-created_at)::float8,
                EXTRACT(EPOCH FROM expires_at-clock_timestamp())::float8
           FROM offline_message_admissions WHERE identity_digest=$1",
    )
    .bind(identity)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
}

/// An expired admission written by the owner, as an older server left it,
/// with the capacity slot the reserve would have taken.
async fn expired_admission(
    connection: &mut PgConnection,
    user: Uuid,
    shard: u8,
    message: Option<Uuid>,
) -> Vec<u8> {
    let identity = digest(shard);
    sqlx::query(
        "INSERT INTO offline_message_admissions(
             identity_digest,payload_key_id,recipient_id,offline_message_id,
             capacity_shard,payload_mac,created_at,expires_at)
         VALUES($1,'key-old',$2,$3,$4,$5,
             clock_timestamp()-INTERVAL '40 days',clock_timestamp()-INTERVAL '1 second')",
    )
    .bind(&identity)
    .bind(user)
    .bind(message)
    .bind(i16::from(shard))
    .bind(mac(9))
    .execute(&mut *connection)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE offline_message_admission_capacity
            SET active_records=active_records+1 WHERE shard=$1",
    )
    .bind(i16::from(shard))
    .execute(&mut *connection)
    .await
    .unwrap();
    identity
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn an_identity_is_admitted_once_for_a_message_spooled_to_its_recipient() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let user = account(tx, "offline-admit").await;
    let other = account(tx, "offline-admit-other").await;
    let first = spooled(tx, user).await;
    let second = spooled(tx, user).await;
    let foreign = spooled(tx, other).await;

    let identity = digest(7);
    let before = capacity(tx, 7).await;
    let doomed = expired_in(tx, 7).await;
    assert_eq!(
        reserve(
            tx,
            Some(&identity),
            Some("key-a"),
            Some(user),
            Some(first),
            Some(&mac(1)),
            Some(7)
        )
        .await
        .as_deref(),
        Some("reserved")
    );
    let removed = i32::try_from(doomed - expired_in(tx, 7).await).unwrap();
    assert_eq!(capacity(tx, 7).await, before - removed + 1);
    let (recipient, message, lifetime, _) = admission(tx, &identity).await.unwrap();
    assert_eq!(
        (recipient, message, lifetime),
        (user, Some(first), Some(8.0 * 86_400.0)),
        "the retention plus one safety day, measured from one instant"
    );
    assert_eq!(
        lock(tx, Some(&identity)).await,
        vec![(user, "key-a".to_owned(), mac(1))]
    );

    // An identity and a spooled message are each admitted once.
    assert_eq!(
        reserve(
            tx,
            Some(&identity),
            Some("key-a"),
            Some(user),
            Some(second),
            Some(&mac(1)),
            Some(7)
        )
        .await
        .as_deref(),
        Some("conflict")
    );
    assert_eq!(
        reserve(
            tx,
            Some(&digest(8)),
            Some("key-a"),
            Some(user),
            Some(first),
            Some(&mac(1)),
            Some(7)
        )
        .await
        .as_deref(),
        Some("conflict")
    );
    // Only a message spooled for the same recipient can be named.
    for message in [foreign, Uuid::new_v4()] {
        assert_eq!(
            reserve(
                tx,
                Some(&digest(9)),
                Some("key-a"),
                Some(user),
                Some(message),
                Some(&mac(1)),
                Some(7)
            )
            .await
            .as_deref(),
            Some("unknown")
        );
    }
    // Unlimited retention leaves the queued admission without a deadline.
    let unlimited = digest(9);
    assert_eq!(
        reserve(
            tx,
            Some(&unlimited),
            Some("key-a"),
            Some(user),
            Some(second),
            Some(&mac(2)),
            Some(0)
        )
        .await
        .as_deref(),
        Some("reserved")
    );
    assert_eq!(admission(tx, &unlimited).await.unwrap().2, None);

    // Delivery detaches the admission into exactly 30 days of replay grace,
    // through the 0184 private definer trigger.
    sqlx::query("DELETE FROM offline_messages WHERE id=$1")
        .bind(first)
        .execute(&mut *tx)
        .await
        .unwrap();
    let (_, message, _, remaining) = admission(tx, &identity).await.unwrap();
    assert_eq!(message, None);
    let remaining = remaining.unwrap();
    assert!(
        (30.0 * 86_400.0 - 5.0..=30.0 * 86_400.0).contains(&remaining),
        "{remaining}"
    );

    // Once expired, the lock drops the admission and frees its slot.
    sqlx::query(
        "UPDATE offline_message_admissions
            SET created_at=clock_timestamp()-INTERVAL '40 days',
                expires_at=clock_timestamp()-INTERVAL '1 second'
          WHERE identity_digest=$1",
    )
    .bind(&identity)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert!(lock(tx, Some(&identity)).await.is_empty());
    assert!(admission(tx, &identity).await.is_none());
    assert_eq!(capacity(tx, 7).await, before - removed);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn only_expired_admissions_without_a_spooled_message_are_removed() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let user = account(tx, "offline-expire").await;
    let queued = spooled(tx, user).await;
    let next = spooled(tx, user).await;

    let stale = [
        expired_admission(tx, user, 11, None).await,
        expired_admission(tx, user, 11, None).await,
    ];
    let attached = expired_admission(tx, user, 11, Some(queued)).await;
    let before = capacity(tx, 11).await;
    let doomed = expired_in(tx, 11).await;

    // A reservation first clears expired admissions of its own shard.
    assert_eq!(
        reserve(
            tx,
            Some(&digest(11)),
            Some("key-a"),
            Some(user),
            Some(next),
            Some(&mac(1)),
            Some(7)
        )
        .await
        .as_deref(),
        Some("reserved")
    );
    for identity in &stale {
        assert!(admission(tx, identity).await.is_none());
    }
    assert!(admission(tx, &attached).await.is_some());
    let removed = i32::try_from(doomed - expired_in(tx, 11).await).unwrap();
    assert!(removed >= 2, "{removed}");
    assert_eq!(capacity(tx, 11).await, before - removed + 1);

    // The batch expiry clears any shard, never a still-spooled message.
    let elsewhere = expired_admission(tx, user, 12, None).await;
    let shard_before = capacity(tx, 12).await;
    let doomed = expired_in(tx, 12).await;
    assert!(expire(tx, Some(1_000)).await.unwrap() >= 1);
    assert!(admission(tx, &elsewhere).await.is_none());
    let removed = i32::try_from(doomed - expired_in(tx, 12).await).unwrap();
    assert!(removed >= 1, "{removed}");
    assert_eq!(capacity(tx, 12).await, shard_before - removed);
    assert!(admission(tx, &attached).await.is_some());
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn a_recipient_and_a_capacity_shard_are_bounded() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;

    // 4096 live admissions fill a recipient.
    let full = account(tx, "offline-full").await;
    let message = spooled(tx, full).await;
    sqlx::query(
        "INSERT INTO offline_message_admissions(
             identity_digest,payload_key_id,recipient_id,capacity_shard,
             payload_mac,expires_at)
         SELECT pg_catalog.decode(
                    pg_catalog.md5($1::text||n::text)||pg_catalog.md5(n::text||$1::text),
                    'hex'),
                'key-a',$1,13,pg_catalog.decode(pg_catalog.repeat('00',32),'hex'),
                clock_timestamp()+INTERVAL '1 day'
           FROM pg_catalog.generate_series(1,4096) AS n",
    )
    .bind(full)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        reserve(
            tx,
            Some(&digest(14)),
            Some("key-a"),
            Some(full),
            Some(message),
            Some(&mac(1)),
            Some(7)
        )
        .await
        .as_deref(),
        Some("quota")
    );

    // A full shard refuses while another shard still admits.
    let user = account(tx, "offline-shard").await;
    let message = spooled(tx, user).await;
    sqlx::query(
        "UPDATE offline_message_admission_capacity SET active_records=32768 WHERE shard=15",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        reserve(
            tx,
            Some(&digest(15)),
            Some("key-a"),
            Some(user),
            Some(message),
            Some(&mac(1)),
            Some(7)
        )
        .await
        .as_deref(),
        Some("quota")
    );
    assert_eq!(capacity(tx, 15).await, 32_768);
    assert_eq!(
        reserve(
            tx,
            Some(&digest(16)),
            Some("key-a"),
            Some(user),
            Some(message),
            Some(&mac(1)),
            Some(7)
        )
        .await
        .as_deref(),
        Some("reserved")
    );
    transaction.rollback().await.unwrap();
}

/// The identity, key, recipient, message, authenticator and retention of one
/// reservation.
type Request<'a> = (
    Option<&'a [u8]>,
    Option<&'a str>,
    Option<Uuid>,
    Option<Uuid>,
    Option<Vec<u8>>,
    Option<i64>,
);

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn the_admission_capabilities_refuse_malformed_requests() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let user = account(tx, "offline-malformed").await;
    let message = spooled(tx, user).await;
    let identity = digest(17);
    let short = vec![17; 31];
    let long_key = "k".repeat(65);
    let refused: [Request<'_>; 11] = [
        (
            None,
            Some("key-a"),
            Some(user),
            Some(message),
            Some(mac(1)),
            Some(7),
        ),
        (
            Some(&short),
            Some("key-a"),
            Some(user),
            Some(message),
            Some(mac(1)),
            Some(7),
        ),
        (
            Some(&identity),
            None,
            Some(user),
            Some(message),
            Some(mac(1)),
            Some(7),
        ),
        (
            Some(&identity),
            Some(""),
            Some(user),
            Some(message),
            Some(mac(1)),
            Some(7),
        ),
        (
            Some(&identity),
            Some(&long_key),
            Some(user),
            Some(message),
            Some(mac(1)),
            Some(7),
        ),
        (
            Some(&identity),
            Some("key-a"),
            None,
            Some(message),
            Some(mac(1)),
            Some(7),
        ),
        (
            Some(&identity),
            Some("key-a"),
            Some(user),
            None,
            Some(mac(1)),
            Some(7),
        ),
        (
            Some(&identity),
            Some("key-a"),
            Some(user),
            Some(message),
            Some(vec![1; 33]),
            Some(7),
        ),
        (
            Some(&identity),
            Some("key-a"),
            Some(user),
            Some(message),
            Some(mac(1)),
            None,
        ),
        (
            Some(&identity),
            Some("key-a"),
            Some(user),
            Some(message),
            Some(mac(1)),
            Some(-1),
        ),
        (
            Some(&identity),
            Some("key-a"),
            Some(user),
            Some(message),
            Some(mac(1)),
            Some(3_651),
        ),
    ];
    for (identity, key_id, user, message, payload_mac, ttl_days) in refused {
        assert_eq!(
            reserve(
                tx,
                identity,
                key_id,
                user,
                message,
                payload_mac.as_deref(),
                ttl_days
            )
            .await,
            None
        );
    }
    assert!(admission(tx, &identity).await.is_none());
    assert!(lock(tx, None).await.is_empty());
    assert!(lock(tx, Some(&short)).await.is_empty());
    for limit in [None, Some(0), Some(1_001)] {
        assert_eq!(expire(tx, limit).await, None);
    }
    transaction.rollback().await.unwrap();
}
