//! The migration 0183 BOSH response fence capabilities hold their invariants
//! against any caller, not only the Rust adapter: runtime has no other way to
//! write `bosh_delivery_fences`, so each test calls the routines directly
//! with the arguments a compromised runtime could choose.

use sqlx::PgPool;
use uuid::Uuid;

async fn account(pool: &PgPool, prefix: &str) -> Uuid {
    let user = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user)
        .bind(format!("{prefix}-{}", &user.simple().to_string()[..10]))
        .execute(pool)
        .await
        .unwrap();
    user
}

/// A spooled message for `user`, optionally claimed by a replay page.
async fn spooled(pool: &PgPool, user: Uuid, claim: Option<Uuid>) -> Uuid {
    let message = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO offline_messages(id,recipient_id,sender_jid,stanza,encrypted,
             delivery_claim_id,delivery_claim_expires_at)
         VALUES($1,$2,'peer@remote.test','<message/>',FALSE,$3,
             CASE WHEN $3::uuid IS NULL THEN NULL
                  ELSE clock_timestamp()+INTERVAL '5 minutes' END)",
    )
    .bind(message)
    .bind(user)
    .bind(claim)
    .execute(pool)
    .await
    .unwrap();
    message
}

#[allow(clippy::too_many_arguments)]
async fn bind(
    pool: &PgPool,
    session: Option<Uuid>,
    rid: Option<i64>,
    user: Uuid,
    message: Uuid,
    claim: Option<Uuid>,
    ttl_seconds: Option<i64>,
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_bosh_fence_bind($1,$2,$3,$4,$5,$6)")
        .bind(session)
        .bind(rid)
        .bind(user)
        .bind(message)
        .bind(claim)
        .bind(ttl_seconds)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn acknowledge(
    pool: &PgPool,
    session: Uuid,
    rid: i64,
    user: Uuid,
    message: Uuid,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_bosh_fence_acknowledge($1,$2,$3,$4)")
        .bind(session)
        .bind(rid)
        .bind(user)
        .bind(message)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn renew(pool: &PgPool, session: Uuid, ttl_seconds: i64) -> Option<i64> {
    sqlx::query_scalar("SELECT northstar_bosh_fences_renew($1,$2)")
        .bind(session)
        .bind(ttl_seconds)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn locked(pool: &PgPool, session: Uuid) -> Vec<(Uuid, i64, bool)> {
    sqlx::query_as(
        "SELECT message_id,response_rid,active FROM northstar_bosh_fences_lock_session($1)",
    )
    .bind(session)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn release(pool: &PgPool, session: Option<Uuid>) -> Option<i64> {
    sqlx::query_scalar("SELECT northstar_bosh_fences_release($1)")
        .bind(session)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn expire_due(pool: &PgPool, user: Option<Uuid>) -> Option<i64> {
    sqlx::query_scalar("SELECT northstar_bosh_fences_expire($1)")
        .bind(user)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The fence of `message`: its session, RID and remaining lifetime in whole
/// seconds.
async fn fence(pool: &PgPool, message: Uuid) -> Option<(Uuid, i64, i64)> {
    sqlx::query_as(
        "SELECT session_id,response_rid,
                CEIL(EXTRACT(EPOCH FROM expires_at-clock_timestamp()))::BIGINT
           FROM bosh_delivery_fences WHERE message_id=$1",
    )
    .bind(message)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn claim(pool: &PgPool, message: Uuid) -> Option<Option<Uuid>> {
    sqlx::query_scalar("SELECT delivery_claim_id FROM offline_messages WHERE id=$1")
        .bind(message)
        .fetch_optional(pool)
        .await
        .unwrap()
}

/// Age the fence of `message` past its expiry, keeping the five-minute
/// ownership bound, written as the fixture schema owner. One statement time
/// keeps both columns consistent with the table's age check.
async fn age(pool: &PgPool, message: Uuid, first_owned_seconds_ago: i64) {
    sqlx::query(
        "UPDATE bosh_delivery_fences
            SET first_owned_at=now()-$2*INTERVAL '1 second',
                expires_at=LEAST(now()-INTERVAL '1 second',
                                 now()-$2*INTERVAL '1 second'+INTERVAL '5 minutes')
          WHERE message_id=$1",
    )
    .bind(message)
    .bind(first_owned_seconds_ago)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn a_fence_is_bound_by_the_exact_claim_and_consumed_only_by_its_owner() {
    let pool = crate::support::operation_mutation_pool().await;
    let user = account(&pool, "bosh-fence-bind").await;
    let page = Uuid::new_v4();
    let message = spooled(&pool, user, Some(page)).await;
    let owner = Uuid::new_v4();
    let other = Uuid::new_v4();
    let bound = |claim, ttl| {
        bind(
            &pool,
            Some(owner),
            Some(10),
            user,
            message,
            claim,
            Some(ttl),
        )
    };

    // Only the exact replay claim binds, and binding consumes it.
    assert_eq!(
        bound(Some(Uuid::new_v4()), 60).await.as_deref(),
        Some("superseded")
    );
    assert_eq!(bound(None, 60).await.as_deref(), Some("superseded"));
    assert_eq!(fence(&pool, message).await, None);
    assert_eq!(claim(&pool, message).await, Some(Some(page)));
    assert_eq!(bound(Some(page), 60).await.as_deref(), Some("bound"));
    assert_eq!(claim(&pool, message).await, Some(None));
    let (session, rid, remaining) = fence(&pool, message).await.unwrap();
    assert_eq!((session, rid), (owner, 10));
    assert!((59..=60).contains(&remaining), "{remaining}");

    // The same response renews; another session or RID cannot take a live
    // fence.
    assert_eq!(bound(None, 300).await.as_deref(), Some("renewed"));
    assert!((299..=300).contains(&fence(&pool, message).await.unwrap().2));
    assert_eq!(
        bind(&pool, Some(other), Some(10), user, message, None, Some(60))
            .await
            .as_deref(),
        Some("superseded")
    );
    assert_eq!(
        bind(&pool, Some(owner), Some(11), user, message, None, Some(60))
            .await
            .as_deref(),
        Some("superseded")
    );
    assert_eq!(locked(&pool, owner).await, vec![(message, 10, true)]);
    assert!(locked(&pool, other).await.is_empty());
    assert_eq!(renew(&pool, owner, 120).await, Some(1));
    assert_eq!(renew(&pool, other, 120).await, Some(0));

    // Only the owner's acknowledgement of that or a later RID consumes it.
    assert_eq!(
        acknowledge(&pool, other, 10, user, message).await,
        Some(false)
    );
    assert_eq!(
        acknowledge(&pool, owner, 9, user, message).await,
        Some(false)
    );
    assert_eq!(
        acknowledge(&pool, owner, 10, Uuid::new_v4(), message).await,
        Some(false)
    );
    assert_eq!(claim(&pool, message).await, Some(None));
    assert_eq!(
        acknowledge(&pool, owner, 12, user, message).await,
        Some(true)
    );
    assert_eq!(
        claim(&pool, message).await,
        None,
        "the message was not consumed"
    );
    assert_eq!(fence(&pool, message).await, None);
    assert_eq!(
        acknowledge(&pool, owner, 12, user, message).await,
        Some(false)
    );
    assert_eq!(bound(None, 60).await.as_deref(), Some("superseded"));

    // A message an XEP-0198 queue owns is never fenced.
    let queued = spooled(&pool, user, None).await;
    let stream = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sm_resume_sessions
         (id,token_hash,user_id,auth_generation,full_jid,resource,connection_id,
          resume_timeout_seconds,peer_ip,live_lease_until,expires_at,resumable)
         VALUES($1,$2,$3,0,$4,'phone',$5,300,'127.0.0.1',
                NOW()+INTERVAL '5 minutes',NOW()+INTERVAL '5 minutes',FALSE)",
    )
    .bind(stream)
    .bind(stream.as_bytes().repeat(2))
    .bind(user)
    .bind(format!("bosh-fence-{}@example.test/phone", stream.simple()))
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sm_resume_stanzas(session_id,position,stanza,delivery_recipient_id,
             delivery_message_id)
         VALUES($1,0,'<message/>',$2,$3)",
    )
    .bind(stream)
    .bind(user)
    .bind(queued)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        bind(&pool, Some(owner), Some(10), user, queued, None, Some(60))
            .await
            .as_deref(),
        Some("superseded")
    );
    assert_eq!(fence(&pool, queued).await, None);
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn an_expired_fence_is_replaced_expired_or_released_but_never_renewed() {
    let pool = crate::support::operation_mutation_pool().await;
    let user = account(&pool, "bosh-fence-expiry").await;
    let message = spooled(&pool, user, None).await;
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    assert_eq!(
        bind(&pool, Some(first), Some(1), user, message, None, Some(60))
            .await
            .as_deref(),
        Some("bound")
    );

    // An expired fence is reported inactive and never renewed.
    age(&pool, message, 60).await;
    assert_eq!(locked(&pool, first).await, vec![(message, 1, false)]);
    assert_eq!(renew(&pool, first, 60).await, Some(0));
    assert!(fence(&pool, message).await.unwrap().2 <= 0);

    // Another response replaces it.
    assert_eq!(
        bind(&pool, Some(second), Some(2), user, message, None, Some(60))
            .await
            .as_deref(),
        Some("bound")
    );
    assert_eq!(fence(&pool, message).await.unwrap().0, second);

    // Expiry hands the message back to replay and keeps it spooled.
    assert_eq!(expire_due(&pool, Some(user)).await, Some(0));
    age(&pool, message, 60).await;
    assert_eq!(expire_due(&pool, Some(user)).await, Some(1));
    assert_eq!(fence(&pool, message).await, None);
    assert_eq!(claim(&pool, message).await, Some(None));

    // A response older than five minutes is not renewed even by its owner.
    assert_eq!(
        bind(&pool, Some(second), Some(3), user, message, None, Some(60))
            .await
            .as_deref(),
        Some("bound")
    );
    age(&pool, message, 301).await;
    assert_eq!(
        bind(&pool, Some(second), Some(3), user, message, None, Some(60))
            .await
            .as_deref(),
        Some("aged")
    );

    // Release drops every fence of the session and only of that session.
    let other = spooled(&pool, user, None).await;
    assert_eq!(
        bind(&pool, Some(first), Some(4), user, other, None, Some(60))
            .await
            .as_deref(),
        Some("bound")
    );
    assert_eq!(release(&pool, Some(second)).await, Some(1));
    assert_eq!(fence(&pool, message).await, None);
    assert_eq!(fence(&pool, other).await.unwrap().0, first);
    assert_eq!(release(&pool, Some(second)).await, Some(0));
    assert_eq!(release(&pool, Some(first)).await, Some(1));
    assert_eq!(claim(&pool, other).await, Some(None));
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn the_fence_capabilities_refuse_malformed_requests() {
    let pool = crate::support::operation_mutation_pool().await;
    let user = account(&pool, "bosh-fence-bounds").await;
    let message = spooled(&pool, user, None).await;
    let session = Uuid::new_v4();
    for (session, rid, ttl_seconds) in [
        (None, Some(1), Some(60)),
        (Some(session), None, Some(60)),
        (Some(session), Some(-1), Some(60)),
        (Some(session), Some(1), None),
        (Some(session), Some(1), Some(0)),
        (Some(session), Some(1), Some(301)),
    ] {
        assert_eq!(
            bind(&pool, session, rid, user, message, None, ttl_seconds).await,
            None
        );
    }
    assert_eq!(fence(&pool, message).await, None);
    assert_eq!(renew(&pool, session, 0).await, None);
    assert_eq!(renew(&pool, session, 301).await, None);
    assert_eq!(acknowledge(&pool, session, -1, user, message).await, None);
    assert_eq!(release(&pool, None).await, None);
    assert_eq!(expire_due(&pool, None).await, None);
    let none: Vec<(Uuid, i64, bool)> = sqlx::query_as(
        "SELECT message_id,response_rid,active FROM northstar_bosh_fences_lock_session(NULL)",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(none.is_empty());
    assert_eq!(claim(&pool, message).await, Some(None));
}
