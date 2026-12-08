//! The migration 0182 XEP-0198 queue capabilities hold their invariants
//! against any caller, not only the Rust store: runtime has no other way to
//! write `sm_resume_stanzas`, so each test calls the routines directly with
//! the arguments a compromised runtime could choose.

use sqlx::PgPool;
use uuid::Uuid;

/// An account and one of its SM sessions owned by `connection`, written as
/// the fixture schema owner.
async fn session(pool: &PgPool, prefix: &str, connection: Uuid, resumable: bool) -> (Uuid, Uuid) {
    let user = Uuid::new_v4();
    let username = format!("{prefix}-{}", &user.simple().to_string()[..10]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user)
        .bind(&username)
        .execute(pool)
        .await
        .unwrap();
    let session = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sm_resume_sessions
         (id,token_hash,user_id,auth_generation,full_jid,resource,connection_id,
          resume_timeout_seconds,peer_ip,live_lease_until,expires_at,resumable)
         VALUES($1,$2,$3,0,$4,'phone',$5,300,'127.0.0.1',
                NOW()+INTERVAL '5 minutes',NOW()+INTERVAL '5 minutes',$6)",
    )
    .bind(session)
    .bind(session.as_bytes().repeat(2))
    .bind(user)
    .bind(format!("{username}@example.test/phone"))
    .bind(connection)
    .bind(resumable)
    .execute(pool)
    .await
    .unwrap();
    (user, session)
}

async fn append(
    pool: &PgPool,
    session: Uuid,
    source: Option<Uuid>,
    stanza: Option<&str>,
    max_stanzas: i64,
    max_bytes: i64,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_sm_queue_append_suspended($1,$2,$3,$4,$5)")
        .bind(session)
        .bind(source)
        .bind(stanza)
        .bind(max_stanzas)
        .bind(max_bytes)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// One queue entry: its stanza, C2S recipient, message and claim, and MIX
/// delivery and lease.
type Entry = (
    Option<String>,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
);

/// A stored entry: its position, stanza and C2S recipient, message and
/// claim.
type StoredC2s = (i32, String, Option<Uuid>, Option<Uuid>, Option<Uuid>);

fn volatile(stanza: &str) -> Entry {
    (Some(stanza.to_owned()), None, None, None, None, None)
}

async fn replace(
    pool: &PgPool,
    session: Uuid,
    connection: Uuid,
    entries: &[Entry],
) -> Option<bool> {
    let column = |pick: fn(&Entry) -> Option<Uuid>| entries.iter().map(pick).collect::<Vec<_>>();
    sqlx::query_scalar("SELECT northstar_sm_queue_replace($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(session)
        .bind(connection)
        .bind(
            entries
                .iter()
                .map(|entry| entry.0.clone())
                .collect::<Vec<_>>(),
        )
        .bind(column(|entry| entry.1))
        .bind(column(|entry| entry.2))
        .bind(column(|entry| entry.3))
        .bind(column(|entry| entry.4))
        .bind(column(|entry| entry.5))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The queue in position order: position, stanza and volatile source.
async fn queue(pool: &PgPool, session: Uuid) -> Vec<(i32, String, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT position,stanza,volatile_source_id FROM sm_resume_stanzas
          WHERE session_id=$1 ORDER BY position",
    )
    .bind(session)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn outbound(pool: &PgPool, session: Uuid) -> i64 {
    sqlx::query_scalar("SELECT outbound_h FROM sm_resume_sessions WHERE id=$1")
        .bind(session)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn a_suspended_append_is_bounded_idempotent_and_advances_the_counter() {
    let pool = crate::support::operation_mutation_pool().await;
    let (_, stream) = session(&pool, "sm-queue-append", Uuid::new_v4(), true).await;
    sqlx::query("UPDATE sm_resume_sessions SET outbound_h=4294967295 WHERE id=$1")
        .bind(stream)
        .execute(&pool)
        .await
        .unwrap();
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();

    assert_eq!(
        append(
            &pool,
            stream,
            Some(first),
            Some("<message id='1'/>"),
            2,
            65_536
        )
        .await,
        Some(true)
    );
    assert_eq!(
        outbound(&pool, stream).await,
        0,
        "the counter wraps at 2^32"
    );
    // A retried append of the same source neither duplicates nor advances.
    assert_eq!(
        append(
            &pool,
            stream,
            Some(first),
            Some("<message id='1'/>"),
            2,
            65_536
        )
        .await,
        Some(true)
    );
    assert_eq!(
        append(
            &pool,
            stream,
            Some(first),
            Some("<message id='x'/>"),
            2,
            65_536
        )
        .await,
        Some(false)
    );
    assert_eq!(outbound(&pool, stream).await, 0);
    assert_eq!(
        append(
            &pool,
            stream,
            Some(second),
            Some("<message id='2'/>"),
            2,
            65_536
        )
        .await,
        Some(true)
    );
    assert_eq!(outbound(&pool, stream).await, 1);
    assert_eq!(
        queue(&pool, stream).await,
        vec![
            (0, "<message id='1'/>".to_owned(), Some(first)),
            (1, "<message id='2'/>".to_owned(), Some(second)),
        ]
    );

    // The stated stanza and byte limits refuse a further stanza.
    let third = Uuid::new_v4();
    assert_eq!(
        append(
            &pool,
            stream,
            Some(third),
            Some("<message id='3'/>"),
            2,
            65_536
        )
        .await,
        Some(false)
    );
    assert_eq!(
        append(&pool, stream, Some(third), Some("<message id='3'/>"), 3, 50).await,
        Some(false)
    );
    assert_eq!(queue(&pool, stream).await.len(), 2);
    assert_eq!(outbound(&pool, stream).await, 1);

    // Malformed requests are refused before any lock.
    for (source, stanza, max_stanzas, max_bytes) in [
        (Some(Uuid::nil()), Some("<message/>"), 16, 65_536),
        (None, Some("<message/>"), 16, 65_536),
        (Some(third), Some(""), 16, 65_536),
        (Some(third), None, 16, 65_536),
        (Some(third), Some("<message/>"), 0, 65_536),
        (Some(third), Some("<message/>"), 16_385, 65_536),
        (Some(third), Some("<message/>"), 16, 0),
        (Some(third), Some("<message/>"), 16, 64 * 1024 * 1024 + 1),
    ] {
        assert_eq!(
            append(&pool, stream, source, stanza, max_stanzas, max_bytes).await,
            None
        );
    }
    let oversized = "x".repeat(1024 * 1024 + 1);
    assert_eq!(
        append(
            &pool,
            stream,
            Some(third),
            Some(&oversized),
            16,
            64 * 1024 * 1024
        )
        .await,
        None
    );

    // A session that is not suspended, or has expired, takes no stanza.
    sqlx::query("UPDATE sm_resume_sessions SET resumable=FALSE WHERE id=$1")
        .bind(stream)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        append(
            &pool,
            stream,
            Some(third),
            Some("<message id='3'/>"),
            16,
            65_536
        )
        .await,
        Some(false)
    );
    sqlx::query("UPDATE sm_resume_sessions SET resumable=TRUE,expires_at=NOW()-INTERVAL '1 second' WHERE id=$1")
        .bind(stream)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        append(
            &pool,
            stream,
            Some(third),
            Some("<message id='3'/>"),
            16,
            65_536
        )
        .await,
        Some(false)
    );
    assert_eq!(queue(&pool, stream).await.len(), 2);
    assert_eq!(outbound(&pool, stream).await, 1);
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn a_queue_is_replaced_only_by_the_owning_connection_within_bounds() {
    let pool = crate::support::operation_mutation_pool().await;
    let owner = Uuid::new_v4();
    let (user, stream) = session(&pool, "sm-queue-replace", owner, false).await;
    let message = Uuid::new_v4();
    let claim = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO offline_messages(id,recipient_id,sender_jid,stanza,encrypted)
         VALUES($1,$2,'peer@remote.test','<message/>',FALSE)",
    )
    .bind(message)
    .bind(user)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        replace(&pool, stream, owner, &[volatile("<a/>"), volatile("<b/>")]).await,
        Some(true)
    );

    // Another connection cannot rewrite the queue.
    assert_eq!(
        replace(&pool, stream, Uuid::new_v4(), &[]).await,
        Some(false)
    );
    assert_eq!(
        replace(&pool, Uuid::new_v4(), owner, &[]).await,
        Some(false)
    );
    assert_eq!(queue(&pool, stream).await.len(), 2);

    let durable = (
        Some("<c/>".to_owned()),
        Some(user),
        Some(message),
        Some(claim),
        None,
        None,
    );
    assert_eq!(
        replace(&pool, stream, owner, &[volatile("<b/>"), durable]).await,
        Some(true)
    );
    let rows: Vec<StoredC2s> = sqlx::query_as(
        "SELECT position,stanza,delivery_recipient_id,delivery_message_id,delivery_claim_id
           FROM sm_resume_stanzas WHERE session_id=$1 ORDER BY position",
    )
    .bind(stream)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            (0, "<b/>".to_owned(), None, None, None),
            (1, "<c/>".to_owned(), Some(user), Some(message), Some(claim)),
        ]
    );

    // Malformed queues are refused and leave the queue as it was.
    let half_c2s = (Some("<d/>".to_owned()), Some(user), None, None, None, None);
    let half_mix = (
        Some("<d/>".to_owned()),
        None,
        None,
        None,
        Some(Uuid::new_v4()),
        None,
    );
    let mixed = (
        Some("<d/>".to_owned()),
        Some(user),
        Some(message),
        None,
        Some(Uuid::new_v4()),
        Some(Uuid::new_v4()),
    );
    let claim_only = (Some("<d/>".to_owned()), None, None, Some(claim), None, None);
    let oversized = "x".repeat(1024 * 1024 + 1);
    for entries in [
        vec![half_c2s],
        vec![half_mix],
        vec![mixed],
        vec![claim_only],
        vec![(None, None, None, None, None, None)],
        vec![volatile("")],
        vec![volatile(&oversized)],
        vec![volatile("<e/>"); 16_385],
    ] {
        assert_eq!(replace(&pool, stream, owner, &entries).await, None);
    }
    let unequal: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_sm_queue_replace($1,$2,ARRAY['<a/>','<b/>'],ARRAY[NULL]::uuid[],
                ARRAY[NULL,NULL]::uuid[],ARRAY[NULL,NULL]::uuid[],
                ARRAY[NULL,NULL]::uuid[],ARRAY[NULL,NULL]::uuid[])",
    )
    .bind(stream)
    .bind(owner)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unequal, None);
    assert_eq!(queue(&pool, stream).await.len(), 2);

    // An empty replacement clears the queue.
    assert_eq!(replace(&pool, stream, owner, &[]).await, Some(true));
    assert!(queue(&pool, stream).await.is_empty());
}
