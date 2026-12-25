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

    // The stated stanza and byte limits refuse a further stanza, and end the
    // stream: its client must not resume and believe that nothing is missing.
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
    let rearm = "UPDATE sm_resume_sessions
                    SET resumable=TRUE,expires_at=NOW()+INTERVAL '1 minute'
                  WHERE id=$1 AND NOT resumable AND expires_at<=clock_timestamp()";
    for max_bytes in [50, 65_536] {
        let ended = sqlx::query(rearm).bind(stream).execute(&pool).await;
        assert_eq!(ended.unwrap().rows_affected(), 1);
        if max_bytes == 50 {
            assert_eq!(
                append(&pool, stream, Some(third), Some("<message id='3'/>"), 3, 50).await,
                Some(false)
            );
        }
    }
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

/// What another server sends to a resource finds the stream by its full JID,
/// and says why when the stream cannot keep it.
#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn a_stanza_for_a_resource_joins_the_queue_of_its_suspended_stream() {
    use northstar_session_application::sm_suspension::{ResourceQueue, ResourceStanza};
    use northstar_workflows::sm::append_resource_sm_stanza;

    let pool = crate::support::operation_mutation_pool().await;
    let (user, stream) = session(&pool, "sm-resource-queue", Uuid::new_v4(), false).await;
    let full_jid: String =
        sqlx::query_scalar("SELECT full_jid FROM sm_resume_sessions WHERE id=$1")
            .bind(stream)
            .fetch_one(&pool)
            .await
            .unwrap();
    let send = |account: Uuid, full_jid: String, stanza: &'static str| {
        let pool = pool.clone();
        async move {
            let stanza = ResourceStanza {
                account_id: account,
                full_jid: &full_jid,
                sender: "peer@remote.test/x",
                room: None,
                stanza,
                screened: true,
            };
            append_resource_sm_stanza(&pool, stanza, 2, 65_536)
                .await
                .unwrap()
        }
    };
    let set = |change: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE sm_resume_sessions SET {change} WHERE id=$1"
            )))
            .bind(stream)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    // The connection is live, or has not been suspended yet.
    let first = "<message id='1'/>";
    assert_eq!(
        send(user, full_jid.clone(), first).await,
        ResourceQueue::Pending
    );
    // The server was killed: nobody knows what the client has got.
    set("live_lease_until=NOW()-INTERVAL '1 second'").await;
    assert_eq!(
        send(user, full_jid.clone(), first).await,
        ResourceQueue::Absent
    );
    set("resumable=TRUE").await;
    for stanza in [first, "<message id='2'/>"] {
        assert_eq!(
            send(user, full_jid.clone(), stanza).await,
            ResourceQueue::Queued
        );
    }
    assert_eq!(
        send(user, full_jid.clone(), "<message id='3'/>").await,
        ResourceQueue::Full
    );
    let stanzas: Vec<String> = queue(&pool, stream)
        .await
        .into_iter()
        .map(|(_, stanza, _)| stanza)
        .collect();
    assert_eq!(stanzas, [first, "<message id='2'/>"]);
    assert_eq!(outbound(&pool, stream).await, 2);
    // A stream with a gap is over, so its client has to start anew.
    assert_eq!(
        send(user, full_jid.clone(), first).await,
        ResourceQueue::Absent
    );
    let ended: bool = sqlx::query_scalar(
        "SELECT NOT resumable AND expires_at<=clock_timestamp()
           FROM sm_resume_sessions WHERE id=$1",
    )
    .bind(stream)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(ended);

    // A room reaches the stream only when its client has joined that room.
    set("resumable=TRUE,expires_at=NOW()+INTERVAL '1 minute',
         directed_presence='[\"dev@rooms.example/ben\",\"carl@example.org\"]'")
    .await;
    for (room, queued) in [
        ("other@rooms.example", ResourceQueue::Absent),
        ("dev@rooms.example", ResourceQueue::Queued),
    ] {
        let stanza = ResourceStanza {
            account_id: user,
            full_jid: &full_jid,
            sender: "dev@rooms.example/ann",
            room: Some(room),
            stanza: first,
            screened: true,
        };
        let sent = append_resource_sm_stanza(&pool, stanza, 3, 65_536).await;
        assert_eq!(sent.unwrap(), queued, "{room}");
    }

    // Another account, another resource, and a stream whose time is over.
    for (account, jid) in [
        (Uuid::new_v4(), full_jid.clone()),
        (user, full_jid.replace("/phone", "/tablet")),
    ] {
        assert_eq!(send(account, jid, first).await, ResourceQueue::Absent);
    }
    set("expires_at=NOW()-INTERVAL '1 second'").await;
    assert_eq!(
        send(user, full_jid.clone(), first).await,
        ResourceQueue::Absent
    );
    let refused: Option<String> = sqlx::query_scalar(
        "SELECT northstar_sm_queue_append_resource($1,$2,'a@b',NULL,$3,'',TRUE,2,65536)",
    )
    .bind(user)
    .bind(&full_jid)
    .bind(Uuid::new_v4())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(refused.as_deref(), Some("absent"));
    assert_eq!(queue(&pool, stream).await.len(), 3);
}

/// A full queue ends its stream, and a stranger must not be able to do that.
#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn a_stranger_fills_only_a_part_of_the_queue() {
    use northstar_session_application::sm_suspension::{ResourceQueue, ResourceStanza};
    use northstar_session_postgres::capacity::{
        reserve_live_session_in_transaction, LiveSessionReservation,
    };
    use northstar_workflows::sm::append_resource_sm_stanza;

    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain(&pool, "example.test").await;
    let connection = Uuid::new_v4();
    let (user, stream) = session(&pool, "sm-stranger", connection, true).await;
    let name: String = sqlx::query_scalar("SELECT username FROM users WHERE id=$1")
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
    let full_jid = format!("{name}@example.test/phone");
    let run = async |sql: &'static str| {
        sqlx::query(sql).bind(user).execute(&pool).await.unwrap();
    };
    run("INSERT INTO roster_items(owner_id,contact_jid,subscription)
         VALUES($1,'friend@remote.test','from')")
    .await;
    run(
        "INSERT INTO deployment_session_leases(lease_id,connection_id,user_id,full_jid,lease_until)
         SELECT connection_id,connection_id,user_id,full_jid,expires_at
           FROM sm_resume_sessions WHERE user_id=$1",
    )
    .await;
    run(
        "UPDATE sm_resume_sessions SET directed_presence='[\"shown@remote.test/x\"]'
          WHERE user_id=$1",
    )
    .await;
    let send = async |sender: &str, stanza: &str, screened: bool| {
        let stanza = ResourceStanza {
            account_id: user,
            full_jid: &full_jid,
            sender,
            room: None,
            stanza,
            screened,
        };
        append_resource_sm_stanza(&pool, stanza, 8, 4_000)
            .await
            .unwrap()
    };
    let large = format!("<message>{}</message>", "x".repeat(990));
    let message = "<message/>";
    for (sender, stanza, queue) in [
        (
            "stranger@remote.test/x",
            large.as_str(),
            ResourceQueue::Full,
        ),
        ("stranger@remote.test/x", message, ResourceQueue::Queued),
        ("other@else.test/x", message, ResourceQueue::Queued),
        ("stranger@remote.test/x", message, ResourceQueue::Full),
        (
            "friend@remote.test/x",
            large.as_str(),
            ResourceQueue::Queued,
        ),
        ("shown@remote.test/y", message, ResourceQueue::Queued),
        ("other@example.test/x", message, ResourceQueue::Queued),
        ("stranger@remote.test/x", message, ResourceQueue::Full),
    ] {
        assert_eq!(send(sender, stanza, true).await, queue, "{sender}");
    }

    // Somebody has to apply the privacy list that the client has selected.
    run("INSERT INTO privacy_lists(owner_id,name) VALUES($1,'work')").await;
    run("UPDATE sm_resume_sessions SET active_privacy_list='work' WHERE user_id=$1").await;
    let friend = "friend@remote.test/x";
    assert_eq!(
        send(friend, message, false).await,
        ResourceQueue::Restricted
    );
    assert_eq!(send(friend, message, true).await, ResourceQueue::Queued);

    let reserve = async || {
        let mut tx = pool.begin().await.unwrap();
        let next = Uuid::new_v4();
        let reservation =
            reserve_live_session_in_transaction(&mut tx, next, user, &full_jid, 60, false).await;
        tx.rollback().await.unwrap();
        reservation.unwrap()
    };
    assert_eq!(reserve().await, LiveSessionReservation::Conflict);
    for _ in 0..2 {
        assert_eq!(send(friend, message, true).await, ResourceQueue::Queued);
    }
    assert_eq!(queue(&pool, stream).await.len(), 8);

    // A resumption that has begun holds the lease, and must not go on with a gap.
    run(
        "UPDATE sm_resume_sessions SET claim_token=gen_random_uuid(),claim_purpose='resume',
         claimed_until=NOW()+INTERVAL '1 minute' WHERE user_id=$1",
    )
    .await;
    let mut resumption = pool.begin().await.unwrap();
    sqlx::query("SELECT FROM deployment_session_leases WHERE user_id=$1 FOR UPDATE")
        .bind(user)
        .execute(&mut *resumption)
        .await
        .unwrap();
    let full = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        send(friend, message, true),
    );
    assert_eq!(full.await.unwrap(), ResourceQueue::Full);
    resumption.rollback().await.unwrap();
    let claimed: bool =
        sqlx::query_scalar("SELECT claim_token IS NOT NULL FROM sm_resume_sessions WHERE id=$1")
            .bind(stream)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!claimed);

    // Otherwise the lease ends as well: the client cannot resume the stream, so it signs in
    // with the same resource.
    run(
        "UPDATE sm_resume_sessions SET resumable=TRUE,expires_at=NOW()+INTERVAL '1 minute'
          WHERE user_id=$1",
    )
    .await;
    assert_eq!(reserve().await, LiveSessionReservation::Conflict);
    assert_eq!(send(friend, message, true).await, ResourceQueue::Full);
    assert_eq!(reserve().await, LiveSessionReservation::Reserved);
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn the_streams_of_an_account_include_those_on_their_way() {
    let pool = crate::support::operation_mutation_pool().await;
    let change = async |stream: Uuid, change: &'static str| {
        let sql = format!("UPDATE sm_resume_sessions SET {change} WHERE id=$1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(stream)
            .execute(&pool)
            .await
            .unwrap();
    };
    let mut names = vec!["nobody".to_owned()];
    let mut expected = Vec::new();
    let mut known = Uuid::nil();
    for (label, resumable, setup, listed) in [
        (
            "suspended",
            true,
            "carbons=TRUE,available=TRUE,priority=5",
            true,
        ),
        // Its connection may end at this moment.
        ("connected", false, "last_presence='<presence/>'", true),
        ("known", true, "priority=0", false),
        (
            "abandoned",
            false,
            "live_lease_until=clock_timestamp()",
            false,
        ),
        ("expired", true, "expires_at=clock_timestamp()", false),
        ("old password", true, "auth_generation=7", false),
        (
            "ending",
            true,
            "claim_token=gen_random_uuid(),claim_purpose='teardown',
             claimed_until=clock_timestamp()+INTERVAL '1 minute'",
            false,
        ),
        (
            "resuming",
            true,
            "claim_token=gen_random_uuid(),claim_purpose='resume',
             claimed_until=clock_timestamp()+INTERVAL '1 minute'",
            true,
        ),
    ] {
        let connection = Uuid::new_v4();
        let (user, stream) = session(&pool, "streams", connection, resumable).await;
        change(stream, setup).await;
        let name: String = sqlx::query_scalar("SELECT username FROM users WHERE id=$1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap();
        names.push(name);
        if label == "known" {
            known = connection;
        }
        if listed {
            expected.push((label, stream, connection));
        }
    }
    for with_presence in [false, true] {
        let streams =
            northstar_workflows::sm::account_sm_streams(&pool, &names, &[known], with_presence)
                .await
                .unwrap();
        assert_eq!(streams.len(), expected.len());
        for (label, id, connection) in &expected {
            let stream = streams.iter().find(|stream| stream.id == *id).unwrap();
            assert_eq!(stream.connection_id, *connection, "{label}");
            assert_eq!(stream.suspended, *label != "connected", "{label}");
            assert_eq!(stream.takes_account_messages(), *label == "suspended");
            assert_eq!(stream.carbons, *label == "suspended");
            assert_eq!(
                stream.last_presence.is_some(),
                with_presence && *label == "connected"
            );
        }
    }
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE username=ANY($1)")
        .bind(&names)
        .execute(&pool)
        .await
        .unwrap();
    let streams = northstar_workflows::sm::account_sm_streams(&pool, &names, &[], false);
    assert!(streams.await.unwrap().is_empty());
}
