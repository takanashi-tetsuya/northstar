//! Which connected resources have a message that no transport owns, and how a closed connection gives up its claims.

use northstar_session_application::{
    outbound::DurableDelivery,
    replay::{HeldReplayLease, ReplayLeftovers, WaitingCandidate, WaitingMessageRepository},
};
use northstar_session_postgres::{
    replay::{
        acquire_offline_replay_lease, bind_bosh_delivery_response, release_replay_leftovers,
        OfflineReplayLeaseAcquire,
    },
    replay_repository::PostgresReplayRepository,
};
use northstar_time::{DateTime, Utc};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

async fn account(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(id)
        .bind(format!("waiting-{}", id.simple()))
        .execute(pool)
        .await
        .unwrap();
    id
}

/// A message of `age` seconds. A claim lasts `claim_seconds` more, or has expired.
async fn message(
    pool: &PgPool,
    recipient: Uuid,
    age: f64,
    resource: Option<&str>,
    claim: Option<(Uuid, f64)>,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO offline_messages(id,recipient_id,sender_jid,stanza,encrypted,created_at,
                                      target_resource,delivery_claim_id,delivery_claim_expires_at)
         VALUES($1,$2,'peer@remote.test','<message/>',FALSE,
                clock_timestamp()-make_interval(secs => $3),$4,$5,
                clock_timestamp()+make_interval(secs => $6))",
    )
    .bind(id)
    .bind(recipient)
    .bind(age)
    .bind(resource)
    .bind(claim.map(|(token, _)| token))
    .bind(claim.map(|(_, seconds)| seconds))
    .execute(pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn only_messages_that_a_replay_could_claim_count_as_waiting() {
    let pool = crate::support::operation_mutation_pool().await;
    let repository = PostgresReplayRepository::new(pool.clone());
    let (dead, token) = (Uuid::new_v4(), Uuid::new_v4());
    let mut candidates = Vec::new();
    let mut expected = Vec::new();
    for (label, age, target, claim, stored_before, waits) in [
        ("unclaimed", 60.0, None, None, 30, true),
        ("on its way", 5.0, None, None, 30, false),
        ("carbon copied", 60.0, None, None, 90, false),
        ("claimed", 60.0, None, Some((token, 60.0)), 30, false),
        ("claim expired", 60.0, None, Some((dead, -1.0)), 30, true),
        ("this resource", 60.0, Some("Phone"), None, 30, true),
        ("another resource", 60.0, Some("Tablet"), None, 30, false),
    ] {
        let recipient = account(&pool).await;
        message(&pool, recipient, age, target, claim).await;
        if waits {
            expected.push((candidates.len(), label));
        }
        candidates.push(WaitingCandidate {
            recipient_id: recipient,
            resource: "Phone".to_owned(),
            stored_before: Duration::from_secs(stored_before),
        });
    }

    // An XEP-0198 session keeps its message until it ends.
    let recipient = account(&pool).await;
    let owned = message(&pool, recipient, 60.0, None, None).await;
    let session = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sm_resume_sessions
         (id,token_hash,user_id,auth_generation,full_jid,resource,connection_id,
          resume_timeout_seconds,outbound_h,live_lease_until,expires_at)
         VALUES($1,sha256(convert_to($1::text,'UTF8')),$2,0,'waiting@local.test/SM','SM',$1,
                300,1,now()+INTERVAL '5 minutes',now()+INTERVAL '5 minutes')",
    )
    .bind(session)
    .bind(recipient)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sm_resume_stanzas(session_id,position,stanza,delivery_recipient_id,delivery_message_id)
         VALUES($1,0,'<message/>',$2,$3)",
    )
    .bind(session)
    .bind(recipient)
    .bind(owned)
    .execute(&pool)
    .await
    .unwrap();
    let suspended = candidates.len();
    candidates.push(WaitingCandidate {
        recipient_id: recipient,
        resource: "Phone".to_owned(),
        stored_before: Duration::from_secs(30),
    });
    // So does a BOSH response that the client has not acknowledged.
    let recipient = account(&pool).await;
    let message = message(&pool, recipient, 60.0, None, None).await;
    let response = Uuid::new_v4();
    let delivery = DurableDelivery {
        recipient_id: recipient,
        message_id: message,
        claim_id: None,
    };
    bind_bosh_delivery_response(&pool, response, 1, &[delivery], 120)
        .await
        .unwrap();
    candidates.push(WaitingCandidate {
        recipient_id: recipient,
        resource: "Phone".to_owned(),
        stored_before: Duration::from_secs(30),
    });

    let positions: Vec<_> = expected.iter().map(|(position, _)| *position).collect();
    let search = async || -> Vec<usize> {
        let found = repository.waiting(&candidates).await.unwrap();
        found.into_iter().map(|found| found.candidate).collect()
    };
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(search().await, positions, "{expected:?}");
    // The replay brings nothing that is younger than what was asked for.
    let found = repository.waiting(&candidates[..1]).await.unwrap();
    let age = (now - found[0].cutoff).num_seconds();
    assert!((20..=30).contains(&age), "{age}");
    assert!(repository.waiting(&[]).await.unwrap().is_empty());

    sqlx::query("DELETE FROM sm_resume_sessions WHERE id=$1")
        .bind(session)
        .execute(&pool)
        .await
        .unwrap();
    let released = search().await;
    assert!(released.contains(&suspended));
    // Nobody acknowledges a response of a server that was killed.
    assert!(!released.contains(&(suspended + 1)));
    sqlx::query(
        "UPDATE bosh_delivery_fences SET expires_at=now()-INTERVAL '1 second' WHERE message_id=$1",
    )
    .bind(message)
    .execute(&pool)
    .await
    .unwrap();
    assert!(search().await.contains(&(suspended + 1)));
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn a_closed_connection_gives_up_only_what_it_holds() {
    let pool = crate::support::operation_mutation_pool().await;
    let recipient = account(&pool).await;
    let (mine, other) = (Uuid::new_v4(), Uuid::new_v4());
    let first = message(&pool, recipient, 60.0, None, Some((mine, 60.0))).await;
    let second = message(&pool, recipient, 60.0, None, Some((mine, 60.0))).await;
    let taken = message(&pool, recipient, 60.0, None, Some((other, 60.0))).await;
    let OfflineReplayLeaseAcquire::Acquired(lease) =
        acquire_offline_replay_lease(&pool, recipient, "phone", Uuid::new_v4(), None, 90)
            .await
            .unwrap()
    else {
        panic!("a new resource has no other replay");
    };
    let mut left = ReplayLeftovers {
        // The first one was over already.
        leases: [Uuid::new_v4(), lease.owner_token]
            .map(|owner_token| HeldReplayLease {
                recipient_id: recipient,
                resource: "phone".to_owned(),
                owner_token,
            })
            .into(),
        pages: vec![(recipient, mine), (recipient, Uuid::new_v4())],
    };
    assert_eq!(release_replay_leftovers(&pool, &left).await.unwrap(), 2);
    // The next connection starts at once, and keeps its own lease.
    let next = acquire_offline_replay_lease(&pool, recipient, "phone", Uuid::new_v4(), None, 90)
        .await
        .unwrap();
    assert!(matches!(next, OfflineReplayLeaseAcquire::Acquired(_)));
    left.pages.clear();
    assert_eq!(release_replay_leftovers(&pool, &left).await.unwrap(), 0);
    let busy = acquire_offline_replay_lease(&pool, recipient, "phone", Uuid::new_v4(), None, 90)
        .await
        .unwrap();
    assert!(matches!(busy, OfflineReplayLeaseAcquire::BusyUntil(_)));
    let claims: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT id,delivery_claim_id FROM offline_messages WHERE recipient_id=$1 ORDER BY id",
    )
    .bind(recipient)
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut expected = vec![(first, None), (second, None), (taken, Some(other))];
    expected.sort_unstable();
    assert_eq!(claims, expected);
}
