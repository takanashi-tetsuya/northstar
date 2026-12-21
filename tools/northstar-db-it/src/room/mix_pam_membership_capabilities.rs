//! Migration 0233 moves every runtime write and row lock on the hosted PAM
//! membership projection (`mix_pam_memberships`) and its subscription rows
//! (`mix_pam_subscriptions`) behind capability functions. Runtime keeps only
//! SELECT on those tables, so these tests call the routines directly with the
//! arguments a compromised runtime could choose, and pin the invariants the
//! routines now own. Single-transaction tests roll back.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const MESSAGES: &str = "urn:xmpp:mix:nodes:messages";
const PRESENCE: &str = "urn:xmpp:mix:nodes:presence";
const INFO: &str = "urn:xmpp:mix:nodes:info";

async fn isolated_pool() -> PgPool {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    pool
}

/// A local account, inserted by the fixture owner.
async fn account(connection: &mut PgConnection) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let username = format!("pam{}", &id.simple().to_string()[..12]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'x')")
        .bind(id)
        .bind(&username)
        .execute(&mut *connection)
        .await
        .unwrap();
    (id, username)
}

/// A hosted channel with one owner participant subscribed to `messages`.
async fn hosted_channel(connection: &mut PgConnection, username: &str) -> (Uuid, Uuid, String) {
    let channel = Uuid::new_v4();
    let participant = Uuid::new_v4();
    let localpart = format!("pam-{}", channel.simple());
    let jid = format!("{username}@example.test");
    sqlx::query(
        "INSERT INTO mix_channels(id,service_domain,localpart,creator_jid)
         VALUES($1,'mix.example.test',$2,$3)",
    )
    .bind(channel)
    .bind(&localpart)
    .bind(&jid)
    .execute(&mut *connection)
    .await
    .unwrap();
    sqlx::query("INSERT INTO mix_channel_roles(channel_id,jid,role) VALUES($1,$2,'owner')")
        .bind(channel)
        .bind(&jid)
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO mix_participant_identities(channel_id,jid,participant_id) VALUES($1,$2,$3)",
    )
    .bind(channel)
    .bind(&jid)
    .bind(participant)
    .execute(&mut *connection)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mix_participants(channel_id,participant_id,jid,nick) VALUES($1,$2,$3,'Al')",
    )
    .bind(channel)
    .bind(participant)
    .bind(&jid)
    .execute(&mut *connection)
    .await
    .unwrap();
    sqlx::query("INSERT INTO mix_subscriptions(channel_id,participant_id,node) VALUES($1,$2,$3)")
        .bind(channel)
        .bind(participant)
        .bind(MESSAGES)
        .execute(&mut *connection)
        .await
        .unwrap();
    (
        channel,
        participant,
        format!("{localpart}@mix.example.test"),
    )
}

#[allow(clippy::too_many_arguments)]
async fn begin_join(
    connection: &mut PgConnection,
    user: Uuid,
    username: &str,
    channel_jid: &str,
    request: &str,
    requester: &str,
    nodes: &[&str],
    credential: Option<&str>,
) -> Option<bool> {
    // The requester's stream credential (0245), issued in the caller's
    // transaction unless the caller holds one already.
    // A malformed requester is refused before any credential is read.
    let credential = match credential {
        Some(credential) => Some(credential.to_owned()),
        None if northstar_xmpp_types::jid::canonical_session_key(requester).is_ok() => {
            Some(crate::support::stream_credential_in(connection, user, requester).await)
        }
        None => None,
    };
    sqlx::query_scalar(
        "SELECT northstar_mix_pam_membership_begin_join($1,$2,$3,'nick',$4,$4,$5,$6,$7)",
    )
    .bind(user)
    .bind(username)
    .bind(channel_jid)
    .bind(request)
    .bind(requester)
    .bind(nodes)
    .bind(credential)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

/// A pending journal row for `request`, inserted by the fixture owner, as the
/// 0128 operation capability records it.
async fn operation(
    connection: &mut PgConnection,
    user: Uuid,
    channel_jid: &str,
    kind: &str,
    request: &str,
    requester: &str,
    prior: Option<(&str, &str, &[&str])>,
) {
    sqlx::query(
        "INSERT INTO mix_pam_operations(
             operation_id,user_id,channel_jid,remote_domain,operation,remote_request_id,
             client_request_id,requester_full_jid,request_digest,request_outbox_id,
             prior_joined,prior_participant_id,prior_nick,prior_subscriptions,
             deadline_at,expires_at)
         VALUES(gen_random_uuid(),$1,$2,'remote.example.test',$3,$4,$4,$5,
                decode(repeat('00',32),'hex'),gen_random_uuid(),$6,$7,$8,COALESCE($9,ARRAY[]::text[]),
                now()+interval '1 hour',now()+interval '1 day')",
    )
    .bind(user)
    .bind(channel_jid)
    .bind(kind)
    .bind(request)
    .bind(requester)
    .bind(prior.is_some())
    .bind(prior.map(|row| row.0))
    .bind(prior.map(|row| row.1))
    .bind(prior.map(|row| row.2.to_vec()))
    .execute(&mut *connection)
    .await
    .unwrap();
}

type Membership = (String, Option<String>, Option<String>, Vec<String>);

async fn membership(
    connection: &mut PgConnection,
    user: Uuid,
    channel_jid: &str,
) -> Option<Membership> {
    sqlx::query_as(
        "SELECT state,participant_id,nick,subscriptions
           FROM northstar_mix_pam_membership_lock($1,$2)",
    )
    .bind(user)
    .bind(channel_jid)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_membership_capabilities_refuse_malformed_input() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let (user, username) = account(&mut transaction).await;
    let requester = format!("{username}@example.test/phone");
    let channel = "room@remote.example.test";
    for (name, channel_jid, requester, nodes) in [
        (
            "unknown node",
            channel,
            requester.as_str(),
            vec!["urn:example:node"],
        ),
        (
            "full channel JID",
            "room@remote.example.test/r",
            requester.as_str(),
            vec![MESSAGES],
        ),
        (
            "bare requester",
            channel,
            "other@example.test",
            vec![MESSAGES],
        ),
        ("empty channel", "", requester.as_str(), vec![MESSAGES]),
    ] {
        assert_eq!(
            begin_join(
                &mut transaction,
                user,
                &username,
                channel_jid,
                "r1",
                requester,
                &nodes,
                None,
            )
            .await,
            None,
            "{name} was not refused as malformed"
        );
    }
    // A requester that is not the account itself never starts a join.
    assert_ne!(
        begin_join(
            &mut transaction,
            user,
            &username,
            channel,
            "r1",
            "someone@example.test/phone",
            &[MESSAGES],
            None,
        )
        .await,
        Some(true)
    );
    for sql in [
        "SELECT northstar_mix_pam_membership_complete(NULL,'p',NULL,ARRAY[]::text[])",
        "SELECT northstar_mix_pam_membership_rollback(NULL)",
        "SELECT northstar_mix_pam_membership_join_local(NULL,gen_random_uuid(),gen_random_uuid(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
        "SELECT northstar_mix_pam_memberships_set_nick(NULL,gen_random_uuid(),NULL)",
        "SELECT northstar_mix_pam_subscriptions_mirror(gen_random_uuid(),NULL,NULL)",
    ] {
        let value: Option<bool> = sqlx::query_scalar(sql)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(value, None, "{sql} was not refused as malformed");
    }
    let removed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM northstar_mix_pam_memberships_remove_for_destroy(gen_random_uuid(),'not a jid','RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(removed, 0);
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_remote_membership_follows_the_operation_journal() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let (user, username) = account(&mut transaction).await;
    let requester = format!("{username}@example.test/phone");
    let channel = "room@remote.example.test";

    assert_eq!(
        begin_join(
            &mut transaction,
            user,
            &username,
            channel,
            "j1",
            &requester,
            &[MESSAGES, PRESENCE],
            None,
        )
        .await,
        Some(true)
    );
    // A second join while the first is pending is a refused precondition.
    assert_eq!(
        begin_join(
            &mut transaction,
            user,
            &username,
            channel,
            "j2",
            &requester,
            &[MESSAGES],
            None,
        )
        .await,
        Some(false)
    );
    // Completion needs the pending journal row that carries the request id.
    let complete = "SELECT northstar_mix_pam_membership_complete($1,$2,NULL,$3)";
    let without_journal: Option<bool> = sqlx::query_scalar(complete)
        .bind("j1")
        .bind("pid-1")
        .bind(vec![MESSAGES])
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(without_journal, Some(false));
    operation(
        &mut transaction,
        user,
        channel,
        "join",
        "j1",
        &requester,
        None,
    )
    .await;
    // The remote side may not grant a node that was never requested.
    let unrequested: Option<bool> = sqlx::query_scalar(complete)
        .bind("j1")
        .bind("pid-1")
        .bind(vec![INFO])
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(unrequested, Some(false));
    let completed: Option<bool> = sqlx::query_scalar(complete)
        .bind("j1")
        .bind("pid-1")
        .bind(vec![MESSAGES])
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(completed, Some(true));
    assert_eq!(
        membership(&mut transaction, user, channel).await,
        Some((
            "joined".into(),
            Some("pid-1".into()),
            Some("nick".into()),
            vec![MESSAGES.into()]
        ))
    );

    // A leave rolled back through its journal row restores the joined state.
    let leave_credential =
        crate::support::stream_credential_in(&mut transaction, user, &requester).await;
    let leave: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_mix_pam_membership_begin_leave($1,$2,$3,'l1','l1',$4,$5)",
    )
    .bind(user)
    .bind(&username)
    .bind(channel)
    .bind(&requester)
    .bind(leave_credential)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(leave, Some(true));
    operation(
        &mut transaction,
        user,
        channel,
        "leave",
        "l1",
        &requester,
        None,
    )
    .await;
    let rolled_back: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_pam_membership_rollback('l1')")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(rolled_back, Some(true));
    assert_eq!(
        membership(&mut transaction, user, channel)
            .await
            .map(|row| row.0),
        Some("joined".into())
    );

    // A rejoin rolled back restores exactly the prior state its journal row
    // recorded, not whatever the caller supplies.
    assert_eq!(
        begin_join(
            &mut transaction,
            user,
            &username,
            channel,
            "j3",
            &requester,
            &[INFO],
            None,
        )
        .await,
        Some(true)
    );
    operation(
        &mut transaction,
        user,
        channel,
        "join",
        "j3",
        &requester,
        Some(("pid-1", "nick", &[MESSAGES])),
    )
    .await;
    let rolled_back: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_pam_membership_rollback('j3')")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(rolled_back, Some(true));
    assert_eq!(
        membership(&mut transaction, user, channel).await,
        Some((
            "joined".into(),
            Some("pid-1".into()),
            Some("nick".into()),
            vec![MESSAGES.into()]
        ))
    );
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_hosted_membership_copies_the_participant() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let (user, username) = account(&mut transaction).await;
    let (other, other_username) = account(&mut transaction).await;
    let (channel, participant, channel_jid) = hosted_channel(&mut transaction, &username).await;
    let join = "SELECT northstar_mix_pam_membership_join_local($1,$2,$3,$4)";

    // Another account may not claim this participant's membership.
    let other_credential = crate::support::stream_credential_in(
        &mut transaction,
        other,
        &format!("{other_username}@example.test/pam"),
    )
    .await;
    let stolen: Option<bool> = sqlx::query_scalar(join)
        .bind(other)
        .bind(channel)
        .bind(participant)
        .bind(other_credential)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(stolen, Some(false));
    let user_credential = crate::support::stream_credential_in(
        &mut transaction,
        user,
        &format!("{username}@example.test/pam"),
    )
    .await;
    let joined: Option<bool> = sqlx::query_scalar(join)
        .bind(user)
        .bind(channel)
        .bind(participant)
        .bind(user_credential)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(joined, Some(true));

    let mirrored: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_pam_subscriptions_mirror($1,$2,$3)")
            .bind(channel)
            .bind(participant)
            .bind(vec![user])
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(mirrored, Some(true));
    sqlx::query("UPDATE mix_participants SET nick='Ally' WHERE channel_id=$1")
        .bind(channel)
        .execute(&mut *transaction)
        .await
        .unwrap();
    let renamed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_pam_memberships_set_nick($1,$2,NULL)")
            .bind(channel)
            .bind(participant)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(renamed, Some(true));
    assert_eq!(
        membership(&mut transaction, user, &channel_jid).await,
        Some((
            "joined".into(),
            Some(participant.to_string()),
            Some("Ally".into()),
            vec![MESSAGES.into()]
        ))
    );

    // A live participant keeps its membership, and only the owner destroys.
    let departed = "SELECT count(*) FROM northstar_mix_pam_memberships_remove_departed($1,$2,NULL)";
    let kept: i64 = sqlx::query_scalar(departed)
        .bind(channel)
        .bind(participant)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(kept, 0);
    let intruder: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM northstar_mix_pam_memberships_remove_for_destroy($1,'intruder@example.test','RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(channel)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(intruder, 0);
    sqlx::query("DELETE FROM mix_participants WHERE channel_id=$1")
        .bind(channel)
        .execute(&mut *transaction)
        .await
        .unwrap();
    let removed: i64 = sqlx::query_scalar(departed)
        .bind(channel)
        .bind(participant)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(removed, 1);
    assert_eq!(membership(&mut transaction, user, &channel_jid).await, None);
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_concurrent_joins_admit_one_pending_request() {
    let pool = isolated_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let (user, username) = account(&mut setup).await;
    setup.commit().await.unwrap();
    let requester = format!("{username}@example.test/phone");
    let channel = "room@remote.example.test";
    let credential = crate::support::mix_account_credential(&pool, user, &requester)
        .await
        .as_str()
        .to_owned();

    let result: anyhow::Result<()> = async {
        let mut holder = pool.begin().await?;
        anyhow::ensure!(
            begin_join(
                &mut holder,
                user,
                &username,
                channel,
                "j1",
                &requester,
                &[MESSAGES],
                Some(&credential),
            )
            .await
                == Some(true)
        );
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *holder)
            .await?;
        let racer_pool = pool.clone();
        let racer_username = username.clone();
        let racer_requester = requester.clone();
        let racer_credential = credential.clone();
        let racer = tokio::spawn(async move {
            let mut connection = racer_pool.acquire().await.unwrap();
            begin_join(
                &mut connection,
                user,
                &racer_username,
                channel,
                "j2",
                &racer_requester,
                &[MESSAGES],
                Some(&racer_credential),
            )
            .await
        });
        crate::support::blocked_backend(&pool, holder_pid).await;
        holder.commit().await?;
        let raced = tokio::time::timeout(std::time::Duration::from_secs(5), racer).await??;
        anyhow::ensure!(
            raced == Some(false),
            "the racing join did not see the committed pending join: {raced:?}"
        );
        let request: Option<String> = sqlx::query_scalar(
            "SELECT request_id FROM mix_pam_memberships WHERE user_id=$1 AND channel_jid=$2",
        )
        .bind(user)
        .bind(channel)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(request.as_deref() == Some("j1"));
        Ok(())
    }
    .await;

    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    result.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_begin_leave_waits_for_the_membership_row_lock() {
    let pool = isolated_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let (user, username) = account(&mut setup).await;
    let (channel, participant, channel_jid) = hosted_channel(&mut setup, &username).await;
    let setup_credential = crate::support::stream_credential_in(
        &mut setup,
        user,
        &format!("{username}@example.test/pam"),
    )
    .await;
    let joined: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_pam_membership_join_local($1,$2,$3,$4)")
            .bind(user)
            .bind(channel)
            .bind(participant)
            .bind(setup_credential)
            .fetch_one(&mut *setup)
            .await
            .unwrap();
    assert_eq!(joined, Some(true));
    setup.commit().await.unwrap();
    let requester = format!("{username}@example.test/phone");
    let racer_credential = crate::support::mix_account_credential(&pool, user, &requester)
        .await
        .as_str()
        .to_owned();

    let result: anyhow::Result<()> = async {
        // The holder locks the row the way a completion does.
        let mut holder = pool.begin().await?;
        anyhow::ensure!(membership(&mut holder, user, &channel_jid).await.is_some());
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *holder)
            .await?;
        let racer_pool = pool.clone();
        let racer_username = username.clone();
        let racer_channel = channel_jid.clone();
        let racer = tokio::spawn(async move {
            sqlx::query_scalar::<_, Option<bool>>(
                "SELECT northstar_mix_pam_membership_begin_leave($1,$2,$3,'l1','l1',$4,$5)",
            )
            .bind(user)
            .bind(racer_username)
            .bind(racer_channel)
            .bind(requester)
            .bind(racer_credential)
            .fetch_one(&racer_pool)
            .await
        });
        let waiting = crate::support::blocked_backend(&pool, holder_pid).await;
        let row_lock: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype IN ('transactionid','tuple') AND NOT granted)",
        )
        .bind(waiting)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(row_lock, "begin_leave did not wait on the membership row lock");
        // While the leave waits, the participant departs and the holder
        // removes the membership; the leave then finds nothing to leave.
        sqlx::query("DELETE FROM mix_participants WHERE channel_id=$1")
            .bind(channel)
            .execute(&mut *holder)
            .await?;
        let removed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM northstar_mix_pam_memberships_remove_departed($1,$2,NULL)",
        )
        .bind(channel)
        .bind(participant)
        .fetch_one(&mut *holder)
        .await?;
        anyhow::ensure!(removed == 1);
        holder.commit().await?;
        let raced = tokio::time::timeout(std::time::Duration::from_secs(5), racer).await???;
        anyhow::ensure!(raced == Some(false), "the waiting leave acted on a removed membership: {raced:?}");
        Ok(())
    }
    .await;

    sqlx::query("DELETE FROM mix_channels WHERE id=$1")
        .bind(channel)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    result.unwrap();
    pool.close().await;
}
