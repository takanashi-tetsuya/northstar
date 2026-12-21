//! Migration 0245 binds the C2S actor of every MIX capability that changes a
//! channel, its access lists, its participants or a PAM membership to a
//! stream credential (0240). The runtime can read every JID, participant id
//! and account id, so these tests call the capabilities directly with the
//! arguments a compromised runtime could choose: a forged credential, another
//! account's credential, none at all, and a credential whose lease expired,
//! whose stream disconnected, or whose account changed its password or was
//! disabled. Each test runs in one transaction it rolls back; every refusal
//! runs under a savepoint and is checked as 42501.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::support::stream_credential_in;

const DOMAIN: &str = "local.test";
const SERVICE: &str = "mix.local.test";

async fn account(connection: &mut PgConnection, prefix: &str) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let username = format!("{prefix}-{}", &id.simple().to_string()[..12]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(id)
        .bind(&username)
        .execute(&mut *connection)
        .await
        .unwrap();
    (id, username)
}

/// A credential of the right shape that no stream holds.
fn forged() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Runs `statement`, whose only parameter is the presented credential, and
/// returns its first column as text.
async fn run(
    connection: &mut PgConnection,
    statement: &str,
    credential: Option<&str>,
) -> Option<String> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT (result)::text FROM ({statement}) AS outcome(result) LIMIT 1"
    )))
    .bind(credential)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
    .flatten()
}

/// Runs `statement` under a savepoint and asserts the 42501 refusal.
async fn refused(connection: &mut PgConnection, statement: &str, credential: Option<&str>) {
    sqlx::query("SAVEPOINT actor_refusal")
        .execute(&mut *connection)
        .await
        .unwrap();
    let error = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
        .bind(credential)
        .execute(&mut *connection)
        .await
        .expect_err("the capability must refuse an unproven actor");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|database| database.code())
            .as_deref(),
        Some("42501"),
        "{statement}: {error}"
    );
    sqlx::query("ROLLBACK TO SAVEPOINT actor_refusal")
        .execute(&mut *connection)
        .await
        .unwrap();
}

/// Every way a credential can fail to prove `user`'s live stream, each
/// refused by `statement`.
async fn refuse_every_unproven_actor(
    connection: &mut PgConnection,
    statement: &str,
    user: Uuid,
    username: &str,
) {
    let (other, other_name) = account(connection, "mix-bind-other").await;
    let other_credential =
        stream_credential_in(connection, other, &format!("{other_name}@{DOMAIN}/mix")).await;
    for credential in [None, Some(forged()), Some(other_credential)] {
        refused(connection, statement, credential.as_deref()).await;
    }
    let stages = [
        "UPDATE deployment_session_leases SET lease_until=clock_timestamp()-INTERVAL '1 second'
          WHERE user_id=$1",
        "DELETE FROM deployment_session_leases WHERE user_id=$1",
        "UPDATE users SET auth_generation=auth_generation+1 WHERE id=$1",
        "UPDATE users SET is_disabled=TRUE WHERE id=$1",
    ];
    for stage in stages {
        let credential =
            stream_credential_in(connection, user, &format!("{username}@{DOMAIN}/stage")).await;
        sqlx::query("SAVEPOINT stage")
            .execute(&mut *connection)
            .await
            .unwrap();
        sqlx::query(stage)
            .bind(user)
            .execute(&mut *connection)
            .await
            .unwrap();
        refused(connection, statement, Some(&credential)).await;
        sqlx::query("ROLLBACK TO SAVEPOINT stage")
            .execute(&mut *connection)
            .await
            .unwrap();
    }
}

fn create(channel: Uuid, creator: &str) -> String {
    format!(
        "SELECT northstar_mix_channel_create('{channel}','{SERVICE}','bind-{}','{creator}',TRUE,10,$1)",
        channel.simple()
    )
}

fn join(channel: Uuid, jid: &str) -> String {
    format!(
        "SELECT outcome FROM northstar_mix_participant_join('{channel}','{jid}',NULL,'default',\
         'allow','block',TRUE,FALSE,ARRAY['urn:xmpp:mix:nodes:messages'],$1)"
    )
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_channel_changes_need_a_live_stream_of_the_actor() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (owner, owner_name) = account(tx, "mix-bind-owner").await;
    let owner_jid = format!("{owner_name}@{DOMAIN}");
    let credential = stream_credential_in(tx, owner, &format!("{owner_jid}/a")).await;

    let channel = Uuid::new_v4();
    refuse_every_unproven_actor(tx, &create(channel, &owner_jid), owner, &owner_name).await;
    assert_eq!(
        run(tx, &create(channel, &owner_jid), Some(&credential))
            .await
            .as_deref(),
        Some("created")
    );

    // Another stream of the same account proves the owner too.
    let second = stream_credential_in(tx, owner, &format!("{owner_jid}/b")).await;
    let allow = format!(
        "SELECT northstar_mix_access_entry_put('{channel}',FALSE,'friend@remote.test','{owner_jid}',NULL,$1)"
    );
    refuse_every_unproven_actor(tx, &allow, owner, &owner_name).await;
    assert_eq!(
        run(tx, &allow, Some(&second)).await.as_deref(),
        Some("stored")
    );

    // Since 0249 a remote actor carries its connection's peer-domain
    // credential; none, or a hosted stream's credential, is refused.
    let remote = Uuid::new_v4();
    refused(
        tx,
        &create(remote, "someone@remote.test"),
        Some(&credential),
    )
    .await;
    refused(tx, &create(remote, "someone@remote.test"), None).await;
    assert_eq!(
        run(
            tx,
            &create(remote, "someone@remote.test"),
            Some(crate::support::remote_peer_secret())
        )
        .await
        .as_deref(),
        Some("created")
    );

    let destroy = format!("SELECT northstar_mix_channel_destroy('{channel}','{owner_jid}',$1)");
    let pam_destroy = format!(
        "SELECT count(*) FROM northstar_mix_pam_memberships_remove_for_destroy('{channel}','{owner_jid}',$1)"
    );
    refuse_every_unproven_actor(tx, &pam_destroy, owner, &owner_name).await;
    refuse_every_unproven_actor(tx, &destroy, owner, &owner_name).await;
    assert_eq!(
        run(tx, &destroy, Some(&credential)).await.as_deref(),
        Some("true")
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_participant_changes_need_the_participants_own_stream() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (owner, owner_name) = account(tx, "mix-bind-host").await;
    let owner_jid = format!("{owner_name}@{DOMAIN}");
    let owner_credential = stream_credential_in(tx, owner, &format!("{owner_jid}/a")).await;
    let channel = Uuid::new_v4();
    assert_eq!(
        run(tx, &create(channel, &owner_jid), Some(&owner_credential))
            .await
            .as_deref(),
        Some("created")
    );

    let open = format!(
        "SELECT northstar_mix_channel_configure('{channel}','{owner_jid}','open','visible',FALSE,\
         10,10000,TRUE,FALSE,FALSE,'owners',FALSE,0,NULL,NULL,FALSE,$1)"
    );
    refuse_every_unproven_actor(tx, &open, owner, &owner_name).await;
    assert_eq!(
        run(tx, &open, Some(&owner_credential)).await.as_deref(),
        Some("applied")
    );

    let (member, member_name) = account(tx, "mix-bind-member").await;
    let member_jid = format!("{member_name}@{DOMAIN}");
    let member_credential = stream_credential_in(tx, member, &format!("{member_jid}/phone")).await;
    refuse_every_unproven_actor(tx, &join(channel, &member_jid), member, &member_name).await;
    // The owner's stream cannot join someone else either.
    refused(tx, &join(channel, &member_jid), Some(&owner_credential)).await;
    assert!(
        run(tx, &join(channel, &member_jid), Some(&member_credential))
            .await
            .is_some()
    );
    let participant: Uuid = sqlx::query_scalar(
        "SELECT participant_id FROM mix_participants WHERE channel_id=$1 AND jid=$2",
    )
    .bind(channel)
    .bind(&member_jid)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    // A change keyed by the participant id needs that participant's stream.
    let unsubscribe = format!(
        "SELECT northstar_mix_subscriptions_change('{channel}','{participant}',\
         ARRAY[]::text[],ARRAY['urn:xmpp:mix:nodes:messages'],$1)"
    );
    refuse_every_unproven_actor(tx, &unsubscribe, member, &member_name).await;
    refused(tx, &unsubscribe, Some(&owner_credential)).await;
    assert!(run(tx, &unsubscribe, Some(&member_credential))
        .await
        .is_some());

    let nick = format!("SELECT outcome FROM northstar_mix_participant_set_nick('{channel}','{member_jid}','Member',$1)");
    refuse_every_unproven_actor(tx, &nick, member, &member_name).await;
    assert!(run(tx, &nick, Some(&member_credential)).await.is_some());

    let leave = format!("SELECT northstar_mix_participant_leave('{channel}','{member_jid}',$1)");
    refuse_every_unproven_actor(tx, &leave, member, &member_name).await;
    refused(tx, &leave, Some(&owner_credential)).await;
    assert_eq!(
        run(tx, &leave, Some(&member_credential)).await.as_deref(),
        Some("true")
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_changes_need_the_accounts_own_stream() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (user, username) = account(tx, "mix-bind-pam").await;
    let requester = format!("{username}@{DOMAIN}/phone");
    let credential = stream_credential_in(tx, user, &requester).await;
    let begin = format!(
        "SELECT northstar_mix_pam_membership_begin_join('{user}','{username}',\
         'room@mix.remote.test','nick','r1','r1','{requester}',\
         ARRAY['urn:xmpp:mix:nodes:messages'],$1)"
    );
    refuse_every_unproven_actor(tx, &begin, user, &username).await;
    // A stream of the account under another bare JID does not prove the
    // requester (0233 compared localparts only).
    let elsewhere = stream_credential_in(tx, user, &format!("{username}@other.test/phone")).await;
    refused(tx, &begin, Some(&elsewhere)).await;
    assert_eq!(
        run(tx, &begin, Some(&credential)).await.as_deref(),
        Some("true")
    );
    transaction.rollback().await.unwrap();
}
