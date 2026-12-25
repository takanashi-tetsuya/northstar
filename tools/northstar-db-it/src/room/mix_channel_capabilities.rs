//! Migration 0211 moves every runtime write and row lock on `mix_channels`,
//! `mix_channel_roles`, `mix_allowed`, `mix_banned`, `mix_invitations` and
//! `mix_muc_mirrors` behind capability functions. Runtime keeps only SELECT
//! on the tables, so these tests call the routines directly with the
//! arguments a compromised runtime could choose, and pin the invariants the
//! routines now own. Each single-transaction test rolls back, and checks each
//! effect in a later statement.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const DOMAIN: &str = "local.test";
const SERVICE: &str = "mix.local.test";

async fn account(
    connection: &mut PgConnection,
    prefix: &str,
    is_admin: bool,
    disabled: bool,
) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let username = format!("{prefix}-{}", &id.simple().to_string()[..12]);
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin,is_disabled) VALUES($1,$2,'test-only',$3,$4)",
    )
    .bind(id)
    .bind(&username)
    .bind(is_admin)
    .bind(disabled)
    .execute(&mut *connection)
    .await
    .unwrap();
    (id, format!("{username}@{DOMAIN}"))
}

async fn create(
    connection: &mut PgConnection,
    channel: Uuid,
    localpart: &str,
    creator: &str,
    max_channels: i64,
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_mix_channel_create($1,$2,$3,$4,TRUE,$5,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
        .bind(channel)
        .bind(SERVICE)
        .bind(localpart)
        .bind(creator)
        .bind(max_channels)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn new_channel(connection: &mut PgConnection, owner: &str) -> Uuid {
    let channel = Uuid::new_v4();
    let localpart = format!("chan-{}", channel.simple());
    assert_eq!(
        create(connection, channel, &localpart, owner, 100)
            .await
            .as_deref(),
        Some("created")
    );
    channel
}

async fn revision(connection: &mut PgConnection, channel: Uuid) -> i64 {
    sqlx::query_scalar("SELECT revision FROM mix_channels WHERE id=$1")
        .bind(channel)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn set_info(
    connection: &mut PgConnection,
    channel: Uuid,
    actor: &str,
    contacts: serde_json::Value,
    expected_revision: i64,
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_mix_channel_set_info($1,$2,'name','about',$3,$4,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
        .bind(channel)
        .bind(actor)
        .bind(contacts)
        .bind(expected_revision)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn configure(
    connection: &mut PgConnection,
    channel: Uuid,
    actor: &str,
    access_model: &str,
    jid_visibility: &str,
    nick_required: bool,
    expected_revision: i64,
    owners: Option<Vec<String>>,
    administrators: Option<Vec<String>>,
    admin_assignment: bool,
) -> Option<String> {
    sqlx::query_scalar(
        "SELECT northstar_mix_channel_configure($1,$2,$3,$4,$5,1000,10000,TRUE,FALSE,FALSE,'owners',FALSE,$6,$7,$8,$9,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(channel)
    .bind(actor)
    .bind(access_model)
    .bind(jid_visibility)
    .bind(nick_required)
    .bind(expected_revision)
    .bind(owners)
    .bind(administrators)
    .bind(admin_assignment)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn access_put(
    connection: &mut PgConnection,
    channel: Uuid,
    banned: bool,
    pattern: &str,
    actor: &str,
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_mix_access_entry_put($1,$2,$3,$4,NULL,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
        .bind(channel)
        .bind(banned)
        .bind(pattern)
        .bind(actor)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn access_remove(
    connection: &mut PgConnection,
    channel: Uuid,
    banned: bool,
    pattern: &str,
    actor: &str,
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_mix_access_entry_remove($1,$2,$3,$4,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
        .bind(channel)
        .bind(banned)
        .bind(pattern)
        .bind(actor)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn issue(
    connection: &mut PgConnection,
    channel: Uuid,
    inviter: &str,
    invitee: &str,
    token: u8,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_mix_invitation_issue($1,$2,$3,$4,$5,3600,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
        .bind(Uuid::new_v4())
        .bind(channel)
        .bind(inviter)
        .bind(invitee)
        .bind(vec![token; 32])
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn consume(
    connection: &mut PgConnection,
    channel: Uuid,
    inviter: &str,
    invitee: &str,
    token: u8,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_mix_invitation_consume($1,$2,$3,$4)")
        .bind(channel)
        .bind(inviter)
        .bind(invitee)
        .bind(vec![token; 32])
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn roles(connection: &mut PgConnection, channel: Uuid) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT jid::TEXT, role::TEXT FROM mix_channel_roles WHERE channel_id=$1 ORDER BY jid",
    )
    .bind(channel)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
}

async fn frozen(connection: &mut PgConnection, channel: Uuid) -> bool {
    sqlx::query_scalar("SELECT owner_frozen_at IS NOT NULL FROM mix_channels WHERE id=$1")
        .bind(channel)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

fn lock_timeout_code(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_channel_capabilities_refuse_malformed_foreign_and_stale_changes() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (_, owner) = account(tx, "mix-cap-owner", false, false).await;
    let (_, stranger) = account(tx, "mix-cap-stranger", false, false).await;

    // Creation binds a local creator to an enabled account and keeps the
    // per-creator quota.
    let missing = format!("nobody-{}@{DOMAIN}", Uuid::new_v4().simple());
    assert_eq!(
        create(tx, Uuid::new_v4(), "a", "Upper@local.test", 5).await,
        None
    );
    assert_eq!(
        create(tx, Uuid::new_v4(), "a", &missing, 5)
            .await
            .as_deref(),
        Some("no_account")
    );
    let channel = Uuid::new_v4();
    let localpart = format!("chan-{}", channel.simple());
    assert_eq!(
        create(tx, channel, &localpart, &owner, 1).await.as_deref(),
        Some("created")
    );
    assert_eq!(
        create(tx, Uuid::new_v4(), "other", &owner, 1)
            .await
            .as_deref(),
        Some("quota")
    );
    assert_eq!(
        create(tx, Uuid::new_v4(), &localpart, &stranger, 5)
            .await
            .as_deref(),
        Some("conflict")
    );
    assert_eq!(
        roles(tx, channel).await,
        [(owner.clone(), "owner".to_owned())]
    );

    // Information changes need a valid payload, the current revision and an
    // owner or administrator.
    let current = revision(tx, channel).await;
    assert_eq!(
        set_info(tx, channel, &owner, serde_json::json!([1]), current).await,
        None
    );
    assert_eq!(
        set_info(tx, channel, &owner, serde_json::json!([]), current + 1)
            .await
            .as_deref(),
        Some("conflict")
    );
    assert_eq!(
        set_info(tx, channel, &stranger, serde_json::json!([]), current)
            .await
            .as_deref(),
        Some("forbidden")
    );
    assert_eq!(
        set_info(tx, channel, &owner, serde_json::json!([owner]), current)
            .await
            .as_deref(),
        Some("applied")
    );
    assert_eq!(revision(tx, channel).await, current + 1);

    // Configuration refuses invalid settings, strangers, overlapping or
    // empty role lists and local addresses without an account, and changes
    // nothing when it refuses.
    let current = revision(tx, channel).await;
    assert_eq!(
        configure(tx, channel, &owner, "open", "hidden", false, current, None, None, false).await,
        None
    );
    assert_eq!(
        configure(tx, channel, &stranger, "open", "visible", true, current, None, None, false)
            .await
            .as_deref(),
        Some("forbidden")
    );
    assert_eq!(
        configure(
            tx,
            channel,
            &owner,
            "open",
            "visible",
            true,
            current,
            Some(vec![owner.clone()]),
            Some(vec![owner.clone()]),
            false
        )
        .await
        .as_deref(),
        Some("invalid_roles")
    );
    assert_eq!(
        configure(
            tx,
            channel,
            &owner,
            "open",
            "visible",
            true,
            current,
            Some(vec![]),
            None,
            false
        )
        .await
        .as_deref(),
        Some("invalid_roles")
    );
    assert_eq!(
        configure(
            tx,
            channel,
            &owner,
            "open",
            "visible",
            true,
            current,
            Some(vec![owner.clone(), missing.clone()]),
            None,
            false
        )
        .await
        .as_deref(),
        Some("no_account")
    );
    assert_eq!(revision(tx, channel).await, current);
    assert_eq!(
        configure(
            tx,
            channel,
            &owner,
            "allowlist",
            "visible",
            true,
            current,
            Some(vec![stranger.clone()]),
            Some(vec![owner.clone(), "admin@remote.invalid".to_owned()]),
            false
        )
        .await
        .as_deref(),
        Some("applied")
    );
    assert_eq!(
        roles(tx, channel).await,
        [
            (
                "admin@remote.invalid".to_owned(),
                "administrator".to_owned()
            ),
            (owner.clone(), "administrator".to_owned()),
            (stranger.clone(), "owner".to_owned()),
        ]
    );
    // The former owner is now an administrator and may no longer configure.
    let current = revision(tx, channel).await;
    assert_eq!(
        configure(tx, channel, &owner, "open", "visible", true, current, None, None, false)
            .await
            .as_deref(),
        Some("forbidden")
    );

    // Access lists keep a pattern on one list only.
    let outsider = "mallory@remote.invalid";
    assert_eq!(
        access_put(tx, channel, true, outsider, outsider)
            .await
            .as_deref(),
        Some("forbidden")
    );
    assert_eq!(
        access_put(tx, channel, true, "Bad@remote.invalid", &owner).await,
        None
    );
    assert_eq!(
        access_put(tx, channel, true, outsider, &owner)
            .await
            .as_deref(),
        Some("stored")
    );
    assert_eq!(
        access_put(tx, channel, false, outsider, &owner)
            .await
            .as_deref(),
        Some("conflict")
    );
    assert_eq!(
        access_remove(tx, channel, true, outsider, &owner)
            .await
            .as_deref(),
        Some("removed")
    );
    assert_eq!(
        access_remove(tx, channel, true, outsider, &owner)
            .await
            .as_deref(),
        Some("absent")
    );

    // Only an owner destroys the channel.
    let destroyed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_channel_destroy($1,$2,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
            .bind(channel)
            .bind(&owner)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(destroyed, Some(false));
    let destroyed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_channel_destroy($1,$2,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
            .bind(channel)
            .bind(&stranger)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(destroyed, Some(true));
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM mix_channels WHERE id=$1")
        .bind(channel)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(remaining, 0);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_invitations_bind_their_invitee_and_are_spent_once() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (_, owner) = account(tx, "mix-inv-owner", false, false).await;
    let channel = new_channel(tx, &owner).await;
    let guest = "guest@remote.invalid";
    let banned = "banned@banned.invalid";

    assert_eq!(issue(tx, channel, guest, guest, 1).await, Some(false));
    assert_eq!(issue(tx, channel, &owner, guest, 1).await, Some(true));
    assert_eq!(issue(tx, channel, &owner, banned, 2).await, Some(true));
    let short: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_invitation_issue($1,$2,$3,$4,$5,3600,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
            .bind(Uuid::new_v4())
            .bind(channel)
            .bind(&owner)
            .bind(guest)
            .bind(vec![3_u8; 31])
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(short, None);

    // An open channel needs no invitation, so none is spent there.
    assert_eq!(consume(tx, channel, &owner, guest, 1).await, Some(false));
    let current = revision(tx, channel).await;
    assert_eq!(
        configure(
            tx,
            channel,
            &owner,
            "allowlist",
            "visible",
            true,
            current,
            None,
            None,
            false
        )
        .await
        .as_deref(),
        Some("applied")
    );
    // The token binds the inviter and the invitee.
    assert_eq!(consume(tx, channel, &owner, guest, 2).await, Some(false));
    assert_eq!(
        consume(tx, channel, "other@remote.invalid", guest, 1).await,
        Some(false)
    );
    assert_eq!(consume(tx, channel, &owner, guest, 1).await, Some(true));
    assert_eq!(consume(tx, channel, &owner, guest, 1).await, Some(false));
    let allowed: Vec<String> = sqlx::query_scalar(
        "SELECT jid_pattern::TEXT FROM mix_allowed WHERE channel_id=$1 ORDER BY jid_pattern",
    )
    .bind(channel)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(allowed, [guest]);

    // A banned domain keeps its invitee out.
    assert_eq!(
        access_put(tx, channel, true, "banned.invalid", &owner)
            .await
            .as_deref(),
        Some("stored")
    );
    assert_eq!(consume(tx, channel, &owner, banned, 2).await, Some(false));

    // So does a ban of the inviter with everybody whom they invited.
    for (inviter, token, expected) in [
        ("friend@remote.test", 8, true),
        ("mallory@banned.invalid", 9, false),
    ] {
        sqlx::query(
            "INSERT INTO mix_invitations(id,channel_id,inviter_jid,invitee_jid,token_hash,expires_at)
             VALUES($1,$2,$3,'late@remote.test',$4,clock_timestamp()+interval '1 hour')",
        )
        .bind(Uuid::new_v4())
        .bind(channel)
        .bind(inviter)
        .bind(vec![token; 32])
        .execute(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            consume(tx, channel, inviter, "late@remote.test", token).await,
            Some(expected),
            "{inviter}"
        );
    }
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_frozen_channel_admits_nobody_new_until_a_local_administrator_reassigns_it() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (owner_id, owner) = account(tx, "mix-frz-owner", false, false).await;
    let (_, admin) = account(tx, "mix-frz-admin", true, false).await;
    let (_, heir) = account(tx, "mix-frz-heir", false, false).await;
    let channel = new_channel(tx, &owner).await;
    let shared = new_channel(tx, &owner).await;
    let current = revision(tx, shared).await;
    assert_eq!(
        configure(
            tx,
            shared,
            &owner,
            "open",
            "visible",
            true,
            current,
            Some(vec![owner.clone(), "partner@remote.invalid".to_owned()]),
            None,
            false
        )
        .await
        .as_deref(),
        Some("applied")
    );

    let freeze =
        "SELECT northstar_mix_channels_freeze_for_account_deletion($1,$2,NULL,NULL,NULL,NULL,NULL)";
    // An enabled account without a deletion request is not being deleted.
    let refused: Option<i64> = sqlx::query_scalar(freeze)
        .bind(owner_id)
        .bind(&owner)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(refused, None);
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(owner_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO account_deletion_requests(user_id) VALUES($1)")
        .bind(owner_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let mismatched: Option<i64> = sqlx::query_scalar(freeze)
        .bind(owner_id)
        .bind(&heir)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(mismatched, None);
    // Only the channel whose every owner is the deleted account freezes.
    let frozen_count: Option<i64> = sqlx::query_scalar(freeze)
        .bind(owner_id)
        .bind(&owner)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(frozen_count, Some(1));
    assert!(frozen(tx, channel).await);
    assert!(!frozen(tx, shared).await);

    // A frozen channel takes bans but admits nobody: no allow, no unban, no
    // spent invitation and no information change.
    let guest = "guest@remote.invalid";
    assert_eq!(issue(tx, channel, &owner, guest, 7).await, Some(true));
    assert_eq!(
        access_put(tx, channel, false, guest, &owner)
            .await
            .as_deref(),
        Some("forbidden")
    );
    assert_eq!(
        access_put(tx, channel, true, "spam.invalid", &owner)
            .await
            .as_deref(),
        Some("stored")
    );
    assert_eq!(
        access_remove(tx, channel, true, "spam.invalid", &owner)
            .await
            .as_deref(),
        Some("forbidden")
    );
    let current = revision(tx, channel).await;
    assert_eq!(
        set_info(tx, channel, &owner, serde_json::json!([]), current)
            .await
            .as_deref(),
        Some("forbidden")
    );

    // Only an enabled local server administrator assigning owners reassigns
    // it, and doing so unfreezes it.
    assert_eq!(
        configure(
            tx,
            channel,
            &heir,
            "allowlist",
            "visible",
            true,
            current,
            Some(vec![heir.clone()]),
            None,
            true
        )
        .await
        .as_deref(),
        Some("forbidden")
    );
    assert_eq!(
        configure(
            tx,
            channel,
            &admin,
            "allowlist",
            "visible",
            true,
            current,
            Some(vec![heir.clone()]),
            None,
            false
        )
        .await
        .as_deref(),
        Some("forbidden")
    );
    // A frozen allowlist channel spends no invitation.
    assert_eq!(consume(tx, channel, &owner, guest, 7).await, Some(false));
    assert_eq!(
        configure(
            tx,
            channel,
            &admin,
            "allowlist",
            "visible",
            true,
            current,
            Some(vec![heir.clone()]),
            None,
            true
        )
        .await
        .as_deref(),
        Some("applied")
    );
    assert!(!frozen(tx, channel).await);
    assert_eq!(
        roles(tx, channel).await,
        [(heir.clone(), "owner".to_owned())]
    );
    transaction.rollback().await.unwrap();
}

async fn cleanup(pool: &PgPool, creator: &str, user: Uuid) {
    sqlx::query("DELETE FROM mix_channels WHERE creator_jid=$1")
        .bind(creator)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(pool)
        .await
        .unwrap();
}

/// The per-creator quota is a count, so a creation that skipped the
/// runtime must still wait for a concurrent creation by the same creator
/// instead of counting the same free slot.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_channel_create_waits_for_a_concurrent_create_by_the_same_creator() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut setup = pool.acquire().await.unwrap();
    let (user, creator) = account(&mut setup, "mix-race", false, false).await;
    drop(setup);
    let mut first = pool.begin().await.unwrap();
    let first_channel = Uuid::new_v4();
    assert_eq!(
        create(
            &mut first,
            first_channel,
            &format!("race-{}", first_channel.simple()),
            &creator,
            1
        )
        .await
        .as_deref(),
        Some("created")
    );
    let mut second = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *second)
        .await
        .unwrap();
    let second_channel = Uuid::new_v4();
    let error = sqlx::query_scalar::<_, Option<String>>(
        "SELECT northstar_mix_channel_create($1,$2,$3,$4,TRUE,1,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(second_channel)
    .bind(SERVICE)
    .bind(format!("race-{}", second_channel.simple()))
    .bind(&creator)
    .fetch_one(&mut *second)
    .await
    .expect_err("a concurrent creation by the same creator must wait for its lock");
    assert_eq!(
        lock_timeout_code(&error).as_deref(),
        Some("55P03"),
        "{error}"
    );
    second.rollback().await.unwrap();
    first.commit().await.unwrap();
    // Once the first creation commits, the quota holds.
    let mut third = pool.acquire().await.unwrap();
    assert_eq!(
        create(&mut third, Uuid::new_v4(), "race-third", &creator, 1)
            .await
            .as_deref(),
        Some("quota")
    );
    drop(third);
    cleanup(&pool, &creator, user).await;
}

/// Every channel mutation locks the channel row FOR UPDATE, so a
/// configuration waits for an uncommitted access change and for a reader
/// holding the shared channel lock.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_channel_configure_waits_for_a_concurrent_change_or_shared_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut setup = pool.acquire().await.unwrap();
    let (user, owner) = account(&mut setup, "mix-wait", false, false).await;
    let channel = new_channel(&mut setup, &owner).await;
    let current = revision(&mut setup, channel).await;
    drop(setup);

    for holder in [
        "SELECT northstar_mix_access_entry_put($1,TRUE,'spam.invalid',$2,NULL,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
        "SELECT count(*)::TEXT FROM northstar_mix_channel_lock($1, FALSE) WHERE $2 IS NOT NULL",
    ] {
        let mut first = pool.begin().await.unwrap();
        sqlx::query(holder)
            .bind(channel)
            .bind(&owner)
            .execute(&mut *first)
            .await
            .unwrap();
        let mut second = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '300ms'")
            .execute(&mut *second)
            .await
            .unwrap();
        let error = sqlx::query_scalar::<_, Option<String>>(
            "SELECT northstar_mix_channel_configure($1,$2,'open','visible',TRUE,1000,10000,TRUE,FALSE,FALSE,'owners',FALSE,$3,NULL,NULL,FALSE,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
        )
        .bind(channel)
        .bind(&owner)
        .bind(current)
        .fetch_one(&mut *second)
        .await
        .expect_err("a configuration must wait for the channel lock");
        assert_eq!(
            lock_timeout_code(&error).as_deref(),
            Some("55P03"),
            "{error}"
        );
        second.rollback().await.unwrap();
        first.rollback().await.unwrap();
    }
    cleanup(&pool, &owner, user).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_access_lists_and_open_invitations_have_a_limit() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (_, owner) = account(tx, "mix-limit-owner", false, false).await;
    let channel = new_channel(tx, &owner).await;
    // Only a channel with this access model accepts invitations.
    let current = revision(tx, channel).await;
    assert_eq!(
        configure(
            tx,
            channel,
            &owner,
            "allowlist",
            "visible",
            true,
            current,
            None,
            None,
            false
        )
        .await
        .as_deref(),
        Some("applied")
    );
    for (table, banned, own) in [
        ("mix_allowed", false, "friend@remote.test"),
        ("mix_banned", true, "enemy@remote.test"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {table}(channel_id,jid_pattern,added_by)
             SELECT $1,'{table}-'||n||'@remote.test',$2 FROM generate_series(1,9999) n"
        )))
        .bind(channel)
        .bind(&owner)
        .execute(&mut *tx)
        .await
        .unwrap();
        for (pattern, expected) in [
            (own, "stored"),
            ("late@remote.test", "full"),
            // An entry of a full list can still be written again.
            (own, "stored"),
        ] {
            assert_eq!(
                access_put(tx, channel, banned, pattern, &owner)
                    .await
                    .as_deref(),
                Some(expected),
                "{table} {pattern}"
            );
        }
    }

    // An invitation adds its invitee to the allowed list. While that is full
    // it stays unspent, except for somebody who is on the list already.
    for (invitee, token) in [("late@remote.test", 1), ("friend@remote.test", 2)] {
        assert_eq!(issue(tx, channel, &owner, invitee, token).await, Some(true));
    }
    assert_eq!(
        consume(tx, channel, &owner, "late@remote.test", 1).await,
        Some(false)
    );
    assert_eq!(
        consume(tx, channel, &owner, "friend@remote.test", 2).await,
        Some(true)
    );
    assert_eq!(
        access_remove(tx, channel, false, "friend@remote.test", &owner)
            .await
            .as_deref(),
        Some("removed")
    );
    assert_eq!(
        consume(tx, channel, &owner, "late@remote.test", 1).await,
        Some(true)
    );

    // Expired and spent invitations do not count.
    for (count, age, prefix) in [(998, "0 hours", "open"), (5, "2 hours", "expired")] {
        sqlx::query(
            "INSERT INTO mix_invitations(id,channel_id,inviter_jid,invitee_jid,token_hash,created_at,expires_at)
             SELECT gen_random_uuid(),$1,$2,$3||n||'@remote.test',sha256(convert_to($3||n,'UTF8')),
                    clock_timestamp()-$4::interval,clock_timestamp()-$4::interval+interval '1 hour'
               FROM generate_series(1,$5) n",
        )
        .bind(channel)
        .bind(&owner)
        .bind(prefix)
        .bind(age)
        .bind(count)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    for (token, expected) in [(3, true), (4, true), (5, false)] {
        assert_eq!(
            issue(tx, channel, &owner, "guest@remote.test", token).await,
            Some(expected),
            "invitation {token}"
        );
    }
    // The limit belongs to one channel.
    let other = new_channel(tx, &owner).await;
    assert_eq!(
        issue(tx, other, &owner, "guest@remote.test", 6).await,
        Some(true)
    );
    transaction.rollback().await.unwrap();
    pool.close().await;
}

/// Participants without a role share a part of the open invitations, and each
/// of them has a smaller one, so the owner can always invite somebody.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_participants_leave_invitations_to_the_owner() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (_, owner) = account(tx, "mix-share-owner", false, false).await;
    let channel = new_channel(tx, &owner).await;
    sqlx::query("UPDATE mix_channels SET allow_participant_invites=TRUE WHERE id=$1")
        .bind(channel)
        .execute(&mut *tx)
        .await
        .unwrap();
    let [one, two] = ["one@remote.test", "two@remote.test"];
    for jid in [one, two] {
        sqlx::query(
            "WITH identity AS (
                 INSERT INTO mix_participant_identities(channel_id,jid,participant_id)
                 VALUES($1,$2,$3) RETURNING channel_id,jid,participant_id)
             INSERT INTO mix_participants(channel_id,jid,participant_id)
             SELECT channel_id,jid,participant_id FROM identity",
        )
        .bind(channel)
        .bind(jid)
        .bind(Uuid::new_v4())
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    async fn invited_by(tx: &mut PgConnection, channel: Uuid, inviter: &str, count: i32) {
        sqlx::query(
            "INSERT INTO mix_invitations(id,channel_id,inviter_jid,invitee_jid,token_hash,expires_at)
             SELECT gen_random_uuid(),$1,$2,'guest'||n||'@remote.test',
                    sha256(convert_to($2||n,'UTF8')),clock_timestamp()+interval '1 hour'
               FROM generate_series(1,$3) n",
        )
        .bind(channel)
        .bind(inviter)
        .bind(count)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    invited_by(tx, channel, one, 49).await;
    for (inviter, token, expected) in [(one, 1, true), (one, 2, false), (two, 3, true)] {
        assert_eq!(
            issue(tx, channel, inviter, "guest@remote.test", token).await,
            Some(expected),
            "{inviter} {token}"
        );
    }
    // 51 so far; the others left the channel, their invitations are open.
    for index in 0..14 {
        invited_by(tx, channel, &format!("gone{index}@remote.test"), 49).await;
    }
    invited_by(tx, channel, &owner, 200).await;
    invited_by(tx, channel, "gone@remote.test", 12).await;
    for (inviter, token, expected) in [(two, 4, true), (two, 5, false), (&*owner, 6, true)] {
        assert_eq!(
            issue(tx, channel, inviter, "guest@remote.test", token).await,
            Some(expected),
            "{inviter} {token}"
        );
    }
    // The invitations of somebody who is banned are gone at the next one.
    assert_eq!(
        access_put(tx, channel, true, "gone0@remote.test", &owner)
            .await
            .as_deref(),
        Some("stored")
    );
    assert_eq!(
        issue(tx, channel, two, "guest@remote.test", 7).await,
        Some(true)
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mix_invitations WHERE channel_id=$1 AND inviter_jid='gone0@remote.test'",
    )
    .bind(channel)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(left, 0);
    transaction.rollback().await.unwrap();
    pool.close().await;
}
