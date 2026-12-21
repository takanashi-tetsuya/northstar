//! Migration 0214 moves every runtime write and row lock on
//! `mix_participant_identities`, `mix_participants`, `mix_subscriptions`,
//! `mix_participant_preferences` and `mix_registered_nicks` behind capability
//! functions. Runtime keeps only SELECT on the tables, so these tests call
//! the routines directly with the arguments a compromised runtime could
//! choose, and pin the invariants the routines now own. Each
//! single-transaction test rolls back, and checks each effect in a later
//! statement.

use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

const DOMAIN: &str = "local.test";
const SERVICE: &str = "mix.local.test";
const MESSAGES: &str = "urn:xmpp:mix:nodes:messages";
const PRESENCE: &str = "urn:xmpp:mix:nodes:presence";
const INFO: &str = "urn:xmpp:mix:nodes:info";

async fn account(connection: &mut PgConnection, prefix: &str) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let username = format!("{prefix}-{}", &id.simple().to_string()[..12]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(id)
        .bind(&username)
        .execute(&mut *connection)
        .await
        .unwrap();
    (id, format!("{username}@{DOMAIN}"))
}

async fn new_channel(connection: &mut PgConnection, owner: &str, max_participants: i32) -> Uuid {
    let channel = Uuid::new_v4();
    let created: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_channel_create($1,$2,$3,$4,TRUE,100,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
            .bind(channel)
            .bind(SERVICE)
            .bind(format!("chan-{}", channel.simple()))
            .bind(owner)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(created.as_deref(), Some("created"));
    configure(connection, channel, owner, "open", max_participants, None).await;
    channel
}

async fn configure(
    connection: &mut PgConnection,
    channel: Uuid,
    owner: &str,
    access_model: &str,
    max_participants: i32,
    owners: Option<Vec<String>>,
) {
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mix_channels WHERE id=$1")
        .bind(channel)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let applied: Option<String> = sqlx::query_scalar(
        "SELECT northstar_mix_channel_configure($1,$2,$3,'visible',FALSE,$4,10000,TRUE,FALSE,FALSE,'owners',FALSE,$5,$6,NULL,FALSE,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(channel)
    .bind(owner)
    .bind(access_model)
    .bind(max_participants)
    .bind(revision)
    .bind(owners)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(applied.as_deref(), Some("applied"));
}

#[derive(Debug, PartialEq)]
struct Joined {
    outcome: String,
    nick: Option<String>,
    role: Option<String>,
    newly_joined: Option<bool>,
    nick_changed: Option<bool>,
    jid_visibility: Option<String>,
}

const JOIN: &str =
    "SELECT * FROM northstar_mix_participant_join($1,$2,$3,$4,'allow','block',TRUE,$5,$6,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')";

async fn join_as(
    connection: &mut PgConnection,
    channel: Uuid,
    jid: &str,
    nick: Option<&str>,
    jid_visibility: &str,
    replace_preference: bool,
    nodes: &[&str],
) -> Option<Joined> {
    sqlx::query(JOIN)
        .bind(channel)
        .bind(jid)
        .bind(nick)
        .bind(jid_visibility)
        .bind(replace_preference)
        .bind(nodes)
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
        .map(|row| Joined {
            outcome: row.get("outcome"),
            nick: row.get("nick"),
            role: row.get("role"),
            newly_joined: row.get("newly_joined"),
            nick_changed: row.get("nick_changed"),
            jid_visibility: row.get("jid_visibility"),
        })
}

async fn join(
    connection: &mut PgConnection,
    channel: Uuid,
    jid: &str,
    nick: Option<&str>,
) -> Option<String> {
    join_as(
        connection,
        channel,
        jid,
        nick,
        "default",
        false,
        &[MESSAGES],
    )
    .await
    .map(|joined| joined.outcome)
}

async fn participant_id(connection: &mut PgConnection, channel: Uuid, jid: &str) -> Option<Uuid> {
    sqlx::query_scalar("SELECT participant_id FROM mix_participants WHERE channel_id=$1 AND jid=$2")
        .bind(channel)
        .bind(jid)
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
}

async fn participant_count(connection: &mut PgConnection, channel: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM mix_participants WHERE channel_id=$1")
        .bind(channel)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn subscriptions(connection: &mut PgConnection, channel: Uuid, jid: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT s.node FROM mix_subscriptions s JOIN mix_participants p USING (channel_id,participant_id)
          WHERE p.channel_id=$1 AND p.jid=$2 ORDER BY s.node",
    )
    .bind(channel)
    .bind(jid)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
}

async fn set_nick(
    connection: &mut PgConnection,
    channel: Uuid,
    jid: &str,
    nick: &str,
) -> Option<String> {
    sqlx::query_scalar("SELECT outcome FROM northstar_mix_participant_set_nick($1,$2,$3,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
        .bind(channel)
        .bind(jid)
        .bind(nick)
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
}

async fn register(
    connection: &mut PgConnection,
    service: &str,
    jid: &str,
    nick: &str,
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_mix_registered_nick_put($1,$2,$3,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
        .bind(service)
        .bind(jid)
        .bind(nick)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn ban(connection: &mut PgConnection, channel: Uuid, pattern: &str, owner: &str) {
    let stored: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_access_entry_put($1,TRUE,$2,$3,NULL,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
            .bind(channel)
            .bind(pattern)
            .bind(owner)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(stored.as_deref(), Some("stored"));
}

async fn banned_remove(connection: &mut PgConnection, channel: Uuid, pattern: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT jid FROM northstar_mix_banned_participants_remove($1,$2)")
        .bind(channel)
        .bind(pattern)
        .fetch_all(&mut *connection)
        .await
        .unwrap()
}

fn error_code(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_participant_capabilities_refuse_malformed_banned_and_foreign_changes() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (_, owner) = account(tx, "mix-part-owner").await;
    let channel = new_channel(tx, &owner, 10).await;

    // Malformed input changes nothing and returns an empty set or NULL.
    for (jid, nick, visibility, nodes) in [
        ("Upper@remote.test", Some("a"), "default", vec![MESSAGES]),
        ("peer@remote.test", Some(""), "default", vec![MESSAGES]),
        ("peer@remote.test", Some("a"), "sometimes", vec![MESSAGES]),
        (
            "peer@remote.test",
            Some("a"),
            "default",
            vec!["urn:example:not-a-node"],
        ),
    ] {
        assert_eq!(
            join_as(tx, channel, jid, nick, visibility, false, &nodes).await,
            None
        );
    }
    assert_eq!(participant_count(tx, channel).await, 0);
    assert_eq!(
        join(tx, Uuid::new_v4(), "peer@remote.test", Some("a"))
            .await
            .as_deref(),
        Some("missing")
    );

    // The owner joins with the role the role table gives it; a joiner never
    // takes another participant's nick.
    let owner_joined = join_as(
        tx,
        channel,
        &owner,
        Some("Boss"),
        "default",
        false,
        &[MESSAGES, MESSAGES],
    )
    .await
    .unwrap();
    assert_eq!(owner_joined.outcome, "joined");
    assert_eq!(owner_joined.role.as_deref(), Some("owner"));
    assert_eq!(owner_joined.newly_joined, Some(true));
    assert_eq!(subscriptions(tx, channel, &owner).await, [MESSAGES]);
    assert_eq!(
        join(tx, channel, "peer@remote.test", Some("Boss"))
            .await
            .as_deref(),
        Some("nick_conflict")
    );
    // Address visibility must fit the channel.
    assert_eq!(
        join_as(
            tx,
            channel,
            "peer@remote.test",
            Some("Peer"),
            "never",
            false,
            &[]
        )
        .await
        .map(|joined| joined.outcome)
        .as_deref(),
        Some("not_allowed")
    );
    let peer = join_as(
        tx,
        channel,
        "peer@remote.test",
        Some("Peer"),
        "default",
        false,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        (peer.outcome.as_str(), peer.role.as_deref()),
        ("joined", Some("participant"))
    );
    // Joining again changes the nick and, when asked, the preferences.
    let again = join_as(
        tx,
        channel,
        "peer@remote.test",
        Some("Peer2"),
        "always",
        true,
        &[INFO],
    )
    .await
    .unwrap();
    assert_eq!(again.newly_joined, Some(false));
    assert_eq!(again.nick_changed, Some(true));
    assert_eq!(again.nick.as_deref(), Some("Peer2"));
    assert_eq!(again.jid_visibility.as_deref(), Some("always"));
    assert_eq!(subscriptions(tx, channel, "peer@remote.test").await, [INFO]);

    // Banned addresses and domains never join; the allow list admits only
    // listed addresses and role holders.
    ban(tx, channel, "spam.test", &owner).await;
    assert_eq!(
        join(tx, channel, "bot@spam.test", Some("Bot"))
            .await
            .as_deref(),
        Some("banned")
    );
    configure(tx, channel, &owner, "allowlist", 10, None).await;
    assert_eq!(
        join(tx, channel, "stranger@remote.test", Some("S"))
            .await
            .as_deref(),
        Some("not_allowed")
    );
    // A frozen channel keeps its participants and admits nobody new.
    configure(tx, channel, &owner, "open", 10, None).await;
    sqlx::query("UPDATE mix_channels SET owner_frozen_at=NOW() WHERE id=$1")
        .bind(channel)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        join(tx, channel, "late@remote.test", Some("Late"))
            .await
            .as_deref(),
        Some("not_allowed")
    );
    assert_eq!(
        join(tx, channel, "peer@remote.test", Some("Peer2"))
            .await
            .as_deref(),
        Some("joined")
    );
    sqlx::query("UPDATE mix_channels SET owner_frozen_at=NULL WHERE id=$1")
        .bind(channel)
        .execute(&mut *tx)
        .await
        .unwrap();

    // Nick changes and registrations never collide with another address.
    assert_eq!(
        set_nick(tx, channel, "peer@remote.test", "Boss")
            .await
            .as_deref(),
        Some("conflict")
    );
    assert_eq!(
        set_nick(tx, channel, "nobody@remote.test", "Free")
            .await
            .as_deref(),
        Some("not_participant")
    );
    assert_eq!(
        set_nick(tx, Uuid::new_v4(), "peer@remote.test", "Free")
            .await
            .as_deref(),
        Some("missing")
    );
    assert_eq!(set_nick(tx, channel, "peer@remote.test", "").await, None);
    assert_eq!(
        set_nick(tx, channel, "peer@remote.test", "Peer3")
            .await
            .as_deref(),
        Some("set")
    );
    assert_eq!(
        register(tx, SERVICE, "peer@remote.test", "Boss")
            .await
            .as_deref(),
        Some("conflict")
    );
    assert_eq!(
        register(tx, SERVICE, &owner, "Peer3").await.as_deref(),
        Some("conflict")
    );
    assert_eq!(
        register(tx, "Mix.Local.Test", "peer@remote.test", "Peer3").await,
        None
    );
    assert_eq!(
        register(tx, SERVICE, "peer@remote.test", "Peer3")
            .await
            .as_deref(),
        Some("registered")
    );
    assert_eq!(
        register(tx, SERVICE, "other@remote.test", "Peer3")
            .await
            .as_deref(),
        Some("conflict")
    );

    // Preferences fit the channel and need a participant; subscriptions name
    // only MIX nodes and never one node on both lists.
    let peer_id = participant_id(tx, channel, "peer@remote.test")
        .await
        .unwrap();
    for (participant, visibility, expected) in [
        (peer_id, "never", Some(false)),
        (peer_id, "sometimes", None),
        (Uuid::new_v4(), "default", Some(false)),
        (peer_id, "prefer not", Some(true)),
    ] {
        let stored: Option<bool> = sqlx::query_scalar(
            "SELECT northstar_mix_participant_preferences_put($1,$2,$3,'allow','block',FALSE,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
        )
        .bind(channel)
        .bind(participant)
        .bind(visibility)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(stored, expected, "{visibility}");
    }
    for (participant, subscribe, unsubscribe, expected) in [
        (peer_id, vec![PRESENCE], vec![PRESENCE], None),
        (peer_id, vec!["urn:example:not-a-node"], vec![], None),
        (Uuid::new_v4(), vec![PRESENCE], vec![], Some(false)),
        (peer_id, vec![PRESENCE, PRESENCE], vec![INFO], Some(true)),
    ] {
        let changed: Option<bool> =
            sqlx::query_scalar("SELECT northstar_mix_subscriptions_change($1,$2,$3,$4,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
                .bind(channel)
                .bind(participant)
                .bind(&subscribe)
                .bind(&unsubscribe)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(changed, expected);
    }
    // The rejoin above added the messages node; a join only adds nodes.
    assert_eq!(
        subscriptions(tx, channel, "peer@remote.test").await,
        [MESSAGES, PRESENCE]
    );
    let share_presence: bool = sqlx::query_scalar(
        "SELECT share_presence FROM mix_participant_preferences WHERE channel_id=$1 AND participant_id=$2",
    )
    .bind(channel)
    .bind(peer_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(!share_presence);

    // A ban removes only the addresses its stored entry matches.
    assert_eq!(
        join(tx, channel, "fan@remote.test", Some("Fan"))
            .await
            .as_deref(),
        Some("joined")
    );
    assert!(banned_remove(tx, channel, "remote.test").await.is_empty());
    assert_eq!(participant_count(tx, channel).await, 3);
    ban(tx, channel, "remote.test", &owner).await;
    assert_eq!(
        banned_remove(tx, channel, "remote.test").await.len(),
        2,
        "a domain entry removes every address at the domain"
    );
    assert_eq!(participant_count(tx, channel).await, 1);
    // The stable identity outlives the participant.
    let identity: Option<Uuid> = sqlx::query_scalar(
        "SELECT participant_id FROM mix_participant_identities WHERE channel_id=$1 AND jid='peer@remote.test'",
    )
    .bind(channel)
    .fetch_optional(&mut *tx)
    .await
    .unwrap();
    assert_eq!(identity, Some(peer_id));

    // A participant leaves only by its own address.
    let left: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_participant_leave($1,$2,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
            .bind(channel)
            .bind("Bad@remote.test")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(left, None);
    for expected in [Some(true), Some(false)] {
        let left: Option<bool> =
            sqlx::query_scalar("SELECT northstar_mix_participant_leave($1,$2,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
                .bind(channel)
                .bind(&owner)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(left, expected);
    }
    assert_eq!(participant_count(tx, channel).await, 0);
    transaction.rollback().await.unwrap();
}

/// Migration 0211's configuration checks each new local owner's account
/// before it writes; an account deleted before its grant now fails the
/// transaction instead of leaving the channel without that owner.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_channel_configure_fails_when_a_checked_owner_account_disappears() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (_, owner) = account(tx, "mix-grant-owner").await;
    let (heir_id, heir) = account(tx, "mix-grant-heir").await;
    let channel = new_channel(tx, &owner, 10).await;
    // Delete the heir's account between the configuration's check and its
    // grant: the channel row update fires this trigger in between.
    sqlx::query("SELECT set_config('northstar_test.grant_race_heir', $1, TRUE)")
        .bind(heir_id.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "CREATE FUNCTION pg_temp.mix_grant_race() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             DELETE FROM users WHERE id = current_setting('northstar_test.grant_race_heir')::UUID;
             RETURN NEW;
         END $$",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER mix_grant_race AFTER UPDATE ON mix_channels FOR EACH ROW EXECUTE FUNCTION pg_temp.mix_grant_race()",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mix_channels WHERE id=$1")
        .bind(channel)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let error = sqlx::query_scalar::<_, Option<String>>(
        "SELECT northstar_mix_channel_configure($1,$2,'open','visible',FALSE,10,10000,TRUE,FALSE,FALSE,'owners',FALSE,$3,$4,NULL,FALSE,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(channel)
    .bind(&owner)
    .bind(revision)
    .bind(vec![heir.clone()])
    .fetch_one(&mut *tx)
    .await
    .expect_err("a grant that lost its account must fail the configuration");
    assert_eq!(error_code(&error).as_deref(), Some("40001"), "{error}");
    assert!(error.to_string().contains("lost its account"), "{error}");
    transaction.rollback().await.unwrap();
}

async fn cleanup(pool: &PgPool, owner: &str, user: Uuid) {
    sqlx::query("DELETE FROM mix_channels WHERE creator_jid=$1")
        .bind(owner)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM mix_registered_nicks WHERE service_domain=$1 AND jid LIKE 'race-%'")
        .bind(SERVICE)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(pool)
        .await
        .unwrap();
}

/// The participant limit is a count, so a join that skipped the runtime must
/// still wait for a concurrent join to the same channel instead of counting
/// the same free place, and then find the channel full.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_participant_join_waits_for_a_concurrent_join_before_counting() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut setup = pool.acquire().await.unwrap();
    let (user, owner) = account(&mut setup, "mix-join-race").await;
    let channel = new_channel(&mut setup, &owner, 2).await;
    assert_eq!(
        join(&mut setup, channel, &owner, Some("Owner"))
            .await
            .as_deref(),
        Some("joined")
    );
    drop(setup);

    let mut first = pool.begin().await.unwrap();
    assert_eq!(
        join(&mut first, channel, "race-a@remote.test", Some("A"))
            .await
            .as_deref(),
        Some("joined")
    );
    for holder_is_runtime_lock in [false, true] {
        let mut second = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '300ms'")
            .execute(&mut *second)
            .await
            .unwrap();
        let error = if holder_is_runtime_lock {
            // The leave capability takes the same channel advisory lock.
            sqlx::query_scalar::<_, Option<bool>>(
                "SELECT northstar_mix_participant_leave($1,$2,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
            )
            .bind(channel)
            .bind(&owner)
            .fetch_one(&mut *second)
            .await
            .expect_err("a leave must wait for the concurrent join")
        } else {
            sqlx::query(JOIN)
                .bind(channel)
                .bind("race-b@remote.test")
                .bind("B")
                .bind("default")
                .bind(false)
                .bind(Vec::<String>::new())
                .fetch_optional(&mut *second)
                .await
                .expect_err("a concurrent join must wait for the channel locks")
        };
        assert_eq!(error_code(&error).as_deref(), Some("55P03"), "{error}");
        second.rollback().await.unwrap();
    }
    first.commit().await.unwrap();
    let mut third = pool.acquire().await.unwrap();
    assert_eq!(
        join(&mut third, channel, "race-b@remote.test", Some("B"))
            .await
            .as_deref(),
        Some("full")
    );
    assert_eq!(participant_count(&mut third, channel).await, 2);
    drop(third);
    cleanup(&pool, &owner, user).await;
}

/// Nick changes check for collisions under the channel lock, and a
/// registration under the same per-nick advisory lock the runtime takes, so
/// both wait for a concurrent holder.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_nick_changes_wait_for_the_channel_and_nick_locks() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut setup = pool.acquire().await.unwrap();
    let (user, owner) = account(&mut setup, "mix-nick-race").await;
    let channel = new_channel(&mut setup, &owner, 10).await;
    assert_eq!(
        join(&mut setup, channel, &owner, Some("Owner"))
            .await
            .as_deref(),
        Some("joined")
    );
    assert_eq!(
        join(&mut setup, channel, "race-c@remote.test", Some("C"))
            .await
            .as_deref(),
        Some("joined")
    );
    drop(setup);

    let mut first = pool.begin().await.unwrap();
    sqlx::query("SELECT count(*) FROM northstar_mix_channel_lock($1, TRUE)")
        .bind(channel)
        .execute(&mut *first)
        .await
        .unwrap();
    let mut second = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *second)
        .await
        .unwrap();
    let error = sqlx::query_scalar::<_, Option<String>>(
        "SELECT outcome FROM northstar_mix_participant_set_nick($1,$2,'Free','RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(channel)
    .bind("race-c@remote.test")
    .fetch_optional(&mut *second)
    .await
    .expect_err("a nick change must wait for the channel lock");
    assert_eq!(error_code(&error).as_deref(), Some("55P03"), "{error}");
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();

    let mut first = pool.begin().await.unwrap();
    assert_eq!(
        register(&mut first, SERVICE, "race-d@remote.test", "Shared")
            .await
            .as_deref(),
        Some("registered")
    );
    let mut second = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *second)
        .await
        .unwrap();
    let error = sqlx::query_scalar::<_, Option<String>>(
        "SELECT northstar_mix_registered_nick_put($1,'race-e@remote.test','Shared','RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(SERVICE)
    .fetch_one(&mut *second)
    .await
    .expect_err("a registration of the same nick must wait for the nick lock");
    assert_eq!(error_code(&error).as_deref(), Some("55P03"), "{error}");
    second.rollback().await.unwrap();
    first.commit().await.unwrap();
    let mut third = pool.acquire().await.unwrap();
    assert_eq!(
        register(&mut third, SERVICE, "race-e@remote.test", "Shared")
            .await
            .as_deref(),
        Some("conflict")
    );
    drop(third);
    cleanup(&pool, &owner, user).await;
}
