//! Migration 0220 moves every runtime write and row lock on `mix_events`
//! behind capability functions and replaces the 0214 nick change so it honours
//! registered nicks. Runtime keeps only SELECT on the table, so these tests
//! call the routines directly with the arguments a compromised runtime could
//! choose, and pin the invariants the routines now own. Each
//! single-transaction test rolls back, and checks each effect in a later
//! statement.

use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

const DOMAIN: &str = "local.test";
const SERVICE: &str = "mix.local.test";
const MESSAGES: &str = "urn:xmpp:mix:nodes:messages";
const PRESENCE: &str = "urn:xmpp:mix:nodes:presence";
const PARTICIPANTS: &str = "urn:xmpp:mix:nodes:participants";
const INFO: &str = "urn:xmpp:mix:nodes:info";
const AVATAR_DATA: &str = "urn:xmpp:avatar:data";
const AVATAR_METADATA: &str = "urn:xmpp:avatar:metadata";
const PEER: &str = "peer@remote.test";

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

#[derive(Clone, Copy)]
struct Settings<'a> {
    max_events: i32,
    user_retraction: bool,
    administrator_retraction: &'a str,
    enforce_registered_nick: bool,
}

const DEFAULTS: Settings<'static> = Settings {
    max_events: 10000,
    user_retraction: false,
    administrator_retraction: "owners",
    enforce_registered_nick: false,
};

async fn configure(
    connection: &mut PgConnection,
    channel: Uuid,
    owner: &str,
    settings: Settings<'_>,
) {
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mix_channels WHERE id=$1")
        .bind(channel)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let applied: Option<String> = sqlx::query_scalar(
        "SELECT northstar_mix_channel_configure($1,$2,'open','visible',FALSE,10,$3,TRUE,FALSE,$4,$5,$6,$7,NULL,NULL,FALSE,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(channel)
    .bind(owner)
    .bind(settings.max_events)
    .bind(settings.user_retraction)
    .bind(settings.administrator_retraction)
    .bind(settings.enforce_registered_nick)
    .bind(revision)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(applied.as_deref(), Some("applied"));
}

async fn new_channel(connection: &mut PgConnection, owner: &str) -> Uuid {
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
    configure(connection, channel, owner, DEFAULTS).await;
    channel
}

async fn join(connection: &mut PgConnection, channel: Uuid, jid: &str, nick: &str) -> Uuid {
    let outcome: Option<String> = sqlx::query_scalar(
        "SELECT outcome FROM northstar_mix_participant_join($1,$2,$3,'default','allow','block',TRUE,FALSE,$4,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(channel)
    .bind(jid)
    .bind(nick)
    .bind(vec![MESSAGES.to_owned()])
    .fetch_optional(&mut *connection)
    .await
    .unwrap();
    assert_eq!(outcome.as_deref(), Some("joined"));
    sqlx::query_scalar("SELECT participant_id FROM mix_participants WHERE channel_id=$1 AND jid=$2")
        .bind(channel)
        .bind(jid)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

/// Calls the store capability; `None` is the empty set a refusal returns.
async fn store(
    connection: &mut PgConnection,
    channel: Uuid,
    node: &str,
    item_id: &str,
    publisher: Option<Uuid>,
    source: Option<&str>,
) -> Option<(bool, Option<Uuid>)> {
    sqlx::query("SELECT stored, event_id FROM northstar_mix_event_store($1,$2,$3,$4,'<item/>',$5)")
        .bind(channel)
        .bind(node)
        .bind(item_id)
        .bind(publisher)
        .bind(source)
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
        .map(|row| (row.get("stored"), row.get("event_id")))
}

async fn items(connection: &mut PgConnection, channel: Uuid, node: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT item_id FROM mix_events WHERE channel_id=$1 AND node=$2 ORDER BY created_at, id",
    )
    .bind(channel)
    .bind(node)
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

async fn register(connection: &mut PgConnection, jid: &str, nick: &str) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_mix_registered_nick_put($1,$2,$3,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
        .bind(SERVICE)
        .bind(jid)
        .bind(nick)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn tombstone(
    connection: &mut PgConnection,
    channel: Uuid,
    item: &str,
    actor: &str,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_mix_message_tombstone($1,$2,$3,'<retracted/>','RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
        .bind(channel)
        .bind(item)
        .bind(actor)
        .fetch_one(&mut *connection)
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
async fn mix_event_capabilities_refuse_malformed_foreign_and_unauthorised_changes() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (_, owner) = account(tx, "mix-event-owner").await;
    let channel = new_channel(tx, &owner).await;
    let owner_id = join(tx, channel, &owner, "Owner").await;
    let peer_id = join(tx, channel, PEER, "Peer").await;
    let peer_item = peer_id.to_string();
    let peer_source = format!("{PEER}/phone");

    // Malformed or foreign input changes nothing and returns an empty set.
    type Store<'a> = (Uuid, &'a str, &'a str, Option<Uuid>, Option<&'a str>);
    let refused: Vec<Store<'_>> = vec![
        (channel, "urn:example:unknown", "x", None, None),
        (channel, INFO, "", None, None),
        (channel, MESSAGES, "m", None, None),
        (channel, MESSAGES, "m", Some(Uuid::new_v4()), None),
        (
            channel,
            PARTICIPANTS,
            "not-the-publisher",
            Some(peer_id),
            None,
        ),
        (channel, PRESENCE, "p", Some(peer_id), None),
        (channel, PRESENCE, "p", Some(peer_id), Some("no-resource")),
        (
            channel,
            PRESENCE,
            "p",
            Some(peer_id),
            Some("other@remote.test/phone"),
        ),
        (channel, INFO, "i", None, Some("peer@remote.test/phone")),
        (Uuid::new_v4(), INFO, "i", None, None),
    ];
    for (target, node, item, publisher, source) in refused {
        assert_eq!(
            store(tx, target, node, item, publisher, source).await,
            None,
            "{node} {item:?} {source:?}"
        );
    }
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM mix_events WHERE channel_id=$1")
        .bind(channel)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(stored, 0);

    // A message keeps its first copy, and the publisher address comes from
    // the participant row rather than from the caller.
    let first = store(tx, channel, MESSAGES, "m-1", Some(peer_id), None).await;
    assert!(matches!(first, Some((true, Some(_)))), "{first:?}");
    assert_eq!(
        store(tx, channel, MESSAGES, "m-1", Some(owner_id), None).await,
        Some((false, None))
    );
    let publisher: String = sqlx::query_scalar(
        "SELECT publisher_jid FROM mix_events WHERE channel_id=$1 AND node=$2 AND item_id='m-1'",
    )
    .bind(channel)
    .bind(MESSAGES)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(publisher, PEER);

    // Information and avatar metadata keep only their newest item.
    for item in ["i-1", "i-2"] {
        assert!(matches!(
            store(tx, channel, INFO, item, None, None).await,
            Some((true, _))
        ));
    }
    assert_eq!(items(tx, channel, INFO).await, ["i-2"]);
    for item in ["a-1", "a-2"] {
        assert!(matches!(
            store(tx, channel, AVATAR_METADATA, item, None, None).await,
            Some((true, _))
        ));
    }
    assert_eq!(items(tx, channel, AVATAR_METADATA).await, ["a-2"]);
    // Replacing a current-state item keeps its row but names each
    // publication with a fresh event id, which the delivery outbox keys on.
    let row_id = || {
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM mix_events WHERE channel_id=$1 AND node=$2")
            .bind(channel)
            .bind(INFO)
    };
    let before = row_id().fetch_one(&mut *tx).await.unwrap();
    let Some((true, Some(first))) = store(tx, channel, INFO, "i-2", None, None).await else {
        panic!("expected a stored replacement");
    };
    let Some((true, Some(second))) = store(tx, channel, INFO, "i-2", None, None).await else {
        panic!("expected a stored replacement");
    };
    assert_ne!(first, second);
    assert_eq!(row_id().fetch_one(&mut *tx).await.unwrap(), before);

    // Removal is limited to items whose backing state is gone.
    assert!(matches!(
        store(tx, channel, PARTICIPANTS, &peer_item, Some(peer_id), None).await,
        Some((true, _))
    ));
    let remove = "SELECT northstar_mix_event_remove($1,$2,$3)";
    for (node, item, expected) in [
        (PARTICIPANTS, peer_item.as_str(), Some(false)),
        (MESSAGES, "m-1", None),
        (PRESENCE, "anything", None),
        (AVATAR_DATA, "missing", Some(false)),
        (AVATAR_METADATA, "a-2", Some(true)),
    ] {
        let removed: Option<bool> = sqlx::query_scalar(remove)
            .bind(channel)
            .bind(node)
            .bind(item)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(removed, expected, "{node} {item}");
    }
    assert_eq!(
        items(tx, channel, PARTICIPANTS).await,
        std::slice::from_ref(&peer_item)
    );
    assert_eq!(items(tx, channel, MESSAGES).await, ["m-1"]);

    // Presence belongs to the publisher's own resource.
    assert!(matches!(
        store(
            tx,
            channel,
            PRESENCE,
            &peer_item,
            Some(peer_id),
            Some(&peer_source)
        )
        .await,
        Some((true, _))
    ));
    let touch = "SELECT northstar_mix_presence_touch($1,$2,$3,'infinity')";
    let retract = "SELECT northstar_mix_presence_retract($1,$2,$3)";
    for (query, participant, expected) in [
        (touch, owner_id, Some(false)),
        (retract, owner_id, Some(false)),
        (touch, peer_id, Some(true)),
    ] {
        let changed: Option<bool> = sqlx::query_scalar(query)
            .bind(channel)
            .bind(participant)
            .bind(&peer_source)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(changed, expected, "{query} {participant}");
    }
    let future: bool = sqlx::query_scalar(
        "SELECT created_at <= clock_timestamp() FROM mix_events WHERE channel_id=$1 AND node=$2",
    )
    .bind(channel)
    .bind(PRESENCE)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(future, "a refresh must not move presence into the future");
    let expired: i64 =
        sqlx::query_scalar("SELECT count(*) FROM northstar_mix_presence_expire('infinity',0)")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(expired, 0);
    let removed: Vec<String> =
        sqlx::query_scalar("SELECT source_full_jid FROM northstar_mix_presence_remove($1,$2)")
            .bind(channel)
            .bind(peer_id)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(removed, std::slice::from_ref(&peer_source));
    assert!(items(tx, channel, PRESENCE).await.is_empty());

    // Retraction follows the channel's retraction rules.
    assert_eq!(tombstone(tx, channel, "m-1", "Bad Actor").await, None);
    assert_eq!(
        tombstone(tx, channel, "m-1", "stranger@remote.test").await,
        Some(false)
    );
    assert_eq!(tombstone(tx, channel, "m-1", PEER).await, Some(false));
    assert_eq!(tombstone(tx, channel, "m-1", &owner).await, Some(true));
    let payload: String = sqlx::query_scalar(
        "SELECT payload FROM mix_events WHERE channel_id=$1 AND node=$2 AND item_id='m-1'",
    )
    .bind(channel)
    .bind(MESSAGES)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(payload, "<retracted/>");
    configure(
        tx,
        channel,
        &owner,
        Settings {
            max_events: 100,
            user_retraction: true,
            administrator_retraction: "nobody",
            ..DEFAULTS
        },
    )
    .await;
    assert_eq!(tombstone(tx, channel, "m-1", &owner).await, Some(false));
    assert_eq!(tombstone(tx, channel, "m-1", PEER).await, Some(true));

    // Message history is pruned to the channel's stored limit.
    for index in 2..=101 {
        let item = format!("m-{index}");
        assert!(matches!(
            store(tx, channel, MESSAGES, &item, Some(peer_id), None).await,
            Some((true, _))
        ));
    }
    let kept = items(tx, channel, MESSAGES).await;
    assert_eq!(kept.len(), 100);
    assert_eq!(kept.first().map(String::as_str), Some("m-2"));
    transaction.rollback().await.unwrap();
}

/// A nick change must not get around a channel's registered-nick rule, nor
/// take a nick another address registered on the same service.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_nick_changes_honour_registered_nicks() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (_, owner) = account(tx, "mix-regnick-owner").await;
    let channel = new_channel(tx, &owner).await;
    join(tx, channel, &owner, "Owner").await;
    join(tx, channel, PEER, "Peer").await;
    assert_eq!(
        register(tx, "other@remote.test", "Taken").await.as_deref(),
        Some("registered")
    );
    assert_eq!(
        register(tx, PEER, "PeerReg").await.as_deref(),
        Some("registered")
    );

    assert_eq!(
        set_nick(tx, channel, PEER, "Taken").await.as_deref(),
        Some("conflict")
    );
    assert_eq!(
        set_nick(tx, channel, PEER, "Free").await.as_deref(),
        Some("set")
    );

    configure(
        tx,
        channel,
        &owner,
        Settings {
            enforce_registered_nick: true,
            ..DEFAULTS
        },
    )
    .await;
    assert_eq!(
        set_nick(tx, channel, PEER, "Elsewhere").await.as_deref(),
        Some("registered_nick_required")
    );
    assert_eq!(
        set_nick(tx, channel, PEER, "Taken").await.as_deref(),
        Some("conflict")
    );
    assert_eq!(
        set_nick(tx, channel, PEER, "PeerReg").await.as_deref(),
        Some("set")
    );
    // An address with no registration cannot pick a nick in such a channel.
    assert_eq!(
        set_nick(tx, channel, &owner, "AnyNick").await.as_deref(),
        Some("registered_nick_required")
    );
    let nick: String =
        sqlx::query_scalar("SELECT nick FROM mix_participants WHERE channel_id=$1 AND jid=$2")
            .bind(channel)
            .bind(PEER)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(nick, "PeerReg");
    transaction.rollback().await.unwrap();
}

async fn cleanup(pool: &PgPool, owner: &str, user: Uuid) {
    sqlx::query("DELETE FROM mix_channels WHERE creator_jid=$1")
        .bind(owner)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "DELETE FROM mix_registered_nicks WHERE service_domain=$1 AND jid LIKE 'event-race-%'",
    )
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

/// Event writes check retention and current-state rules under the channel
/// row lock the runtime takes, presence expiry skips items another
/// transaction holds, and a nick change waits for the per-nick lock before
/// checking registrations.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_event_writes_wait_for_the_channel_and_nick_locks() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    let mut setup = pool.acquire().await.unwrap();
    let (user, owner) = account(&mut setup, "mix-event-race").await;
    let channel = new_channel(&mut setup, &owner).await;
    join(&mut setup, channel, &owner, "Owner").await;
    let peer = "event-race-peer@remote.test";
    let peer_id = join(&mut setup, channel, peer, "Peer").await;
    let peer_source = format!("{peer}/phone");
    assert!(matches!(
        store(
            &mut setup,
            channel,
            PRESENCE,
            &peer_id.to_string(),
            Some(peer_id),
            Some(&peer_source)
        )
        .await,
        Some((true, _))
    ));
    drop(setup);

    // A store waits for a concurrent holder of the channel row lock.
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
    let error =
        sqlx::query("SELECT * FROM northstar_mix_event_store($1,$2,'race',$3,'<item/>',NULL)")
            .bind(channel)
            .bind(MESSAGES)
            .bind(peer_id)
            .fetch_optional(&mut *second)
            .await
            .expect_err("a store must wait for the channel lock");
    assert_eq!(error_code(&error).as_deref(), Some("55P03"), "{error}");
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();

    // Expiry skips a presence item that a projection holds.
    let mut first = pool.begin().await.unwrap();
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM northstar_mix_presence_lock($1)")
        .bind(channel)
        .fetch_one(&mut *first)
        .await
        .unwrap();
    assert_eq!(held, 1);
    let mut second = pool.begin().await.unwrap();
    let expired: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM northstar_mix_presence_expire('infinity',128) WHERE channel_id=$1",
    )
    .bind(channel)
    .fetch_one(&mut *second)
    .await
    .unwrap();
    assert_eq!(expired, 0);
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();

    // A nick change waits for a registration of the same nick.
    let mut first = pool.begin().await.unwrap();
    assert_eq!(
        register(&mut first, "event-race-other@remote.test", "Held")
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
        "SELECT outcome FROM northstar_mix_participant_set_nick($1,$2,'Held','RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(channel)
    .bind(peer)
    .fetch_optional(&mut *second)
    .await
    .expect_err("a nick change must wait for the nick lock");
    assert_eq!(error_code(&error).as_deref(), Some("55P03"), "{error}");
    second.rollback().await.unwrap();
    first.commit().await.unwrap();
    let mut third = pool.acquire().await.unwrap();
    assert_eq!(
        set_nick(&mut third, channel, peer, "Held").await.as_deref(),
        Some("conflict")
    );
    drop(third);
    cleanup(&pool, &owner, user).await;
}
