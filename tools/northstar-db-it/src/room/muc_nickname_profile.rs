//! MUC nicknames compare under the RFC 8266 PRECIS Nickname profile in the
//! PostgreSQL reservation and cluster occupancy checks.

use super::muc::create_harness_owned_schema;
use northstar_room_postgres::cluster_muc::*;
use northstar_room_postgres::muc::{
    get_or_create_muc_room, muc_nick_reserved_for_other, register_federated_muc_member,
    register_local_muc_member, MucRegistrationOutcome,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::time::Duration;
use uuid::Uuid;

const ROOM: &str = "nickname-profile";
const OWNER: &str = "owner@local.test/Phone";
const VARIANTS: [&str; 4] = [
    "Alice",
    "alice",
    "Alice ",
    "\u{ff21}\u{ff4c}\u{ff49}\u{ff43}\u{ff45}",
];

struct Fixture {
    admin: PgPool,
    pool: PgPool,
    schema: String,
    room_id: Uuid,
    room_epoch: Uuid,
    config_version: i64,
}

impl Fixture {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .unwrap();
        let schema = format!("muc_nick_test_{}", Uuid::new_v4().simple());
        create_harness_owned_schema(&admin, &schema).await;
        let search_path = format!("SET search_path TO {schema}");
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .after_connect(move |connection, _| {
                let statement = search_path.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .unwrap();
        crate::support::migrate(&pool).await.unwrap();
        crate::support::hosted_domain(&pool, "local.test").await;
        let owner = user(&pool, "owner").await;
        let (room, _) = get_or_create_muc_room(
            &pool,
            ROOM,
            owner,
            OWNER,
            crate::support::muc_actor(&pool, OWNER).await.as_ref(),
        )
        .await
        .unwrap();
        let config_version = sqlx::query_scalar(
            "UPDATE muc_rooms SET configuration_state='active',configuration_owner_jid=NULL,
                    configuration_expires_at=NULL
              WHERE id=$1 RETURNING config_version",
        )
        .bind(room.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        Self {
            admin,
            pool,
            schema,
            room_id: room.id,
            room_epoch: room.room_epoch,
            config_version,
        }
    }

    async fn join(&self, full_jid: &str, nick: &str) -> ClusterMucJoinOutcome {
        let bare_jid = full_jid.split_once('/').unwrap().0.to_owned();
        let join = crate::support::prove_cluster_join(
            &self.pool,
            ClusterMucJoin {
                operation_id: Uuid::new_v4(),
                room_id: self.room_id,
                expected_room_epoch: self.room_epoch,
                expected_config_version: self.config_version,
                principal: ClusterMucPrincipal::Federated {
                    bare_jid,
                    authenticated_domain: "remote.test".into(),
                },
                full_jid,
                nick,
                owner_node_id: "nick-node",
                connection_uuid: Uuid::new_v4(),
                connection_epoch: 1,
                sm_session_id: None,
                occupant_incarnation: Uuid::new_v4(),
                presence_payload: "<presence/>",
                lease: Duration::from_secs(90),
                actor_credential: None,
            },
        )
        .await;
        claim_cluster_muc_occupancy(&self.pool, join).await.unwrap()
    }

    async fn cleanup(self) {
        self.pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA {} CASCADE",
            self.schema
        )))
        .execute(&self.admin)
        .await
        .unwrap();
        self.admin.close().await;
    }
}

async fn user(pool: &PgPool, username: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test')")
        .bind(id)
        .bind(username)
        .execute(pool)
        .await
        .unwrap();
    id
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing at an isolated PostgreSQL database"]
async fn reserved_nicknames_conflict_under_the_nickname_profile() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let room_id = fixture.room_id;
    let bob = user(pool, "bob").await;
    let carol = user(pool, "carol").await;

    assert!(matches!(
        register_local_muc_member(
            pool,
            room_id,
            bob,
            "Alice",
            crate::support::room_owner(pool, room_id).await.proof()
        )
        .await
        .unwrap(),
        MucRegistrationOutcome::Registered { .. }
    ));
    for nick in VARIANTS {
        assert_eq!(
            register_local_muc_member(
                pool,
                room_id,
                carol,
                nick,
                crate::support::room_owner(pool, room_id).await.proof()
            )
            .await
            .unwrap(),
            MucRegistrationOutcome::Conflict,
            "{nick:?}"
        );
        assert!(muc_nick_reserved_for_other(pool, room_id, carol, nick)
            .await
            .unwrap());
        assert!(!muc_nick_reserved_for_other(pool, room_id, bob, nick)
            .await
            .unwrap());
        assert_eq!(
            register_federated_muc_member(
                pool,
                room_id,
                "mallory@remote.test",
                nick,
                crate::support::room_owner(pool, room_id).await.proof()
            )
            .await
            .unwrap(),
            MucRegistrationOutcome::Conflict,
            "{nick:?}"
        );
    }
    // The display form is stored as given.
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT reserved_nick FROM muc_affiliations WHERE room_id=$1 AND user_id=$2",
        )
        .bind(room_id)
        .bind(bob)
        .fetch_one(pool)
        .await
        .unwrap(),
        "Alice"
    );

    // A row stored before nicknames were compared by key may collide with
    // another account's reservation; its holder keeps the exact nickname.
    sqlx::query(
        "INSERT INTO muc_affiliations(room_id,user_id,affiliation,reserved_nick,updated_at)
         VALUES($1,$2,'member','ALICE',NOW())",
    )
    .bind(room_id)
    .bind(carol)
    .execute(pool)
    .await
    .unwrap();
    assert!(!muc_nick_reserved_for_other(pool, room_id, carol, "ALICE")
        .await
        .unwrap());
    assert!(muc_nick_reserved_for_other(pool, room_id, carol, "alice")
        .await
        .unwrap());
    assert!(!muc_nick_reserved_for_other(pool, room_id, bob, "Alice")
        .await
        .unwrap());
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing at an isolated PostgreSQL database"]
async fn cluster_occupancy_rejects_nickname_profile_duplicates() {
    let fixture = Fixture::new().await;
    assert!(matches!(
        fixture.join("first@remote.test/Phone", "Alice").await,
        ClusterMucJoinOutcome::Joined(_)
    ));
    for (index, nick) in VARIANTS.into_iter().enumerate() {
        let outcome = fixture
            .join(&format!("other{index}@remote.test/Phone"), nick)
            .await;
        assert!(
            matches!(outcome, ClusterMucJoinOutcome::NicknameConflict),
            "{nick:?}: {outcome:?}"
        );
    }
    assert!(matches!(
        fixture.join("bob@remote.test/Phone", "Bob").await,
        ClusterMucJoinOutcome::Joined(_)
    ));
    fixture.cleanup().await;
}

fn is_unique_violation(error: sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(ref error) if error.is_unique_violation())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing at an isolated PostgreSQL database"]
async fn nickname_keys_are_unique_per_room_in_the_database() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let room_id = fixture.room_id;
    let bob = user(pool, "bob").await;
    let carol = user(pool, "carol").await;
    assert!(matches!(
        register_local_muc_member(
            pool,
            room_id,
            bob,
            "Alice",
            crate::support::room_owner(pool, room_id).await.proof()
        )
        .await
        .unwrap(),
        MucRegistrationOutcome::Registered { .. }
    ));
    assert!(matches!(
        register_federated_muc_member(
            pool,
            room_id,
            "dave@remote.test",
            "Dave",
            crate::support::room_owner(pool, room_id).await.proof()
        )
        .await
        .unwrap(),
        MucRegistrationOutcome::Registered { .. }
    ));
    let key_of = |sql: &'static str, nick: &'static str| async move {
        sqlx::query_scalar::<_, Option<Vec<u8>>>(sql)
            .bind(room_id)
            .bind(nick)
            .fetch_one(pool)
            .await
            .unwrap()
            .expect("the nickname has a stored key")
    };
    let alice_key = key_of(
        "SELECT reserved_nick_key FROM muc_affiliations WHERE room_id=$1 AND reserved_nick=$2",
        "Alice",
    )
    .await;
    assert_eq!(alice_key.len(), 32);
    assert_eq!(
        key_of(
            "SELECT reserved_nick_key FROM muc_external_affiliations
              WHERE room_id=$1 AND reserved_nick=$2",
            "Dave",
        )
        .await
        .len(),
        32
    );

    // A writer that skipped the conflict check is stopped by the index.
    let error = sqlx::query(
        "INSERT INTO muc_affiliations(room_id,user_id,affiliation,reserved_nick,reserved_nick_key)
         VALUES($1,$2,'member','alice',$3)",
    )
    .bind(room_id)
    .bind(carol)
    .bind(&alice_key)
    .execute(pool)
    .await
    .unwrap_err();
    assert!(is_unique_violation(error));
    // Clearing a reservation clears its key.
    let error = sqlx::query(
        "UPDATE muc_affiliations SET reserved_nick=NULL WHERE room_id=$1 AND user_id=$2",
    )
    .bind(room_id)
    .bind(bob)
    .execute(pool)
    .await
    .unwrap_err();
    assert!(matches!(error, sqlx::Error::Database(ref error) if error.is_check_violation()));

    assert!(matches!(
        fixture.join("first@remote.test/Phone", "Bob").await,
        ClusterMucJoinOutcome::Joined(_)
    ));
    assert!(matches!(
        fixture.join("second@remote.test/Phone", "Erin").await,
        ClusterMucJoinOutcome::Joined(_)
    ));
    let bob_key = key_of(
        "SELECT nick_key FROM cluster_muc_occupancies WHERE room_id=$1 AND nick=$2",
        "Bob",
    )
    .await;
    let error = sqlx::query(
        "UPDATE cluster_muc_occupancies SET nick='bob',nick_key=$2
          WHERE room_id=$1 AND nick='Erin'",
    )
    .bind(room_id)
    .bind(&bob_key)
    .execute(pool)
    .await
    .unwrap_err();
    assert!(is_unique_violation(error));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing at an isolated PostgreSQL database"]
async fn backfill_keys_legacy_nicknames_and_leaves_collisions_unkeyed() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let room_id = fixture.room_id;
    let carol = user(pool, "carol").await;
    let dave = user(pool, "dave").await;
    let erin = user(pool, "erin").await;
    let frank = user(pool, "frank").await;
    // Rows written before keys existed: two of them already collide.
    for (user_id, nick) in [(carol, "ALICE"), (dave, "alice"), (erin, "Zed")] {
        sqlx::query(
            "INSERT INTO muc_affiliations(room_id,user_id,affiliation,reserved_nick)
             VALUES($1,$2,'member',$3)",
        )
        .bind(room_id)
        .bind(user_id)
        .bind(nick)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO muc_external_affiliations(room_id,jid,affiliation,reserved_nick)
         VALUES($1,'gina@remote.test','member','Gina')",
    )
    .bind(room_id)
    .execute(pool)
    .await
    .unwrap();
    assert!(matches!(
        fixture.join("first@remote.test/Phone", "Live").await,
        ClusterMucJoinOutcome::Joined(_)
    ));
    sqlx::query("UPDATE cluster_muc_occupancies SET nick_key=NULL WHERE room_id=$1")
        .bind(room_id)
        .execute(pool)
        .await
        .unwrap();

    // Unkeyed rows are still compared before the backfill.
    assert_eq!(
        register_local_muc_member(
            pool,
            room_id,
            frank,
            "zed",
            crate::support::room_owner(pool, room_id).await.proof()
        )
        .await
        .unwrap(),
        MucRegistrationOutcome::Conflict
    );
    assert!(matches!(
        fixture.join("second@remote.test/Phone", "LIVE").await,
        ClusterMucJoinOutcome::NicknameConflict
    ));

    let keyed = northstar_room_postgres::muc::backfill_muc_nick_keys(pool)
        .await
        .unwrap();
    assert_eq!(keyed, 4);
    let unkeyed: Vec<String> = sqlx::query_scalar(
        "SELECT reserved_nick FROM muc_affiliations
          WHERE room_id=$1 AND reserved_nick IS NOT NULL AND reserved_nick_key IS NULL",
    )
    .bind(room_id)
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(unkeyed.len(), 1, "{unkeyed:?}");
    assert!(["ALICE", "alice"].contains(&unkeyed[0].as_str()));
    // A second run finds nothing more to key.
    assert_eq!(
        northstar_room_postgres::muc::backfill_muc_nick_keys(pool)
            .await
            .unwrap(),
        0
    );

    // Both legacy holders keep their exact nickname, and nobody else gets it.
    for (user_id, nick) in [(carol, "ALICE"), (dave, "alice")] {
        assert!(matches!(
            register_local_muc_member(
                pool,
                room_id,
                user_id,
                nick,
                crate::support::room_owner(pool, room_id).await.proof()
            )
            .await
            .unwrap(),
            MucRegistrationOutcome::Registered { .. }
        ));
    }
    for nick in ["Alice", "zed", "gina"] {
        assert_eq!(
            register_local_muc_member(
                pool,
                room_id,
                frank,
                nick,
                crate::support::room_owner(pool, room_id).await.proof()
            )
            .await
            .unwrap(),
            MucRegistrationOutcome::Conflict,
            "{nick:?}"
        );
    }
    assert!(matches!(
        fixture.join("second@remote.test/Phone", "live").await,
        ClusterMucJoinOutcome::NicknameConflict
    ));
    fixture.cleanup().await;
}
