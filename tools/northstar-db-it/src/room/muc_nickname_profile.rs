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
        let owner = user(&pool, "owner").await;
        let (room, _) = get_or_create_muc_room(&pool, ROOM, owner, OWNER)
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
        claim_cluster_muc_occupancy(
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
            },
        )
        .await
        .unwrap()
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
        register_local_muc_member(pool, room_id, bob, "Alice")
            .await
            .unwrap(),
        MucRegistrationOutcome::Registered { .. }
    ));
    for nick in VARIANTS {
        assert_eq!(
            register_local_muc_member(pool, room_id, carol, nick)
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
            register_federated_muc_member(pool, room_id, "mallory@remote.test", nick)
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
