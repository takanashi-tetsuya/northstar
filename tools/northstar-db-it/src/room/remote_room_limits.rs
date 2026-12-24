//! A user of another server has no account that `MAX_MUC_ROOMS_PER_OWNER`
//! could count. The room reservation limits remote creators instead: each
//! one like an account, all users of one domain to a tenth of
//! `MAX_MUC_ROOMS_TOTAL` and all remote users to half of it. Each test runs
//! in a schema of its own because it changes the deployment limits.

use northstar_room_application::muc_service::{is_capacity_exhausted, MucRoomRead, MucService};
use northstar_workflows::room_effects::PostgresMucRepository;
use sqlx::PgPool;
use std::{borrow::Cow, future::Future, time::Duration};
use uuid::Uuid;

/// The advisory lock that orders remote creations.
const REMOTE_CREATION_LOCK: &str = "SELECT pg_advisory_xact_lock(1314079572, 5)";

struct Fixture {
    admin: PgPool,
    pool: PgPool,
    schema: String,
    service: MucService<PostgresMucRepository>,
}

impl Fixture {
    async fn schema() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("run this ignored test through scripts/muc-db-wsl.sh");
        let admin = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .unwrap();
        let schema = format!("muc_remote_test_{}", Uuid::new_v4().simple());
        super::muc::create_harness_owned_schema(&admin, &schema).await;
        let search_path = format!("SET search_path TO {schema}");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(12)
            .after_connect(move |connection, _| {
                let statement = search_path.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(statement))
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .unwrap();
        let service = MucService::new(PostgresMucRepository::new(pool.clone()), "local.test");
        Self {
            admin,
            pool,
            schema,
            service,
        }
    }

    async fn new(total: i64, per_owner: i64) -> Self {
        let fixture = Self::schema().await;
        fixture.migrate().await;
        fixture.limits(total, per_owner).await;
        fixture
    }

    async fn migrate(&self) {
        crate::support::migrate(&self.pool).await.unwrap();
        crate::support::hosted_domain(&self.pool, "local.test").await;
    }

    /// Install other room limits, as a start with the next capacity epoch does.
    async fn limits(&self, total: i64, per_owner: i64) {
        let epoch: i64 = sqlx::query_scalar(
            "SELECT configuration_epoch+1 FROM deployment_capacity_limits WHERE singleton",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap();
        let outcomes: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT change_kind,change_detail
               FROM northstar_deployment_capacity_reconcile($1,1000,$2,$3,1000,64,1000)",
        )
        .bind(epoch)
        .bind(total)
        .bind(per_owner)
        .fetch_all(&self.pool)
        .await
        .unwrap();
        assert_eq!(outcomes, [("reconciled".to_owned(), None)]);
    }

    /// The first join of `creator` (a bare JID) in the room `name`, as the
    /// federated presence handler performs it.
    async fn remote(&self, name: &str, creator: &str) -> anyhow::Result<(MucRoomRead, bool)> {
        let domain = creator.split('@').nth(1).unwrap();
        let credential = crate::support::peer_credential(&self.pool, domain).await;
        self.service
            .get_or_create_federated_room(name, &format!("{creator}/x"), Some(&credential))
            .await
    }

    async fn created(&self, name: &str, creator: &str) {
        let (_, created) = self.remote(name, creator).await.unwrap();
        assert!(created, "{creator} must be able to create {name}");
    }

    async fn refused(&self, name: &str, creator: &str) {
        let before = self.rows().await;
        let error = self.remote(name, creator).await.unwrap_err();
        // The federated join handler answers this error, like the local one,
        // with <resource-constraint/>; any other error would end the stream.
        assert!(is_capacity_exhausted(&error), "{creator}: {error:#}");
        assert_eq!(self.rows().await, before, "a refusal must leave nothing");
    }

    async fn account(&self, username: &str) -> Uuid {
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test')")
            .bind(user)
            .bind(username)
            .execute(&self.pool)
            .await
            .unwrap();
        user
    }

    async fn local(
        &self,
        name: &str,
        user: Uuid,
        username: &str,
    ) -> anyhow::Result<(MucRoomRead, bool)> {
        let full_jid = format!("{username}@local.test/x");
        let credential = crate::support::muc_actor(&self.pool, &full_jid).await;
        self.service
            .get_or_create_local_room(name, user, &full_jid, credential.as_ref())
            .await
    }

    async fn destroy(&self, name: &str) {
        let destroyed = sqlx::query(
            "UPDATE muc_rooms SET destroyed_at=clock_timestamp(),destroyed_operation_id=$2
              WHERE localpart=$1 AND destroyed_at IS NULL",
        )
        .bind(name)
        .bind(Uuid::new_v4())
        .execute(&self.pool)
        .await
        .unwrap();
        assert_eq!(destroyed.rows_affected(), 1);
    }

    /// Everything a creation writes: rooms, remote owners, capacity
    /// allocations and the used shard capacity.
    async fn rows(&self) -> (i64, i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM muc_rooms),
                    (SELECT count(*) FROM muc_external_affiliations),
                    (SELECT count(*) FROM deployment_capacity_allocations
                      WHERE resource_kind='muc_room'),
                    (SELECT sum(used)::bigint FROM deployment_capacity_shards
                      WHERE resource_kind='muc_room')",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn remove(self) {
        self.pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA {} CASCADE",
            self.schema
        )))
        .execute(&self.admin)
        .await
        .unwrap();
    }
}

/// None of these steps may wait for ever on a lock.
async fn bounded<T>(step: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), step)
        .await
        .expect("a room creation must not wait for ever")
}

#[tokio::test]
#[ignore = "requires the disposable database created by scripts/muc-db-wsl.sh"]
async fn one_remote_owner_creates_as_many_rooms_as_an_account() {
    let fixture = Fixture::new(100, 3).await;
    bounded(async {
        let owner = "owner@one.test";
        for index in 0..3 {
            fixture.created(&format!("own-{index}"), owner).await;
        }
        fixture.refused("own-3", owner).await;

        // An account gets the same error at the same number of rooms.
        let user = fixture.account("ann").await;
        for index in 0..3 {
            let (_, created) = fixture
                .local(&format!("ann-{index}"), user, "ann")
                .await
                .unwrap();
            assert!(created);
        }
        let error = fixture.local("ann-3", user, "ann").await.unwrap_err();
        assert!(is_capacity_exhausted(&error), "{error:#}");

        // At its limit the owner still enters rooms that exist.
        for name in ["own-0", "ann-0"] {
            let (_, created) = fixture.remote(name, owner).await.unwrap();
            assert!(!created);
        }
        // Another user of the domain has rooms of its own.
        fixture.created("other-0", "other@one.test").await;

        // Giving a room to somebody else makes no place for a new one.
        sqlx::query("UPDATE muc_external_affiliations SET jid='heir@elsewhere.test' WHERE jid=$1")
            .bind(owner)
            .execute(&fixture.pool)
            .await
            .unwrap();
        fixture.refused("own-3", owner).await;
        fixture.created("heir-0", "heir@elsewhere.test").await;

        // Only the end of a room does.
        fixture.destroy("own-1").await;
        fixture.created("own-3", owner).await;
        fixture.refused("own-4", owner).await;
    })
    .await;
    fixture.remove().await;
}

#[tokio::test]
#[ignore = "requires the disposable database created by scripts/muc-db-wsl.sh"]
async fn one_remote_domain_creates_a_tenth_of_the_rooms() {
    let fixture = Fixture::new(60, 2).await;
    bounded(async {
        for index in 0..6 {
            fixture
                .created(&format!("one-{index}"), &format!("user{index}@one.test"))
                .await;
        }
        for user in ["user0", "user9"] {
            fixture.refused("one-6", &format!("{user}@one.test")).await;
        }
        // Similar domains are other domains.
        for (index, domain) in ["two.test", "sub.one.test", "one.test.two"]
            .iter()
            .enumerate()
        {
            fixture
                .created(&format!("other-{index}"), &format!("user0@{domain}"))
                .await;
        }
        fixture.destroy("one-0").await;
        fixture.created("one-6", "user9@one.test").await;
        fixture.refused("one-7", "user8@one.test").await;

        // One owner may always reach the limit per owner.
        fixture.limits(60, 9).await;
        for index in 0..9 {
            fixture
                .created(&format!("big-{index}"), "owner@big.test")
                .await;
        }
        fixture.refused("big-9", "owner@big.test").await;
        fixture.refused("big-9", "second@big.test").await;
    })
    .await;
    fixture.remove().await;
}

#[tokio::test]
#[ignore = "requires the disposable database created by scripts/muc-db-wsl.sh"]
async fn remote_users_leave_half_of_the_rooms_to_local_users() {
    let fixture = Fixture::new(12, 2).await;
    bounded(async {
        for index in 0..6 {
            fixture
                .created(
                    &format!("remote-{index}"),
                    &format!("user{index}@domain{}.test", index / 2),
                )
                .await;
        }
        fixture.refused("remote-6", "user@fresh.test").await;
        // The other half is still there for the accounts of this server.
        for index in 0..6 {
            let username = format!("local{index}");
            let user = fixture.account(&username).await;
            let (_, created) = fixture
                .local(&format!("local-{index}"), user, &username)
                .await
                .unwrap();
            assert!(created);
        }
        let user = fixture.account("late").await;
        let error = fixture.local("local-6", user, "late").await.unwrap_err();
        assert!(is_capacity_exhausted(&error), "{error:#}");
        // The rooms of local users do not count against remote ones: only a
        // free remote place helps.
        fixture.destroy("local-0").await;
        fixture.refused("remote-6", "user@fresh.test").await;
        fixture.destroy("remote-0").await;
        fixture.created("remote-6", "user@fresh.test").await;
    })
    .await;
    fixture.remove().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the disposable database created by scripts/muc-db-wsl.sh"]
async fn concurrent_remote_creations_stay_within_the_limits() {
    let fixture = Fixture::new(20, 2).await;
    bounded(async {
        // Twelve domains ask at once for the ten rooms of all remote users.
        // Their credentials are issued first: the calls below only create.
        for index in 0..12 {
            crate::support::peer_credential(&fixture.pool, &format!("domain{index}.test")).await;
        }
        let results = futures::future::join_all((0..12).map(|index| {
            let fixture = &fixture;
            async move {
                fixture
                    .remote(
                        &format!("race-{index}"),
                        &format!("user@domain{index}.test"),
                    )
                    .await
            }
        }))
        .await;
        let mut created = 0;
        for result in results {
            match result {
                Ok((_, true)) => created += 1,
                Ok((_, false)) => panic!("every name is new"),
                Err(error) => assert!(is_capacity_exhausted(&error), "{error:#}"),
            }
        }
        assert_eq!(created, 10);
        assert_eq!(fixture.rows().await.0, 10);

        // A creation that is not committed yet counts: the next one waits
        // for it. Everything else goes on meanwhile.
        sqlx::query(
            "UPDATE muc_rooms SET destroyed_at=clock_timestamp(),destroyed_operation_id=id",
        )
        .execute(&fixture.pool)
        .await
        .unwrap();
        fixture.created("last-0", "owner@last.test").await;
        fixture.created("shared", "owner@shared.test").await;
        let user = fixture.account("ann").await;
        let mut first = fixture.pool.begin().await.unwrap();
        sqlx::query(REMOTE_CREATION_LOCK)
            .execute(&mut *first)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO muc_rooms(id,localpart,remote_creator_jid)
             VALUES(gen_random_uuid(),'last-1','owner@last.test')",
        )
        .execute(&mut *first)
        .await
        .unwrap();
        let second = fixture.remote("last-2", "owner@last.test");
        tokio::pin!(second);
        assert!(
            tokio::time::timeout(Duration::from_millis(500), &mut second)
                .await
                .is_err(),
            "the second creation must wait for the first"
        );
        let (_, created) = fixture.remote("shared", "guest@last.test").await.unwrap();
        assert!(!created, "a join of an existing room does not wait");
        // The open creation holds one of 64 capacity shards. A creation in
        // another shard, here one that is not remote, does not wait.
        let other_shard: Uuid = sqlx::query_scalar(
            "SELECT candidate.id
               FROM (SELECT gen_random_uuid() AS id FROM generate_series(1,2000)) candidate
              WHERE NOT EXISTS(SELECT 1 FROM deployment_capacity_allocations held
                                WHERE held.resource_kind='muc_room'
                                  AND held.shard=northstar_capacity_start_shard(candidate.id))
                AND northstar_capacity_start_shard(candidate.id)<20
              LIMIT 1",
        )
        .fetch_one(&mut *first)
        .await
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(10),
            sqlx::query("INSERT INTO muc_rooms(id,localpart,owner_id) VALUES($1,'ann-0',$2)")
                .bind(other_shard)
                .bind(user)
                .execute(&fixture.pool),
        )
        .await
        .expect("a local creation must not wait for remote ones")
        .unwrap();
        first.commit().await.unwrap();
        let error = second.await.unwrap_err();
        assert!(is_capacity_exhausted(&error), "{error:#}");
    })
    .await;
    fixture.remove().await;
}

#[tokio::test]
#[ignore = "requires the disposable database created by scripts/muc-db-wsl.sh"]
async fn rooms_above_the_remote_limits_keep_working() {
    let fixture = Fixture::schema().await;
    bounded(async {
        // A database of the version before the limits, whose rooms are nearly
        // all in the hands of one remote user.
        let predecessor = sqlx::migrate::Migrator {
            migrations: Cow::Owned(
                northstar_postgres::MIGRATOR
                    .iter()
                    .take_while(|migration| migration.description != "remote muc room limits")
                    .cloned()
                    .collect(),
            ),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        predecessor.run(&fixture.pool).await.unwrap();
        let user = fixture.account("ann").await;
        for statement in [
            // The last byte of these ids puts every room in a shard of its
            // own: a total of 40 leaves at most one room for each.
            "INSERT INTO muc_rooms(id,localpart,configuration_state)
             SELECT format('00000000-0000-4000-8000-%s',lpad(to_hex(n),12,'0'))::uuid,
                    'old-'||n,'active'
               FROM generate_series(1,30) n",
            "INSERT INTO muc_external_affiliations(room_id,jid,affiliation,updated_at)
             SELECT id,'owner@one.test','owner',NOW()-INTERVAL '2 days' FROM muc_rooms",
            // A later owner, and another affiliation that is no owner.
            "INSERT INTO muc_external_affiliations(room_id,jid,affiliation,updated_at)
             SELECT id,'helper@two.test','owner',NOW()-INTERVAL '1 day' FROM muc_rooms",
            "INSERT INTO muc_external_affiliations(room_id,jid,affiliation,updated_at)
             SELECT id,'member@three.test','member',NOW()-INTERVAL '3 days' FROM muc_rooms",
            // A room without any owner, which an account deletion leaves.
            "INSERT INTO muc_rooms(id,localpart)
             VALUES('00000000-0000-4000-8000-00000000001f','orphan')",
        ] {
            sqlx::query(statement).execute(&fixture.pool).await.unwrap();
        }
        sqlx::query("INSERT INTO muc_rooms(id,localpart,owner_id) VALUES($1,'ann-0',$2)")
            .bind(Uuid::from_u128(0x4000_8000_0000_0000_0020))
            .bind(user)
            .execute(&fixture.pool)
            .await
            .unwrap();
        fixture.migrate().await;
        let creators: Vec<(Option<String>, i64)> = sqlx::query_as(
            "SELECT remote_creator_jid,count(*) FROM muc_rooms GROUP BY 1 ORDER BY 1",
        )
        .fetch_all(&fixture.pool)
        .await
        .unwrap();
        assert_eq!(
            creators,
            [(Some("owner@one.test".to_owned()), 30), (None, 2)]
        );

        // The server starts with limits below what remote users already own.
        fixture.limits(40, 2).await;
        let before = fixture.rows().await;
        for creator in ["owner@one.test", "user@one.test", "user@fresh.test"] {
            fixture.refused("new", creator).await;
            let (room, created) = fixture.remote("old-7", creator).await.unwrap();
            assert!(!created);
            assert_eq!(room.room.localpart, "old-7");
        }
        assert_eq!(fixture.rows().await, before);
        // Local users still have what is left of the total.
        let (_, created) = fixture.local("ann-1", user, "ann").await.unwrap();
        assert!(created);
        // Remote creation starts again below the limit of all remote rooms.
        for index in 1..=11 {
            fixture.destroy(&format!("old-{index}")).await;
        }
        fixture.created("new", "user@fresh.test").await;
        fixture.refused("newer", "user@one.test").await;
    })
    .await;
    fixture.remove().await;
}
