//! PostgreSQL coverage for the account, room and occupancy in a MAM snapshot.

use northstar_archive_application::{
    FederatedMamAdmissionOutcome, FederatedMamMetadataCommand, FederatedMamOutboxLimits,
    FederatedMamStreamRequest, FederatedMamStreamWriter, MamAccountOutcome, MamArchiveQuery,
    MamDbRoomReadOutcome, MamLocalAuthority, MamMetadataCommand, MamMetadataResult,
    MamOccupancyProof, MamPreferences, MamPreferencesGetCommand, MamPreferencesSetCommand,
    MamPreferencesWriter, MamQueryCommand, MamQueryRepository, MamQueryResult, MamQueryScope,
    MamRoomAccessOutcome, MamRoomReadAuthority, MamRsmPage, MamService,
};
use northstar_muc_xmpp::federated_muc::render_federated_mam_stream;
use northstar_room_core::stanza::MucMamProjectionError;
use northstar_workflows::mam_repository::PostgresMamRepository;
use northstar_workflows::mam_room::{
    mam_federated_room_archive_page_authorized, mam_room_archive_boundaries_authorized,
    mam_room_archive_page_authorized,
};
use sqlx::{postgres::PgPoolOptions, PgConnection, PgPool};
use std::time::Duration;
use uuid::Uuid;

pub(super) struct Fixture {
    url: String,
    schema: String,
    admin: PgPool,
    pub(super) pool: PgPool,
}

impl Fixture {
    pub(super) async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(60))
            .connect(&url)
            .await
            .unwrap();
        let schema = format!("history_identity_test_{}", Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .unwrap();
        eprintln!("isolated_schema_created={schema}");
        let pool = Self::connect(&url, &schema, false).await;
        crate::support::migrate(&pool).await.unwrap();
        crate::support::hosted_domain(&pool, "local.test").await;
        Self {
            url,
            schema,
            admin,
            pool,
        }
    }

    async fn connect(url: &str, schema: &str, read_only: bool) -> PgPool {
        let statement = format!("SET search_path TO {schema}");
        PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(60))
            .after_connect(move |connection, _| {
                let statement = statement.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                        .execute(&mut *connection)
                        .await?;
                    if read_only {
                        sqlx::query("SET default_transaction_read_only = on")
                            .execute(&mut *connection)
                            .await?;
                    }
                    Ok(())
                })
            })
            .connect(url)
            .await
            .unwrap()
    }

    pub(super) async fn cleanup(self) {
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

async fn account(pool: &PgPool, username: &str) -> MamLocalAuthority {
    let id = Uuid::new_v4();
    let auth_generation = sqlx::query_scalar(
        "INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test')
         RETURNING auth_generation",
    )
    .bind(id)
    .bind(username)
    .fetch_one(pool)
    .await
    .unwrap();
    MamLocalAuthority {
        id,
        username: username.to_owned(),
        auth_generation,
    }
}

pub(super) fn viewer(full_jid: &str, occupancy: Option<MamOccupancyProof>) -> MamRoomReadAuthority {
    MamRoomReadAuthority {
        full_jid: full_jid.to_owned(),
        occupancy,
    }
}

pub(super) fn query() -> MamArchiveQuery {
    MamArchiveQuery {
        with_jid: None,
        start: None,
        end: None,
        before_id: None,
        after_id: None,
        ids: Vec::new(),
        page: MamRsmPage::First,
        max: 50,
    }
}

fn room_scope(
    room: &str,
    account: &MamLocalAuthority,
    authority: &MamRoomReadAuthority,
) -> MamQueryScope {
    MamQueryScope::Room {
        localpart: room.to_owned(),
        account: account.clone(),
        authority: authority.clone(),
    }
}

async fn password_room(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO muc_rooms(id,localpart,password_hash,occupant_id_secret)
         VALUES(gen_random_uuid(),$1,'test-password',$2) RETURNING id",
    )
    .bind(name)
    .bind(vec![7_u8; 32])
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn occupancy(
    pool: &PgPool,
    room: Uuid,
    occupancy_epoch: i64,
    full_jid: &str,
    local_user_id: Option<Uuid>,
    lease_seconds: i32,
) -> MamOccupancyProof {
    let proof = MamOccupancyProof {
        occupant_incarnation: Uuid::new_v4(),
        connection_uuid: Uuid::new_v4(),
    };
    let (identity_kind, domain) = if local_user_id.is_some() {
        ("local", None)
    } else {
        ("federated", Some("remote.test"))
    };
    sqlx::query(
        "INSERT INTO cluster_muc_occupancies(
             room_id,room_epoch,occupant_incarnation,occupancy_epoch,config_version,
             identity_kind,local_user_id,bare_jid,full_jid,nick,authenticated_domain,
             owner_node_id,connection_uuid,connection_epoch,state,role,affiliation,lease_until)
         SELECT id,room_epoch,$2,$3,config_version,$4,$5,$6,$7,$3::bigint::text,$8,
                'mam-test-node',$9,1,'active','participant','none',
                clock_timestamp()+($10::int*INTERVAL '1 second')
           FROM muc_rooms WHERE id=$1",
    )
    .bind(room)
    .bind(proof.occupant_incarnation)
    .bind(occupancy_epoch)
    .bind(identity_kind)
    .bind(local_user_id)
    .bind(full_jid.split_once('/').unwrap().0)
    .bind(full_jid)
    .bind(domain)
    .bind(proof.connection_uuid)
    .bind(lease_seconds)
    .execute(pool)
    .await
    .unwrap();
    proof
}

async fn leave(connection: &mut PgConnection, room: Uuid, proof: MamOccupancyProof) {
    assert_eq!(
        sqlx::query(
            "UPDATE cluster_muc_occupancies SET state='left',ended_at=clock_timestamp()
              WHERE room_id=$1 AND occupant_incarnation=$2",
        )
        .bind(room)
        .bind(proof.occupant_incarnation)
        .execute(connection)
        .await
        .unwrap()
        .rows_affected(),
        1,
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoomReply {
    Allowed,
    Missing,
    Forbidden,
}

async fn assert_room_replies(
    repository: &PostgresMamRepository,
    room: &str,
    account: Option<&MamLocalAuthority>,
    authority: &MamRoomReadAuthority,
    expected: RoomReply,
) {
    let (form, metadata, page) = if let Some(account) = account {
        let scope = room_scope(room, account, authority);
        let form = repository
            .authorize_room(room, account, authority)
            .await
            .unwrap();
        let metadata = repository
            .get_boundaries(MamMetadataCommand {
                scope: scope.clone(),
            })
            .await
            .unwrap();
        let page = match repository
            .query_archive(MamQueryCommand {
                scope,
                query: query(),
            })
            .await
            .unwrap()
        {
            MamQueryResult::Page { room: Some(_), .. } => RoomReply::Allowed,
            MamQueryResult::ItemNotFound => RoomReply::Missing,
            MamQueryResult::Forbidden => RoomReply::Forbidden,
            other => panic!("unexpected local room page: {other:?}"),
        };
        (form, metadata, page)
    } else {
        let form = repository
            .authorize_federated_room(room, authority)
            .await
            .unwrap();
        let command = FederatedMamMetadataCommand::from_authenticated_actor(
            room.to_owned(),
            "remote.test",
            &authority.full_jid,
            authority.occupancy,
        )
        .unwrap();
        let metadata = repository.get_federated_boundaries(command).await.unwrap();
        let page = match repository
            .admit_federated_room_stream(
                FederatedMamOutboxLimits {
                    ttl_seconds: 300,
                    max_rows: 100,
                    max_bytes: 1024 * 1024,
                    max_per_domain: 100,
                },
                FederatedMamStreamRequest::new("remote.test", room, authority, &query()),
                |_| {
                    assert_eq!(
                        expected,
                        RoomReply::Allowed,
                        "unauthorized page reached rendering"
                    );
                    Ok(vec![
                        "<iq xmlns='jabber:server' type='result' id='mam-test'/>".to_owned(),
                    ])
                },
            )
            .await
            .unwrap()
        {
            FederatedMamAdmissionOutcome::Queued => RoomReply::Allowed,
            FederatedMamAdmissionOutcome::Missing => RoomReply::Missing,
            FederatedMamAdmissionOutcome::Forbidden => RoomReply::Forbidden,
            other => panic!("unexpected federated room page: {other:?}"),
        };
        (form, metadata, page)
    };
    let form = match form {
        MamRoomAccessOutcome::Allowed(_) => RoomReply::Allowed,
        MamRoomAccessOutcome::Missing => RoomReply::Missing,
        MamRoomAccessOutcome::Forbidden => RoomReply::Forbidden,
        other => panic!("unexpected room form: {other:?}"),
    };
    let metadata = match metadata {
        MamMetadataResult::Boundaries { room: Some(_), .. } => RoomReply::Allowed,
        MamMetadataResult::ItemNotFound => RoomReply::Missing,
        MamMetadataResult::Forbidden => RoomReply::Forbidden,
        other => panic!("unexpected room metadata: {other:?}"),
    };
    assert_eq!(
        (form, metadata, page),
        (expected, expected, expected),
        "{authority:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn muc_mam_requires_the_exact_live_occupancy_on_all_read_surfaces() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let repository = PostgresMamRepository::new(pool.clone());
    let account = account(pool, "viewer").await;
    let room = password_room(pool, "password-room").await;
    let mut connection = pool.acquire().await.unwrap();

    for (index, local, full_jid, other_resource) in [
        (
            1,
            Some(&account),
            "viewer@local.test/Phone",
            "viewer@local.test/Tablet",
        ),
        (
            2,
            None,
            "viewer@remote.test/Phone",
            "viewer@remote.test/Tablet",
        ),
    ] {
        let local_id = local.map(|account| account.id);
        let valid = occupancy(pool, room, index, full_jid, local_id, 600).await;
        let expires = occupancy(pool, room, index + 2, other_resource, local_id, -60).await;
        for (authority, expected) in [
            (viewer(full_jid, Some(valid)), RoomReply::Allowed),
            (viewer(full_jid, None), RoomReply::Forbidden),
            (
                viewer(
                    full_jid,
                    Some(MamOccupancyProof {
                        connection_uuid: Uuid::new_v4(),
                        ..valid
                    }),
                ),
                RoomReply::Forbidden,
            ),
            (
                viewer(
                    full_jid,
                    Some(MamOccupancyProof {
                        occupant_incarnation: Uuid::new_v4(),
                        ..valid
                    }),
                ),
                RoomReply::Forbidden,
            ),
            (viewer(other_resource, Some(valid)), RoomReply::Forbidden),
            (viewer(other_resource, Some(expires)), RoomReply::Forbidden),
        ] {
            assert_room_replies(&repository, "password-room", local, &authority, expected).await;
        }
        sqlx::query(
            "UPDATE cluster_muc_occupancies SET state='suspended'
              WHERE room_id=$1 AND occupant_incarnation=$2",
        )
        .bind(room)
        .bind(valid.occupant_incarnation)
        .execute(&mut *connection)
        .await
        .unwrap();
        assert_room_replies(
            &repository,
            "password-room",
            local,
            &viewer(full_jid, Some(valid)),
            RoomReply::Allowed,
        )
        .await;
        leave(&mut connection, room, valid).await;
        assert_room_replies(
            &repository,
            "password-room",
            local,
            &viewer(full_jid, Some(valid)),
            RoomReply::Forbidden,
        )
        .await;
    }
    drop(connection);
    fixture.cleanup().await;
}

pub(super) async fn room_message(connection: &mut PgConnection, room: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO muc_messages(id,room_id,sender_jid,nick,stanza,encrypted,message_kind,actor_scope)
         VALUES(gen_random_uuid(),$1,'sender@remote.test/Phone','Sender','<message/>',
                FALSE,'discussion','sender@remote.test')
         RETURNING id",
    )
    .bind(room)
    .fetch_one(connection)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn muc_mam_leave_during_page_read_keeps_a_serial_result() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let account = account(pool, "viewer").await;
    let room = password_room(pool, "leave-race").await;
    let local = occupancy(
        pool,
        room,
        1,
        "viewer@local.test/Phone",
        Some(account.id),
        600,
    )
    .await;
    let remote = occupancy(pool, room, 2, "viewer@remote.test/Phone", None, 600).await;
    let mut connection = pool.acquire().await.unwrap();
    let mut visible_ids = vec![room_message(&mut connection, room).await];
    drop(connection);

    for (proof, authority, federated) in [
        (local, viewer("viewer@local.test/Phone", Some(local)), false),
        (
            remote,
            viewer("viewer@remote.test/Phone", Some(remote)),
            true,
        ),
    ] {
        let mut leave_transaction = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE muc_messages IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *leave_transaction)
            .await
            .unwrap();
        let blocker = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *leave_transaction)
            .await
            .unwrap();
        let reader = {
            let pool = pool.clone();
            let account = account.clone();
            let authority = authority.clone();
            tokio::spawn(async move {
                if federated {
                    mam_federated_room_archive_page_authorized(
                        &pool,
                        "leave-race",
                        &authority,
                        &query(),
                    )
                    .await
                } else {
                    mam_room_archive_page_authorized(
                        &pool,
                        "leave-race",
                        &account,
                        &authority,
                        &query(),
                    )
                    .await
                }
            })
        };
        // The page only touches the locked table after the room and proof reads.
        crate::support::blocked_backend(pool, blocker).await;
        leave(&mut leave_transaction, room, proof).await;
        let after_leave = room_message(&mut leave_transaction, room).await;
        leave_transaction.commit().await.unwrap();

        let MamDbRoomReadOutcome::Allowed {
            value: Some(page), ..
        } = reader.await.unwrap().unwrap()
        else {
            panic!("the page must use its already-established pre-leave snapshot");
        };
        assert_eq!(page.total, Some(i64::try_from(visible_ids.len()).unwrap()));
        for id in &visible_ids {
            assert!(page.rows.iter().any(|row| row.id == *id));
        }
        assert!(page.rows.iter().all(|row| row.id != after_leave));
        visible_ids.push(after_leave);
        // A fresh read with the same cached proof cannot observe post-leave rows.
        let repository = PostgresMamRepository::new(pool.clone());
        let local_account = (!federated).then_some(&account);
        assert_room_replies(
            &repository,
            "leave-race",
            local_account,
            &authority,
            RoomReply::Forbidden,
        )
        .await;
    }
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn muc_mam_hides_locked_rooms_without_initializing_their_secret() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let repository = PostgresMamRepository::new(pool.clone());
    let owner_account = account(pool, "owner").await;
    let other_account = account(pool, "outsider").await;
    for (room, domain, local_owner, local_other) in [
        (
            "locked-local",
            "local.test",
            Some(&owner_account),
            Some(&other_account),
        ),
        ("locked-remote", "remote.test", None, None),
    ] {
        let owner = viewer(&format!("owner@{domain}/Phone"), None);
        let other_resource = viewer(&format!("owner@{domain}/Tablet"), None);
        let outsider = viewer(&format!("outsider@{domain}/Phone"), None);
        // A local reservation names its creating account; a federated one has
        // no local owner.
        sqlx::query(
            "INSERT INTO muc_rooms(id,localpart,owner_id,configuration_state,configuration_owner_jid,
                                   configuration_expires_at,occupant_id_secret)
             VALUES(gen_random_uuid(),$1,$3,'locked',$2,clock_timestamp()+INTERVAL '10 minutes',NULL)",
        )
        .bind(room)
        .bind(&owner.full_jid)
        .bind(local_owner.map(|account| account.id))
        .execute(pool)
        .await
        .unwrap();
        let secret = || {
            sqlx::query_scalar::<_, Option<Vec<u8>>>(
                "SELECT occupant_id_secret FROM muc_rooms WHERE localpart=$1",
            )
            .bind(room)
            .fetch_one(pool)
        };
        if local_owner.is_none() {
            assert!(!repository
                .federated_room_visible(room, &outsider.full_jid)
                .await
                .unwrap());
            assert_eq!(secret().await.unwrap(), None);
        }
        for (actor, account) in [(&outsider, local_other), (&other_resource, local_owner)] {
            assert_room_replies(&repository, room, account, actor, RoomReply::Missing).await;
            assert_eq!(secret().await.unwrap(), None);
        }
        assert_room_replies(&repository, room, local_owner, &owner, RoomReply::Allowed).await;
        assert_eq!(secret().await.unwrap().unwrap().len(), 32);
        sqlx::query(
            "UPDATE muc_rooms SET configuration_expires_at=clock_timestamp()-INTERVAL '1 second',
                                  occupant_id_secret=NULL WHERE localpart=$1",
        )
        .bind(room)
        .execute(pool)
        .await
        .unwrap();
        for (actor, account) in [
            (&owner, local_owner),
            (&outsider, local_other),
            (&other_resource, local_owner),
        ] {
            assert_room_replies(&repository, room, account, actor, RoomReply::Missing).await;
            assert_eq!(secret().await.unwrap(), None);
        }
    }
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn muc_mam_hides_a_locked_room_from_an_account_recreated_at_the_creators_address() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let repository = PostgresMamRepository::new(pool.clone());
    let room = "locked-recreated";
    let creator = account(pool, "creator").await;
    let full_jid = viewer("creator@local.test/Phone", None);
    let (reserved, created) = northstar_room_postgres::muc::get_or_create_muc_room(
        pool,
        room,
        creator.id,
        &full_jid.full_jid,
        crate::support::muc_actor(pool, &full_jid.full_jid)
            .await
            .as_ref(),
    )
    .await
    .unwrap();
    assert!(created && reserved.is_locked());
    assert_room_replies(
        &repository,
        room,
        Some(&creator),
        &full_jid,
        RoomReply::Allowed,
    )
    .await;

    // Deleting the creator keeps the locked room until its deadline but
    // clears its owner. The next account with the same username and resource
    // does not inherit the reservation.
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(creator.id)
        .execute(pool)
        .await
        .unwrap();
    let recreated = account(pool, "creator").await;
    assert_ne!(recreated.id, creator.id);
    let (owner_id, locked): (Option<Uuid>, bool) = sqlx::query_as(
        "SELECT owner_id,configuration_state='locked' AND configuration_expires_at>clock_timestamp()
           FROM muc_rooms WHERE localpart=$1 AND destroyed_at IS NULL",
    )
    .bind(room)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!((owner_id, locked), (None, true));
    assert_room_replies(
        &repository,
        room,
        Some(&recreated),
        &full_jid,
        RoomReply::Missing,
    )
    .await;
    fixture.cleanup().await;
}

async fn legacy_mam_room(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO muc_rooms(id,localpart,occupant_id_secret)
         VALUES(gen_random_uuid(),$1,NULL) RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn federated_mam_keeps_the_visible_legacy_repair_when_response_admission_fails() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let repository = PostgresMamRepository::new(pool.clone());
    let room = "visible-legacy-room";
    let authority = viewer("viewer@remote.test/Phone", None);
    let room_id = legacy_mam_room(pool, room).await;
    let mut connection = pool.acquire().await.unwrap();
    room_message(&mut connection, room_id).await;
    drop(connection);
    let result_id_seed = Uuid::new_v4();
    let outcome = repository
        .admit_federated_room_stream(
            FederatedMamOutboxLimits {
                ttl_seconds: 300,
                max_rows: 1,
                max_bytes: 1024 * 1024,
                max_per_domain: 1,
            },
            FederatedMamStreamRequest::new("remote.test", room, &authority, &query()),
            |page| {
                render_federated_mam_stream(
                    page,
                    "visible-legacy-room@conference.local.test",
                    &authority.full_jid,
                    "i",
                    None,
                    false,
                    result_id_seed,
                )
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome, FederatedMamAdmissionOutcome::OutboxRejected);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM s2s_outbox")
            .fetch_one(pool)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT occupant_id_secret FROM muc_rooms WHERE localpart=$1",
        )
        .bind(room)
        .fetch_one(pool)
        .await
        .unwrap()
        .len(),
        32
    );
    fixture.cleanup().await;
}

pub(super) async fn room_mam_evidence(pool: &PgPool, room_id: Uuid) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT to_jsonb(archive) FROM muc_messages archive WHERE room_id=$1 ORDER BY created_at,id",
    )
    .bind(room_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn federated_mam_projection_failure_never_admits_a_prefix() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let room = "projection-error-room";
    let authority = viewer("viewer@remote.test/Phone", None);
    let room_id = legacy_mam_room(pool, room).await;
    let room_evidence = || {
        sqlx::query_as::<_, (serde_json::Value, Option<Vec<u8>>)>(
            "SELECT to_jsonb(room)-'occupant_id_secret', occupant_id_secret FROM muc_rooms room WHERE id=$1",
        )
        .bind(room_id)
        .fetch_one(pool)
    };
    let (room_before, secret_before) = room_evidence().await.unwrap();
    assert!(secret_before.is_none());
    let valid_id = Uuid::new_v4();
    let corrupt_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO muc_messages(id,room_id,sender_jid,nick,stanza,encrypted,message_kind,actor_scope,created_at)
         VALUES($2,$1,'sender@remote.test/Phone','Sender','<message><body>visible</body></message>',
                FALSE,'discussion','sender@remote.test','2026-01-01 00:00:00+00'),
               ($3,$1,'sender@remote.test/Phone','Sender','<presence/>',
                FALSE,'discussion','sender@remote.test','2026-01-01 00:00:01+00')",
    )
    .bind(room_id)
    .bind(valid_id)
    .bind(corrupt_id)
    .execute(pool)
    .await
    .unwrap();
    let before = room_mam_evidence(pool, room_id).await;
    assert_eq!(before.len(), 2);
    assert!(before.iter().all(|row| row["retracted_at"].is_null()
        && row["retraction_action_id"].is_null()
        && row["message_kind"] == "discussion"));
    let (wake, mut receiver) = tokio::sync::mpsc::channel(2);
    let service = MamService::new(
        PostgresMamRepository::new(pool.clone()),
        FederatedMamOutboxLimits {
            ttl_seconds: 300,
            max_rows: 8,
            max_bytes: 1024 * 1024,
            max_per_domain: 8,
        },
        wake,
    );
    let result_id_seed = Uuid::new_v4();
    let render = |page: &northstar_archive_application::FederatedMamStreamPage| {
        render_federated_mam_stream(
            page,
            "projection-error-room@conference.local.test",
            &authority.full_jid,
            "i",
            None,
            false,
            result_id_seed,
        )
    };
    let error = service
        .admit_federated_room_stream(
            FederatedMamStreamRequest::new("remote.test", room, &authority, &query()),
            render,
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<MucMamProjectionError>(),
        Some(&MucMamProjectionError::Envelope)
    );
    assert!(receiver.try_recv().is_err());
    let outbox_count =
        || sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM s2s_outbox").fetch_one(pool);
    assert_eq!(outbox_count().await.unwrap(), 0);
    assert_eq!(room_mam_evidence(pool, room_id).await, before);
    let (room_after, repaired) = room_evidence().await.unwrap();
    assert_eq!(room_after, room_before);
    assert_eq!(repaired.unwrap().len(), 32);

    let valid_only = MamArchiveQuery {
        ids: vec![valid_id],
        ..query()
    };
    assert_eq!(
        service
            .admit_federated_room_stream(
                FederatedMamStreamRequest::new("remote.test", room, &authority, &valid_only),
                render,
            )
            .await
            .unwrap(),
        FederatedMamAdmissionOutcome::Queued
    );
    receiver
        .try_recv()
        .expect("the valid-only page must wake delivery");
    assert_eq!(outbox_count().await.unwrap(), 2);
    assert_eq!(room_mam_evidence(pool, room_id).await, before);
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn mam_stale_local_account_denies_reads_and_preference_writes() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let repository = PostgresMamRepository::new(pool.clone());
    sqlx::query(
        "INSERT INTO muc_rooms(id,localpart,occupant_id_secret)
         VALUES(gen_random_uuid(),'account-room',NULL)",
    )
    .execute(pool)
    .await
    .unwrap();
    for (username, mutation) in [
        ("disabled", "UPDATE users SET is_disabled=TRUE WHERE id=$1"),
        (
            "rotated",
            "UPDATE users SET auth_generation=auth_generation+1 WHERE id=$1",
        ),
        ("deleted", "DELETE FROM users WHERE id=$1"),
        (
            "renamed",
            "UPDATE users SET username='new-name' WHERE id=$1",
        ),
    ] {
        let account = account(pool, username).await;
        let previous = MamPreferences {
            default_policy: "never".to_owned(),
            always: vec!["kept@remote.test".to_owned()],
            never: Vec::new(),
        };
        assert_eq!(
            repository
                .set_preferences(MamPreferencesSetCommand {
                    authority: account.clone(),
                    preferences: previous,
                })
                .await
                .unwrap(),
            MamAccountOutcome::Authorized(())
        );
        sqlx::query(mutation)
            .bind(account.id)
            .execute(pool)
            .await
            .unwrap();
        let before = preference_rows(pool, account.id).await;
        let personal = MamQueryScope::Personal {
            authority: account.clone(),
        };
        let authority = viewer(&format!("{username}@local.test/Phone"), None);
        let local_room = room_scope("account-room", &account, &authority);
        for scope in [personal, local_room] {
            assert_eq!(
                repository
                    .query_archive(MamQueryCommand {
                        scope: scope.clone(),
                        query: query(),
                    })
                    .await
                    .unwrap(),
                MamQueryResult::StaleAccount
            );
            assert_eq!(
                repository
                    .get_boundaries(MamMetadataCommand { scope })
                    .await
                    .unwrap(),
                MamMetadataResult::StaleAccount
            );
        }
        assert_eq!(
            repository.authorize_personal(&account).await.unwrap(),
            MamAccountOutcome::StaleAccount
        );
        assert_eq!(
            repository
                .authorize_room("account-room", &account, &authority)
                .await
                .unwrap(),
            MamRoomAccessOutcome::StaleAccount
        );
        assert_eq!(
            repository
                .get_preferences(MamPreferencesGetCommand {
                    authority: account.clone(),
                })
                .await
                .unwrap(),
            MamAccountOutcome::StaleAccount
        );
        assert_eq!(
            repository
                .set_preferences(MamPreferencesSetCommand {
                    authority: account.clone(),
                    preferences: MamPreferences::default(),
                })
                .await
                .unwrap(),
            MamAccountOutcome::StaleAccount
        );
        assert_eq!(preference_rows(pool, account.id).await, before);
    }
    // A preference writer waiting on an account mutation must recheck the
    // winning account state before touching the preferences.
    let writer = account(pool, "waiting-writer").await;
    let mut disable = pool.begin().await.unwrap();
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(writer.id)
        .execute(&mut *disable)
        .await
        .unwrap();
    let blocker = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *disable)
        .await
        .unwrap();
    let command = MamPreferencesSetCommand {
        authority: writer.clone(),
        preferences: MamPreferences::default(),
    };
    let waiting_write = tokio::spawn(async move { repository.set_preferences(command).await });
    crate::support::blocked_backend(pool, blocker).await;
    disable.commit().await.unwrap();
    assert_eq!(
        waiting_write.await.unwrap().unwrap(),
        MamAccountOutcome::StaleAccount
    );
    assert_eq!(preference_rows(pool, writer.id).await, (None, Vec::new()));

    assert_eq!(
        sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT occupant_id_secret FROM muc_rooms WHERE localpart='account-room'",
        )
        .fetch_one(pool)
        .await
        .unwrap(),
        None
    );
    fixture.cleanup().await;
}

async fn preference_rows(pool: &PgPool, owner: Uuid) -> (Option<String>, Vec<String>) {
    let header = sqlx::query_scalar(
        "SELECT to_jsonb(prefs)::text FROM mam_preferences prefs WHERE user_id=$1",
    )
    .bind(owner)
    .fetch_optional(pool)
    .await
    .unwrap();
    let jids = sqlx::query_scalar(
        "SELECT to_jsonb(entry)::text FROM mam_preference_jids entry WHERE user_id=$1 ORDER BY jid",
    )
    .bind(owner)
    .fetch_all(pool)
    .await
    .unwrap();
    (header, jids)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn personal_mam_reads_work_on_read_only_connections() {
    let fixture = Fixture::new().await;
    let account = account(&fixture.pool, "reader").await;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO message_archive(id,owner_id,peer_jid,peer_full_jid,stanza,encrypted)
         VALUES(gen_random_uuid(),$1,'peer@remote.test','peer@remote.test/Phone','<message/>',FALSE)
         RETURNING id",
    )
    .bind(account.id)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    let read_pool = Fixture::connect(&fixture.url, &fixture.schema, true).await;
    assert_eq!(
        sqlx::query_scalar::<_, String>("SHOW default_transaction_read_only")
            .fetch_one(&read_pool)
            .await
            .unwrap(),
        "on"
    );
    let repository = PostgresMamRepository::new(read_pool.clone());
    let scope = MamQueryScope::Personal {
        authority: account.clone(),
    };
    let page = repository
        .query_archive(MamQueryCommand {
            scope: scope.clone(),
            query: query(),
        })
        .await
        .unwrap();
    assert!(matches!(page, MamQueryResult::Page { room: None, page }
        if page.rows.len() == 1 && page.rows[0].id == id));
    let boundaries = repository
        .get_boundaries(MamMetadataCommand { scope })
        .await
        .unwrap();
    assert!(matches!(boundaries, MamMetadataResult::Boundaries {
        room: None, start: Some(start), end: Some(end),
    } if start.id == id && end.id == id));
    assert_eq!(
        repository.authorize_personal(&account).await.unwrap(),
        MamAccountOutcome::Authorized(())
    );
    assert_eq!(
        repository
            .get_preferences(MamPreferencesGetCommand { authority: account })
            .await
            .unwrap(),
        MamAccountOutcome::Authorized(MamPreferences::default())
    );
    read_pool.close().await;
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn muc_mam_blocklist_never_filters_by_hidden_real_jids() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let account = account(pool, "viewer").await;
    let authority = viewer("viewer@local.test/Phone", None);
    let room: Uuid = sqlx::query_scalar(
        "INSERT INTO muc_rooms(id,localpart,non_anonymous,occupant_id_secret)
         VALUES(gen_random_uuid(),'semi-anonymous',FALSE,$1) RETURNING id",
    )
    .bind(vec![7_u8; 32])
    .fetch_one(pool)
    .await
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    // room_message() is sent by sender@remote.test, whom the reader blocks.
    let blocked = room_message(&mut connection, room).await;
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO muc_messages(id,room_id,sender_jid,nick,stanza,encrypted,message_kind,
                                  actor_scope,created_at)
         VALUES(gen_random_uuid(),$1,'other@remote.test/Phone','Other','<message/>',
                FALSE,'discussion','other@remote.test',clock_timestamp()+INTERVAL '1 second')
         RETURNING id",
    )
    .bind(room)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    drop(connection);
    sqlx::query("INSERT INTO blocked_jids(owner_id,blocked_jid) VALUES($1,'sender@remote.test')")
        .bind(account.id)
        .execute(pool)
        .await
        .unwrap();

    let read = |pool: PgPool, account: MamLocalAuthority, authority: MamRoomReadAuthority| async move {
        let MamDbRoomReadOutcome::Allowed {
            access,
            value: Some(page),
        } = mam_room_archive_page_authorized(
            &pool,
            "semi-anonymous",
            &account,
            &authority,
            &query(),
        )
        .await
        .unwrap()
        else {
            panic!("a public room archive is readable");
        };
        let MamDbRoomReadOutcome::Allowed {
            value: (first, _), ..
        } = mam_room_archive_boundaries_authorized(&pool, "semi-anonymous", &account, &authority)
            .await
            .unwrap()
        else {
            panic!("public room boundaries are readable");
        };
        (
            access.reveal_real_jid,
            page.total,
            page.rows.iter().map(|row| row.id).collect::<Vec<_>>(),
            first.map(|boundary| boundary.id),
        )
    };

    // The reader may not see real JIDs, so blocking one must not reveal which
    // nickname's messages belong to it.
    assert_eq!(
        read(pool.clone(), account.clone(), authority.clone()).await,
        (false, Some(2), vec![blocked, other], Some(blocked)),
    );

    // Where real JIDs are visible, the blocklist still applies.
    sqlx::query("UPDATE muc_rooms SET non_anonymous=TRUE WHERE id=$1")
        .bind(room)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(
        read(pool.clone(), account.clone(), authority.clone()).await,
        (true, Some(1), vec![other], Some(other)),
    );
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn mam_counts_stop_at_the_limit_and_keep_rsm_flags() {
    use northstar_archive_core::MAM_COUNT_LIMIT;
    use northstar_archive_postgres::mam_user_archive_page;

    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let owner = account(pool, "large-archive").await.id;
    let rows = MAM_COUNT_LIMIT + 5;
    sqlx::query(
        "INSERT INTO message_archive(id,owner_id,peer_jid,peer_full_jid,stanza,encrypted,created_at)
         SELECT gen_random_uuid(),$1,'peer@example.test','peer@example.test','<message/>',FALSE,
                TIMESTAMPTZ '2026-01-01 00:00:00Z' + n * INTERVAL '1 second'
           FROM generate_series(1,$2) AS n",
    )
    .bind(owner)
    .bind(rows)
    .execute(pool)
    .await
    .unwrap();
    let ids: Vec<(Uuid, northstar_time::DateTime<northstar_time::Utc>)> = sqlx::query_as(
        "SELECT id,created_at FROM message_archive WHERE owner_id=$1 ORDER BY created_at,id",
    )
    .bind(owner)
    .fetch_all(pool)
    .await
    .unwrap();
    let n = ids.len();
    assert_eq!(i64::try_from(n).unwrap(), rows);
    let id = |index: usize| ids[index].0;

    let check = async |query: MamArchiveQuery,
                       expected: &[usize],
                       total: Option<i64>,
                       first_index: Option<i64>,
                       complete: bool| {
        let page = mam_user_archive_page(pool, owner, &query)
            .await
            .unwrap()
            .expect("every cursor is visible");
        assert_eq!(
            (
                page.rows.iter().map(|row| row.id).collect::<Vec<_>>(),
                page.total,
                page.first_index,
                page.complete,
            ),
            (
                expected.iter().map(|index| id(*index)).collect::<Vec<_>>(),
                total,
                first_index,
                complete,
            ),
            "{:?}",
            query.page
        );
    };
    let paged = |page: MamRsmPage| MamArchiveQuery {
        page,
        max: 3,
        ..query()
    };

    // The archive is larger than the count limit: the count is omitted, and
    // an index is reported only where it is known or below the limit.
    check(paged(MamRsmPage::First), &[0, 1, 2], None, Some(0), false).await;
    check(
        paged(MamRsmPage::Index(5)),
        &[5, 6, 7],
        None,
        Some(5),
        false,
    )
    .await;
    check(
        paged(MamRsmPage::After(id(2))),
        &[3, 4, 5],
        None,
        Some(3),
        false,
    )
    .await;
    check(
        paged(MamRsmPage::After(id(n - 4))),
        &[n - 3, n - 2, n - 1],
        None,
        None,
        true,
    )
    .await;
    check(
        paged(MamRsmPage::Before(id(n - 1))),
        &[n - 4, n - 3, n - 2],
        None,
        None,
        false,
    )
    .await;
    check(
        paged(MamRsmPage::Last),
        &[n - 3, n - 2, n - 1],
        None,
        None,
        false,
    )
    .await;

    // A form that selects fewer rows than the limit keeps exact counts, and
    // its last page's index follows from the total.
    let recent = |page: MamRsmPage| MamArchiveQuery {
        start: Some(ids[n - 6].1),
        ..paged(page)
    };
    check(
        recent(MamRsmPage::Last),
        &[n - 3, n - 2, n - 1],
        Some(6),
        Some(3),
        false,
    )
    .await;
    check(
        recent(MamRsmPage::First),
        &[n - 6, n - 5, n - 4],
        Some(6),
        Some(0),
        false,
    )
    .await;
    check(
        recent(MamRsmPage::After(id(n - 5))),
        &[n - 4, n - 3, n - 2],
        Some(6),
        Some(2),
        false,
    )
    .await;
    check(
        recent(MamRsmPage::Before(id(n - 4))),
        &[n - 6, n - 5],
        Some(6),
        Some(0),
        true,
    )
    .await;
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn mam_pages_end_at_the_byte_limit_in_both_directions() {
    use northstar_archive_core::MAM_PAGE_BYTES;
    use northstar_archive_postgres::{mam_archive_page_for, MamArchiveSource};
    use MamRsmPage::{After, Before, First, Index, Last};

    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let owner = account(pool, "large-messages").await.id;
    let room = password_room(pool, "large-messages").await;
    // Two messages fit one page, but not three; the fourth is larger than a page.
    let sizes = [600, 300, 200, 1100, 10, 10].map(|kib: i64| kib * 1024);
    assert!(sizes[3] > MAM_PAGE_BYTES);
    let mut personal = Vec::new();
    let mut discussion = Vec::new();
    for (second, bytes) in (0_i32..).zip(sizes) {
        let stanza = "x".repeat(usize::try_from(bytes).unwrap());
        for (ids, owner, insert) in [
            (
                &mut personal,
                owner,
                "INSERT INTO message_archive(id,owner_id,peer_jid,peer_full_jid,stanza,encrypted,created_at)
                 VALUES(gen_random_uuid(),$1,'peer@example.test','peer@example.test',$2,FALSE,
                        TIMESTAMPTZ '2026-01-01 00:00:00Z' + $3::integer * INTERVAL '1 second')
                 RETURNING id",
            ),
            (
                &mut discussion,
                room,
                "INSERT INTO muc_messages(id,room_id,sender_jid,nick,stanza,encrypted,message_kind,actor_scope,created_at)
                 VALUES(gen_random_uuid(),$1,'sender@remote.test/Phone','Sender',$2,FALSE,
                        'discussion','sender@remote.test',
                        TIMESTAMPTZ '2026-01-01 00:00:00Z' + $3::integer * INTERVAL '1 second')
                 RETURNING id",
            ),
        ] {
            ids.push(
                sqlx::query_scalar::<_, Uuid>(insert)
                    .bind(owner)
                    .bind(&stanza)
                    .bind(second)
                    .fetch_one(pool)
                    .await
                    .unwrap(),
            );
        }
    }

    for (source, ids) in [
        (MamArchiveSource::User(owner), personal),
        (MamArchiveSource::Muc(room), discussion),
    ] {
        for (page, max, expected, first_index, complete) in [
            (First, 100, 0..2, 0, false),
            (After(ids[1]), 100, 2..3, 2, false),
            (After(ids[2]), 100, 3..4, 3, false),
            (After(ids[3]), 100, 4..6, 4, true),
            (Last, 100, 4..6, 4, false),
            (Before(ids[4]), 100, 3..4, 3, false),
            (Before(ids[3]), 100, 1..3, 1, false),
            (Before(ids[1]), 100, 0..1, 0, true),
            (Index(1), 100, 1..3, 1, false),
            (After(ids[3]), 1, 4..5, 4, false),
            (Last, 0, 0..0, 0, false),
        ] {
            let result = mam_archive_page_for(
                pool,
                source,
                None,
                &MamArchiveQuery {
                    page,
                    max,
                    ..query()
                },
            )
            .await
            .unwrap()
            .expect("every cursor is visible");
            let rows: Vec<_> = result
                .rows
                .iter()
                .map(|row| (row.id, row.stanza.len() as i64))
                .collect();
            let expected: Vec<_> = expected.map(|index| (ids[index], sizes[index])).collect();
            assert_eq!(rows, expected, "{page:?}");
            assert_eq!(
                (result.total, result.first_index, result.complete),
                (Some(6), Some(first_index), complete),
                "{page:?}"
            );
        }
    }
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn personal_archive_rows_are_stamped_after_the_account_lock_wait() {
    use northstar_message_postgres::personal_history::{
        PersonalArchiveWrite, PersonalHistoryAdmission,
    };
    use northstar_workflows::personal_history::admit_personal_history;

    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let owner = account(pool, "stamped-owner").await.id;
    // A writer that holds the account row makes the admission wait for its
    // account lock after its transaction has started.
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM users WHERE id=$1 FOR UPDATE")
        .bind(owner)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let blocker_pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    let archive_id = Uuid::new_v4();
    let admission = {
        let pool = pool.clone();
        tokio::spawn(async move {
            admit_personal_history(
                &pool,
                None,
                &[PersonalArchiveWrite {
                    id: archive_id,
                    owner_id: owner,
                    peer_jid: "peer@example.test/phone",
                    stanza: "<message/>",
                    encrypted: false,
                    stanza_id: None,
                }],
            )
            .await
        })
    };
    crate::support::blocked_backend(pool, blocker_pid).await;
    let released_at: northstar_time::DateTime<northstar_time::Utc> =
        sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
    blocker.commit().await.unwrap();
    assert_eq!(
        admission.await.unwrap().unwrap(),
        PersonalHistoryAdmission::Stored(vec![archive_id])
    );
    let created_at: northstar_time::DateTime<northstar_time::Utc> =
        sqlx::query_scalar("SELECT created_at FROM message_archive WHERE id=$1")
            .bind(archive_id)
            .fetch_one(pool)
            .await
            .unwrap();
    // A transaction-start stamp would precede the lock release and could sort
    // behind rows that other writers committed meanwhile.
    assert!(
        created_at > released_at,
        "archive row stamped {created_at} before the lock was released at {released_at}"
    );
    fixture.cleanup().await;
}
