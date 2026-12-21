//! Migration 0202 moves every runtime write and lock on the first eight MUC
//! relations behind capability functions. Runtime keeps only SELECT on them,
//! so these tests call the routines directly with the arguments a compromised
//! runtime could choose, and pin the invariants the routines now own. Each
//! test runs in one transaction it rolls back.

use sqlx::{Connection, PgConnection};
use uuid::Uuid;

async fn account(connection: &mut PgConnection, prefix: &str) -> Uuid {
    let user = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user)
        .bind(format!("{prefix}-{}", &user.simple().to_string()[..10]))
        .execute(&mut *connection)
        .await
        .unwrap();
    // Migration 0236: the REST capabilities also need one of the account's
    // own live API sessions; every fixture account gets one.
    crate::support::issue_fixture_session(&mut *connection, user).await;
    user
}

async fn administrator(connection: &mut PgConnection, prefix: &str, disabled: bool) -> Uuid {
    let user = account(connection, prefix).await;
    sqlx::query("UPDATE users SET is_admin=TRUE,is_disabled=$2 WHERE id=$1")
        .bind(user)
        .bind(disabled)
        .execute(&mut *connection)
        .await
        .unwrap();
    user
}

fn localpart(prefix: &str) -> String {
    format!("{prefix}-{}", &Uuid::new_v4().simple().to_string()[..12])
}

async fn reserve(
    connection: &mut PgConnection,
    room: Uuid,
    localpart: &str,
    owner: Option<Uuid>,
    owner_jid: Option<&str>,
    configuration_owner: &str,
) -> Option<bool> {
    // Migration 0243: a local creator must be the proven stream actor; since
    // 0248 a federated one is the remote actor its peer credential proved.
    crate::support::record_test_hosted_domain(&mut *connection).await;
    if let Some(owner) = owner {
        crate::support::prove_muc_actor_directly(
            &mut *connection,
            room,
            owner,
            configuration_owner,
            Uuid::new_v4(),
        )
        .await;
    } else if owner_jid.is_some() {
        crate::support::prove_remote_muc_actor_directly(
            &mut *connection,
            room,
            configuration_owner,
            Uuid::new_v4(),
        )
        .await;
    }
    sqlx::query_scalar(
        "SELECT northstar_muc_room_reserve($1,$2,$3,$4,pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),$5)",
    )
    .bind(room)
    .bind(localpart)
    .bind(owner)
    .bind(owner_jid)
    .bind(configuration_owner)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn local_room(connection: &mut PgConnection, owner: Uuid) -> Uuid {
    let room = Uuid::new_v4();
    let name = localpart("muc-cap");
    assert_eq!(
        reserve(
            connection,
            room,
            &name,
            Some(owner),
            None,
            "owner@local.test/a"
        )
        .await,
        Some(true)
    );
    room
}

async fn scalar_bool(
    connection: &mut PgConnection,
    sql: &'static str,
    room: Uuid,
    user: Uuid,
) -> Option<bool> {
    sqlx::query_scalar(sql)
        .bind(room)
        .bind(user)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

/// Runs `sql` inside a savepoint and returns the SQLSTATE it raised.
async fn refusal(connection: &mut PgConnection, sql: &'static str) -> String {
    let mut savepoint = connection.begin().await.unwrap();
    let error = sqlx::query(sql)
        .execute(&mut *savepoint)
        .await
        .expect_err("the capability must refuse");
    savepoint.rollback().await.unwrap();
    error
        .as_database_error()
        .and_then(|error| error.code().map(|code| code.into_owned()))
        .unwrap_or_default()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn muc_room_reservation_keeps_one_live_room_and_one_owner() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "muc-cap-owner").await;
    let name = localpart("muc-cap");
    let room = Uuid::new_v4();
    assert_eq!(
        reserve(tx, room, &name, Some(owner), None, "owner@local.test/a").await,
        Some(true)
    );
    // A second live room under the same name is refused without a second owner.
    assert_eq!(
        reserve(
            tx,
            Uuid::new_v4(),
            &name,
            Some(owner),
            None,
            "owner@local.test/a"
        )
        .await,
        Some(false)
    );
    let owners: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM muc_affiliations WHERE room_id=$1 AND affiliation='owner'",
    )
    .bind(room)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(owners, 1);

    // A federated creator cannot hand its configuration lease to another JID.
    let remote = localpart("muc-cap-remote");
    assert_eq!(
        reserve(
            tx,
            Uuid::new_v4(),
            &remote,
            None,
            Some("creator@remote.test"),
            "other@remote.test/a"
        )
        .await,
        Some(false)
    );
    let remote_room = Uuid::new_v4();
    assert_eq!(
        reserve(
            tx,
            remote_room,
            &remote,
            None,
            Some("creator@remote.test"),
            "creator@remote.test/a"
        )
        .await,
        Some(true)
    );
    let external_owner: Option<String> = sqlx::query_scalar(
        "SELECT affiliation FROM muc_external_affiliations WHERE room_id=$1 AND jid='creator@remote.test'",
    )
    .bind(remote_room)
    .fetch_optional(&mut *tx)
    .await
    .unwrap();
    assert_eq!(external_owner.as_deref(), Some("owner"));

    // Exactly one owner kind, and the occupant-id secret is set only once.
    assert_eq!(
        reserve(
            tx,
            Uuid::new_v4(),
            &localpart("muc-cap"),
            Some(owner),
            Some("creator@remote.test"),
            "creator@remote.test/a"
        )
        .await,
        None
    );
    let secret_changed: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_muc_room_set_occupant_secret($1,pg_catalog.decode(pg_catalog.repeat('cd',32),'hex'))",
    )
    .bind(room)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(secret_changed, Some(false));

    // Destroying needs the current epoch; afterwards the name is free again.
    let stale: Vec<String> = sqlx::query_scalar(
        "SELECT localpart FROM northstar_muc_room_destroy($1,$2,'owner@local.test',NULL,NULL,$3)",
    )
    .bind(room)
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(stale.is_empty());
    let destroyed: Vec<String> = sqlx::query_scalar(
        "SELECT localpart FROM northstar_muc_room_destroy($1,$2,'owner@local.test',NULL,NULL,
             (SELECT room_epoch FROM muc_rooms WHERE id=$1))",
    )
    .bind(room)
    .bind(Uuid::new_v4())
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(destroyed, vec![name.clone()]);
    assert_eq!(
        reserve(
            tx,
            Uuid::new_v4(),
            &name,
            Some(owner),
            None,
            "owner@local.test/a"
        )
        .await,
        Some(true)
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn muc_affiliation_capabilities_keep_outcasts_out_and_refuse_malformed_requests() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "muc-cap-owner").await;
    let member = account(tx, "muc-cap-member").await;
    let room = local_room(tx, owner).await;
    let register = "SELECT northstar_muc_affiliation_register_nick($1,$2,NULL,'member-nick',
                        pg_catalog.decode(pg_catalog.repeat('01',32),'hex'))";
    assert_eq!(scalar_bool(tx, register, room, member).await, Some(true));

    // An outcast set by the single-node path loses the reserved nickname and
    // cannot register a new one.
    assert_eq!(
        scalar_bool(
            tx,
            "SELECT northstar_muc_affiliation_set($1,$2,NULL,'outcast',TRUE)",
            room,
            member
        )
        .await,
        Some(true)
    );
    let nick: Option<String> = sqlx::query_scalar(
        "SELECT reserved_nick FROM muc_affiliations WHERE room_id=$1 AND user_id=$2",
    )
    .bind(room)
    .bind(member)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(nick, None);
    assert_eq!(scalar_bool(tx, register, room, member).await, Some(false));
    let locked: Option<String> = sqlx::query_scalar(
        "SELECT affiliation FROM northstar_muc_affiliation_lock($1,$2,NULL,TRUE)",
    )
    .bind(room)
    .bind(member)
    .fetch_optional(&mut *tx)
    .await
    .unwrap();
    assert_eq!(locked.as_deref(), Some("outcast"));

    // Exactly one principal kind and a known affiliation, or NULL.
    for sql in [
        "SELECT northstar_muc_affiliation_set($1,$2,'x@remote.test','member',TRUE)",
        "SELECT northstar_muc_affiliation_set($1,$2,NULL,'none',TRUE)",
        "SELECT northstar_muc_affiliation_set($1,$2,NULL,'member',NULL)",
        "SELECT northstar_muc_affiliation_remove($1,$2,'x@remote.test')",
        "SELECT northstar_muc_affiliation_register_nick($1,$2,NULL,'n',
             pg_catalog.decode(pg_catalog.repeat('01',31),'hex'))",
        "SELECT northstar_muc_affiliation_register_nick($1,$2,NULL,'',
             pg_catalog.decode(pg_catalog.repeat('01',32),'hex'))",
    ] {
        assert_eq!(scalar_bool(tx, sql, room, member).await, None, "{sql}");
    }
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn muc_archive_retention_never_deletes_rows_from_the_last_day() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "muc-cap-owner").await;
    let room = local_room(tx, owner).await;
    let message = Uuid::new_v4();
    let stored: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_muc_message_store_discussion($1,$2,'room@conference.local.test/a','a',
             '<message/>',FALSE,'owner@local.test')",
    )
    .bind(message)
    .bind(room)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(stored, Some(true));
    for sql in [
        "SELECT northstar_muc_archive_expire_before('infinity',10000)",
        "SELECT northstar_muc_archive_expire_by_policy('infinity',1,10000)",
    ] {
        sqlx::query(sql).execute(&mut *tx).await.unwrap();
    }
    let kept: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM muc_messages WHERE id=$1)")
        .bind(message)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(kept);
    assert_eq!(
        refusal(
            tx,
            "SELECT northstar_muc_archive_expire_before('infinity',0)"
        )
        .await,
        "22023"
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn muc_archive_share_barrier_acts_only_for_an_enabled_administrator() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let stranger = account(tx, "muc-cap-stranger").await;
    let disabled = administrator(tx, "muc-cap-disabled", true).await;
    let admin = administrator(tx, "muc-cap-admin", false).await;
    let barrier = "SELECT northstar_muc_archive_lock_table_share($1)";
    let share_held = "SELECT EXISTS (SELECT 1 FROM pg_locks
         WHERE pid=pg_backend_pid() AND locktype='relation' AND mode='ShareLock'
           AND relation='muc_messages'::regclass)";
    for actor in [Some(stranger), Some(disabled), None] {
        let taken: Option<bool> = sqlx::query_scalar(barrier)
            .bind(actor)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(taken, actor.map(|_| false));
        let held: bool = sqlx::query_scalar(share_held)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert!(!held);
    }
    let taken: Option<bool> = sqlx::query_scalar(barrier)
        .bind(admin)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(taken, Some(true));
    let held: bool = sqlx::query_scalar(share_held)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(held);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn muc_retention_policy_is_owner_or_admin_and_an_owner_never_extends_it() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "muc-cap-owner").await;
    let stranger = account(tx, "muc-cap-stranger").await;
    let disabled = administrator(tx, "muc-cap-disabled", true).await;
    let admin = administrator(tx, "muc-cap-admin", false).await;
    let room = local_room(tx, owner).await;
    let mut apply = async |actor: Uuid, room: Uuid, days: Option<i32>, global: i64| {
        sqlx::query_as::<_, (String, Option<i32>)>(
            "SELECT outcome, previous_days FROM northstar_muc_retention_policy_apply($1,$2,$3,$4,
             repeat(replace($1::text,'-',''),2))",
        )
        .bind(actor)
        .bind(room)
        .bind(days)
        .bind(global)
        .fetch_optional(&mut *tx)
        .await
        .unwrap()
    };
    let forbidden = |previous: Option<i32>| Some(("forbidden".to_owned(), previous));
    assert_eq!(
        apply(owner, room, Some(30), 0).await,
        Some(("applied".to_owned(), None))
    );
    // An owner may shorten but never extend or remove the policy.
    assert_eq!(apply(owner, room, Some(60), 0).await, forbidden(Some(30)));
    assert_eq!(apply(owner, room, None, 0).await, forbidden(Some(30)));
    assert_eq!(
        apply(owner, room, Some(10), 0).await,
        Some(("applied".to_owned(), Some(30)))
    );
    // A stranger or a disabled administrator changes nothing.
    assert_eq!(apply(stranger, room, Some(5), 0).await, forbidden(None));
    assert_eq!(apply(disabled, room, Some(90), 0).await, forbidden(None));
    // An enabled administrator may extend it, inside the global ceiling.
    assert_eq!(
        apply(admin, room, Some(90), 0).await,
        Some(("applied".to_owned(), Some(10)))
    );
    assert_eq!(apply(admin, room, Some(500), 400).await, forbidden(None));
    assert_eq!(
        apply(admin, Uuid::new_v4(), Some(5), 0).await,
        Some(("missing".to_owned(), None))
    );
    assert_eq!(apply(admin, room, Some(5), 36_501).await, None);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn muc_destroy_intent_requires_a_pending_admin_operation_for_a_live_room() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "muc-cap-owner").await;
    let admin = administrator(tx, "muc-cap-admin", false).await;
    let room = local_room(tx, owner).await;
    let name: String = sqlx::query_scalar("SELECT localpart FROM muc_rooms WHERE id=$1")
        .bind(room)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let room_jid = format!("{name}@conference.local.test");
    // Only one destroy operation may be active per room, so the non-admin
    // actor's pending request targets a second live room.
    let second_room = local_room(tx, owner).await;
    let second_name: String = sqlx::query_scalar("SELECT localpart FROM muc_rooms WHERE id=$1")
        .bind(second_room)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let second_jid = format!("{second_name}@conference.local.test");
    let mut journal = async |actor: Uuid, kind: &str, target: &str, status: &str| {
        let operation = Uuid::new_v4();
        // A live journal row must hang off an idempotency reservation.
        let digest: Vec<u8> = operation
            .as_bytes()
            .iter()
            .copied()
            .cycle()
            .take(32)
            .collect();
        sqlx::query(
            "INSERT INTO api_idempotency_records
             (id,scope_hash,principal_hash,scope_key_id,request_actor_id,ownership_actor_id,
              principal_kind,method,route,request_fingerprint,request_id,state,
              lease_token,lease_expires_at,expires_at)
             VALUES($1,$2,$3,'0011223344556677',$4,$4,'admin','POST',
                    '/api/v1/admin/muc/destroy',$3,$1,'started',$1,
                    clock_timestamp()+INTERVAL '5 minutes',
                    clock_timestamp()+INTERVAL '1 hour')",
        )
        .bind(operation)
        .bind(&digest)
        .bind(vec![9_u8; 32])
        .bind(actor)
        .execute(&mut *tx)
        .await
        .unwrap();
        let inserted = sqlx::query(
            "INSERT INTO api_operation_journal(id,request_id,idempotency_id,actor_id,actor_subject_id,
                    actor_auth_generation,authorization_policy,kind,target,status,completed_at,payload)
             SELECT $1,$1,$1,$2,$2,actor.auth_generation,kind.authorization_policy,kind.kind,$4,$5,
                    CASE WHEN $5 IN ('pending','running') THEN NULL ELSE clock_timestamp() + INTERVAL '1 second' END,
                    CASE WHEN $3='admin.muc_destroy' THEN jsonb_build_object('room_jid',$4::text) ELSE '{}'::jsonb END
             FROM users AS actor JOIN api_operation_kinds AS kind ON kind.kind=$3
             WHERE actor.id=$2",
        )
        .bind(operation)
        .bind(actor)
        .bind(kind)
        .bind(target)
        .bind(status)
        .execute(&mut *tx)
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(inserted, 1, "unknown operation kind or actor");
        operation
    };
    let refused = [
        (
            journal(owner, "admin.muc_destroy", &second_jid, "pending").await,
            &second_jid,
            &second_name,
        ),
        (
            journal(admin, "admin.tls_reload", &room_jid, "pending").await,
            &room_jid,
            &name,
        ),
        (
            journal(
                admin,
                "admin.muc_destroy",
                "other@conference.local.test",
                "pending",
            )
            .await,
            &room_jid,
            &name,
        ),
        (
            journal(admin, "admin.muc_destroy", &room_jid, "succeeded").await,
            &room_jid,
            &name,
        ),
    ];
    let accepted = journal(admin, "admin.muc_destroy", &room_jid, "pending").await;
    let record = "SELECT northstar_muc_destroy_intent_record($1,$2,$3)";
    for (operation, jid, localpart) in refused {
        let recorded: Option<bool> = sqlx::query_scalar(record)
            .bind(jid)
            .bind(localpart)
            .bind(operation)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(recorded, Some(false));
    }
    let recorded: Option<bool> = sqlx::query_scalar(record)
        .bind(&room_jid)
        .bind(&name)
        .bind(accepted)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(recorded, Some(true));
    let locked: Vec<Uuid> =
        sqlx::query_scalar("SELECT operation_id FROM northstar_muc_destroy_intent_lock($1,$2,$3)")
            .bind(&room_jid)
            .bind(&name)
            .bind(accepted)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(locked, vec![accepted]);
    let removed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_muc_destroy_intent_remove($1)")
            .bind(accepted)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(removed, Some(true));
    let malformed: Option<bool> = sqlx::query_scalar(record)
        .bind("x")
        .bind(&name)
        .bind(accepted)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(malformed, None);
    transaction.rollback().await.unwrap();
}
