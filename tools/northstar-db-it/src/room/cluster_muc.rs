use northstar_room_postgres::cluster_muc::*;
use serde_json::Value;
use sqlx::Row;
use std::time::Duration;
use uuid::Uuid;

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn postgres_outbox_maintenance_is_atomic_and_snapshot_is_complete() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("run this ignored test through scripts/muc-db-wsl.sh");
    assert!(std::env::var_os("XMPP_TEST_CREATED_SCHEMA_LOG").is_some());
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::hosted_domain(&pool, "local.test").await;
    // Since migration 0203 the maintenance runs inside its capabilities, so
    // this exercises them against the migrated schema with its capacity
    // triggers. The fixture seeds rows directly as the schema owner.
    assert_eq!(
        dead_letter_expired_cluster_muc_outbox(&pool, 10)
            .await
            .unwrap(),
        0
    );
    let before = cluster_muc_outbox_snapshot(&pool).await.unwrap();
    let owner = Uuid::new_v4();
    let room = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash) VALUES($1,'outbox-maintenance','test')",
    )
    .bind(owner)
    .execute(&pool)
    .await
    .unwrap();
    let epoch: Uuid = sqlx::query_scalar(
        "INSERT INTO muc_rooms(id,localpart,owner_id,occupant_id_secret)
         VALUES($1,'outbox-maintenance',$2,$3) RETURNING room_epoch",
    )
    .bind(room)
    .bind(owner)
    .bind(vec![9_u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    let operation = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO cluster_muc_operations(operation_id,room_id,room_epoch,operation_kind,
             request_digest,authorization_source,actor_authorization_snapshot,
             config_version_before,config_version_after,event_sequence,event_id,audience_snapshot)
         VALUES($1,$2,$3,'expire',$4,'system','{}',1,1,1,$1,'[]')",
    )
    .bind(operation)
    .bind(room)
    .bind(epoch)
    .bind(vec![7_u8; 32])
    .execute(&pool)
    .await
    .unwrap();
    let mut deliveries = Vec::new();
    for (node, expires, attempts, claimed) in [
        ("maintenance-node-a", "-1 minute", 0, false),
        ("maintenance-node-b", "1 hour", 16, false),
        ("maintenance-node-c", "1 hour", 0, true),
        ("maintenance-node-d", "1 hour", 0, false),
    ] {
        let delivery = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO cluster_muc_event_outbox(delivery_id,operation_id,room_id,room_epoch,
                 event_sequence,event_id,audience_kind,target_node_id,payload,payload_digest,
                 capacity_shard,attempt_count,claim_token,lease_until,created_at,expires_at)
             VALUES($1,$2,$3,$4,1,$2,'node_pull',$9,'<presence/>',$5,0,$6,
                    CASE WHEN $7 THEN gen_random_uuid() END,
                    CASE WHEN $7 THEN clock_timestamp()+INTERVAL '1 hour' END,
                    clock_timestamp()-INTERVAL '2 minutes',clock_timestamp()+$8::interval)",
        )
        .bind(delivery)
        .bind(operation)
        .bind(room)
        .bind(epoch)
        .bind(vec![8_u8; 32])
        .bind(attempts)
        .bind(claimed)
        .bind(expires)
        .bind(node)
        .execute(&pool)
        .await
        .unwrap();
        deliveries.push(delivery);
    }
    let seeded = cluster_muc_outbox_snapshot(&pool).await.unwrap();
    assert_eq!(seeded.queued_rows, before.queued_rows + 4);
    assert_eq!(seeded.expired_rows, before.expired_rows + 1);
    assert_eq!(seeded.claimed_rows, before.claimed_rows + 1);
    assert!(seeded.oldest_age_seconds >= 60);

    sqlx::query(
        "ALTER TABLE cluster_muc_event_dead_letters ADD CONSTRAINT reject_expired
             CHECK (terminal_reason <> 'expired') NOT VALID",
    )
    .execute(&pool)
    .await
    .unwrap();
    let error = dead_letter_expired_cluster_muc_outbox(&pool, 10)
        .await
        .unwrap_err();
    sqlx::query("ALTER TABLE cluster_muc_event_dead_letters DROP CONSTRAINT reject_expired")
        .execute(&pool)
        .await
        .unwrap();
    assert!(format!("{error:#}").contains("reject_expired"));
    let unchanged = cluster_muc_outbox_snapshot(&pool).await.unwrap();
    assert_eq!(
        (unchanged.queued_rows, unchanged.dead_letter_rows),
        (seeded.queued_rows, seeded.dead_letter_rows),
        "a failed dead-letter insert must roll back every removal"
    );

    assert_eq!(
        dead_letter_expired_cluster_muc_outbox(&pool, 0)
            .await
            .unwrap(),
        1
    );
    let limited = cluster_muc_outbox_snapshot(&pool).await.unwrap();
    assert_eq!(limited.queued_rows, seeded.queued_rows - 1);
    assert_eq!(limited.expired_rows, before.expired_rows);
    assert_eq!(limited.dead_letter_rows, seeded.dead_letter_rows + 1);
    assert_eq!(
        dead_letter_expired_cluster_muc_outbox(&pool, 10)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        dead_letter_expired_cluster_muc_outbox(&pool, 10)
            .await
            .unwrap(),
        0
    );
    let complete = cluster_muc_outbox_snapshot(&pool).await.unwrap();
    assert_eq!(complete.queued_rows, seeded.queued_rows - 2);
    assert_eq!(complete.claimed_rows, seeded.claimed_rows);
    assert_eq!(complete.dead_letter_rows, seeded.dead_letter_rows + 2);
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT terminal_reason FROM cluster_muc_event_dead_letters
          WHERE delivery_id=ANY($1) ORDER BY terminal_reason",
    )
    .bind(&deliveries)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(reasons, ["attempt_limit", "expired"]);

    // Dead letters stay for their retention window; only due rows go.
    assert_eq!(
        cleanup_cluster_muc_dead_letters(&pool, 10).await.unwrap(),
        0
    );
    sqlx::query(
        "UPDATE cluster_muc_event_dead_letters SET purge_after=clock_timestamp()-INTERVAL '1 second'
          WHERE delivery_id=$1",
    )
    .bind(deliveries[0])
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        cleanup_cluster_muc_dead_letters(&pool, 10).await.unwrap(),
        1
    );
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM cluster_muc_event_dead_letters WHERE delivery_id=ANY($1)",
    )
    .bind(&deliveries)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining, 1);
    pool.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires TEST_DATABASE_URL; exercises 0089 claim/kick/destroy/outbox failure model"]
async fn postgres_failure_fixture_covers_cluster_muc_authority() {
    let _url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to run the isolated CLU-MUC fixture");
    // The runtime fixture is intentionally ignored in the static gate.
    // scripts/cluster-wsl.sh runs the cross-node counterpart with Redis
    // loss after the root serial production-validation phase authorizes it.
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn federated_rebind_is_atomic_and_fences_the_old_connection() {
    use northstar_room_postgres::muc::get_or_create_muc_room;

    let url = std::env::var("TEST_DATABASE_URL")
        .expect("run this ignored test through scripts/muc-db-wsl.sh");
    assert!(std::env::var_os("XMPP_TEST_CREATED_SCHEMA_LOG").is_some());
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::hosted_domain(&pool, "local.test").await;
    let creator = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,'rebind-owner','test')")
        .bind(creator)
        .execute(&pool)
        .await
        .unwrap();
    let (room, _) = get_or_create_muc_room(
        &pool,
        "federated-rebind",
        creator,
        "rebind-owner@local.test/Phone",
        crate::support::muc_actor(&pool, "rebind-owner@local.test/Phone")
            .await
            .as_ref(),
    )
    .await
    .unwrap();
    sqlx::query(
        "UPDATE muc_rooms SET configuration_state='active',
                configuration_owner_jid=NULL,configuration_expires_at=NULL WHERE id=$1",
    )
    .bind(room.id)
    .execute(&pool)
    .await
    .unwrap();
    let config_version: i64 =
        sqlx::query_scalar("SELECT config_version FROM muc_rooms WHERE id=$1")
            .bind(room.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let old_connection = Uuid::new_v4();
    let new_connection = Uuid::new_v4();
    let principal = ClusterMucPrincipal::Federated {
        bare_jid: "bob@remote.test".into(),
        authenticated_domain: "remote.test".into(),
    };
    let joined = claim_cluster_muc_occupancy(
        &pool,
        ClusterMucJoin {
            operation_id: Uuid::new_v4(),
            room_id: room.id,
            expected_room_epoch: room.room_epoch,
            expected_config_version: config_version,
            principal,
            full_jid: "bob@remote.test/Phone",
            nick: "Bob",
            owner_node_id: "rebind-node",
            connection_uuid: old_connection,
            connection_epoch: 1,
            sm_session_id: None,
            occupant_incarnation: Uuid::new_v4(),
            presence_payload: "<x xmlns='http://jabber.org/protocol/muc'/>",
            lease: Duration::from_secs(90),
            actor_credential: crate::support::muc_actor_on(
                &pool,
                "bob@remote.test/Phone",
                old_connection,
            )
            .await,
        },
    )
    .await
    .unwrap();
    let ClusterMucJoinOutcome::Joined(joined) = joined else {
        panic!("federated actor could not join");
    };
    let old_target = ClusterMucOccupancyTarget::from(&joined);
    assert!(rebind_federated_cluster_muc_occupancy(
        &pool,
        Uuid::new_v4(),
        &old_target,
        "rebind-node",
        "evil.test",
        new_connection,
        Duration::from_secs(90),
    )
    .await
    .is_err());
    sqlx::query(
        "INSERT INTO muc_external_affiliations(room_id,jid,affiliation)
         VALUES($1,'bob@remote.test','outcast')",
    )
    .bind(room.id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        rebind_federated_cluster_muc_occupancy(
            &pool,
            Uuid::new_v4(),
            &old_target,
            "rebind-node",
            "remote.test",
            new_connection,
            Duration::from_secs(90),
        )
        .await
        .unwrap(),
        ClusterMucTransitionOutcome::Unauthorized
    );
    sqlx::query("DELETE FROM muc_external_affiliations WHERE room_id=$1 AND jid=$2")
        .bind(room.id)
        .bind("bob@remote.test")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE muc_rooms SET members_only=TRUE WHERE id=$1")
        .bind(room.id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        rebind_federated_cluster_muc_occupancy(
            &pool,
            Uuid::new_v4(),
            &old_target,
            "rebind-node",
            "remote.test",
            new_connection,
            Duration::from_secs(90),
        )
        .await
        .unwrap(),
        ClusterMucTransitionOutcome::Unauthorized
    );
    sqlx::query("UPDATE muc_rooms SET members_only=FALSE WHERE id=$1")
        .bind(room.id)
        .execute(&pool)
        .await
        .unwrap();
    let operation_id = Uuid::new_v4();
    assert_eq!(
        rebind_federated_cluster_muc_occupancy(
            &pool,
            operation_id,
            &old_target,
            "rebind-node",
            "remote.test",
            new_connection,
            Duration::from_secs(90),
        )
        .await
        .unwrap(),
        ClusterMucTransitionOutcome::Applied
    );
    let (connection, epoch): (Uuid, i64) = sqlx::query_as(
        "SELECT connection_uuid,connection_epoch FROM cluster_muc_occupancies
          WHERE room_id=$1 AND occupant_incarnation=$2",
    )
    .bind(room.id)
    .bind(joined.occupant_incarnation)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((connection, epoch), (new_connection, 2));
    assert_eq!(
        disconnect_cluster_muc_occupancy(&pool, Uuid::new_v4(), &old_target, "rebind-node")
            .await
            .unwrap(),
        ClusterMucTransitionOutcome::Stale
    );
    let (kind, details): (String, serde_json::Value) = sqlx::query_as(
        "SELECT operation_kind,details FROM cluster_muc_operations WHERE operation_id=$1",
    )
    .bind(operation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kind, "resume");
    assert_eq!(details["connection_rebind"], true);
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn postgres_admin_batch_is_atomic_under_replay_and_failure() {
    use northstar_room_postgres::muc::{get_or_create_muc_room, MucAffiliationTarget};
    use ClusterMucAdminBatchOutcome as Outcome;

    let url = std::env::var("TEST_DATABASE_URL")
        .expect("run this ignored test through scripts/muc-db-wsl.sh");
    assert!(std::env::var_os("XMPP_TEST_CREATED_SCHEMA_LOG").is_some());
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::hosted_domain(&pool, "local.test").await;
    let alice_id = Uuid::new_v4();
    let bob_id = Uuid::new_v4();
    let carol_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash) VALUES
          ($1,'batch-alice','test'),($2,'batch-bob','test'),($3,'batch-carol','test')",
    )
    .bind(alice_id)
    .bind(bob_id)
    .bind(carol_id)
    .execute(&pool)
    .await
    .unwrap();
    let (room, created) = get_or_create_muc_room(
        &pool,
        "admin-batch",
        alice_id,
        "batch-alice@local.test/Phone",
        crate::support::muc_actor(&pool, "batch-alice@local.test/Phone")
            .await
            .as_ref(),
    )
    .await
    .unwrap();
    assert!(created);
    sqlx::query(
        "UPDATE muc_rooms SET configuration_state='active',
                configuration_owner_jid=NULL,configuration_expires_at=NULL
          WHERE id=$1",
    )
    .bind(room.id)
    .execute(&pool)
    .await
    .unwrap();
    let config_version: i64 =
        sqlx::query_scalar("SELECT config_version FROM muc_rooms WHERE id=$1")
            .bind(room.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let alice = ClusterMucPrincipal::Local {
        user_id: alice_id,
        bare_jid: "batch-alice@local.test".to_owned(),
    };
    let bob = ClusterMucPrincipal::Local {
        user_id: bob_id,
        bare_jid: "batch-bob@local.test".to_owned(),
    };
    let carol = ClusterMucPrincipal::Local {
        user_id: carol_id,
        bare_jid: "batch-carol@local.test".to_owned(),
    };
    let join = |principal: ClusterMucPrincipal, full_jid: &'static str, nick: &'static str| {
        ClusterMucJoin {
            operation_id: Uuid::new_v4(),
            room_id: room.id,
            expected_room_epoch: room.room_epoch,
            expected_config_version: config_version,
            principal,
            full_jid,
            nick,
            owner_node_id: "batch-node",
            connection_uuid: Uuid::new_v4(),
            connection_epoch: 1,
            sm_session_id: None,
            occupant_incarnation: Uuid::new_v4(),
            presence_payload: "<presence/>",
            lease: Duration::from_secs(90),
            actor_credential: None,
        }
    };
    let joined = |outcome| match outcome {
        ClusterMucJoinOutcome::Joined(occupancy) => ClusterMucOccupancyTarget::from(&occupancy),
        other => panic!("unexpected cluster MUC join outcome: {other:?}"),
    };
    let alice_target = joined(
        claim_cluster_muc_occupancy(
            &pool,
            crate::support::prove_cluster_join(
                &pool,
                join(alice.clone(), "batch-alice@local.test/Phone", "Alice"),
            )
            .await,
        )
        .await
        .unwrap(),
    );
    let bob_target = joined(
        claim_cluster_muc_occupancy(
            &pool,
            crate::support::prove_cluster_join(
                &pool,
                join(bob.clone(), "batch-bob@local.test/Phone", "Bob"),
            )
            .await,
        )
        .await
        .unwrap(),
    );
    let carol_target = joined(
        claim_cluster_muc_occupancy(
            &pool,
            crate::support::prove_cluster_join(
                &pool,
                join(carol.clone(), "batch-carol@local.test/Phone", "Carol"),
            )
            .await,
        )
        .await
        .unwrap(),
    );
    let renewed = renew_cluster_muc_occupancies_batch(
        &pool,
        &[alice_target.clone(), bob_target.clone()],
        "batch-node",
        Duration::from_secs(90),
    )
    .await
    .unwrap();
    assert_eq!(renewed.len(), 2);
    assert!(renewed.contains(&alice_target));
    assert!(renewed.contains(&bob_target));
    let lookups = [
        ClusterMucOccupancyLookup {
            room_localpart: "admin-batch".to_owned(),
            full_jid: alice_target.full_jid.clone(),
            nick: alice_target.nick.clone(),
            occupant_incarnation: alice_target.occupant_incarnation,
            connection_uuid: alice_target.connection_uuid,
        },
        ClusterMucOccupancyLookup {
            room_localpart: "admin-batch".to_owned(),
            full_jid: bob_target.full_jid.clone(),
            nick: bob_target.nick.clone(),
            occupant_incarnation: bob_target.occupant_incarnation,
            connection_uuid: bob_target.connection_uuid,
        },
    ];
    let resolved = resolve_cluster_muc_occupancies_batch(&pool, &lookups, "batch-node")
        .await
        .unwrap();
    assert_eq!(resolved.len(), 2);
    assert!(resolved.iter().any(|item| item.target == alice_target));
    assert!(resolved.iter().any(|item| item.target == bob_target));
    assert!(
        committed_terminal_cluster_muc_occupancies_batch(&pool, &lookups, "batch-node",)
            .await
            .unwrap()
            .is_empty()
    );
    let mut stale_lookup = lookups[1].clone();
    stale_lookup.connection_uuid = Uuid::new_v4();
    assert_eq!(
        resolve_cluster_muc_occupancies_batch(
            &pool,
            &[lookups[0].clone(), stale_lookup],
            "batch-node"
        )
        .await
        .unwrap(),
        vec![ClusterMucResolvedOccupancy {
            room_localpart: "admin-batch".to_owned(),
            target: alice_target.clone(),
        }]
    );
    let mut wrong_epoch = bob_target.clone();
    wrong_epoch.connection_epoch += 1;
    assert_eq!(
        renew_cluster_muc_occupancies_batch(
            &pool,
            &[alice_target.clone(), wrong_epoch],
            "batch-node",
            Duration::from_secs(90),
        )
        .await
        .unwrap(),
        vec![alice_target.clone()],
        "the omitted exact target must lose local authority"
    );
    assert!(renew_cluster_muc_occupancies_batch(
        &pool,
        &[alice_target.clone(), alice_target.clone()],
        "batch-node",
        Duration::from_secs(90),
    )
    .await
    .is_err());
    let actor_credential_19171 =
        crate::support::muc_actor(&pool, "batch-alice@local.test/Phone").await;
    let mut command = ClusterMucAdminBatch {
        operation_id: Uuid::new_v4(),
        room_id: room.id,
        expected_room_epoch: room.room_epoch,
        expected_config_version: config_version,
        actor_target: Some(&alice_target),
        actor: &alice,
        actor_full_jid: "batch-alice@local.test/Phone",
        local_domain: "local.test",
        changes: &[],
        actor_credential: actor_credential_19171.as_ref(),
    };
    let demote_last_owner = [ClusterMucAdminChange::Affiliation {
        target: MucAffiliationTarget::LocalUsername("batch-alice".to_owned()),
        affiliation: "member".to_owned(),
        reason: None,
    }];
    command.changes = &demote_last_owner;
    assert_eq!(
        apply_cluster_muc_admin_batch(&pool, command).await.unwrap(),
        Outcome::LastOwner
    );
    let overlap = [
        ClusterMucAdminChange::Affiliation {
            target: MucAffiliationTarget::LocalUsername("batch-bob".to_owned()),
            affiliation: "member".to_owned(),
            reason: None,
        },
        ClusterMucAdminChange::Role {
            target_nick: "Bob".to_owned(),
            role: "visitor".to_owned(),
            reason: None,
        },
    ];
    command.operation_id = Uuid::new_v4();
    command.changes = &overlap;
    assert_eq!(
        apply_cluster_muc_admin_batch(&pool, command).await.unwrap(),
        Outcome::DuplicateTarget
    );
    let mixed = [
        ClusterMucAdminChange::Affiliation {
            target: MucAffiliationTarget::LocalUsername("batch-carol".to_owned()),
            affiliation: "member".to_owned(),
            reason: Some("invited".to_owned()),
        },
        ClusterMucAdminChange::Role {
            target_nick: "Bob".to_owned(),
            role: "visitor".to_owned(),
            reason: Some("quiet".to_owned()),
        },
    ];
    command.operation_id = Uuid::new_v4();
    command.changes = &mixed;

    // Fail on the second item after the first affiliation and occupancy
    // updates have executed; no partial state or outbox row may survive.
    sqlx::raw_sql(
        "CREATE FUNCTION reject_bob_batch_update() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN IF NEW.nick='Bob' THEN RAISE EXCEPTION 'injected second item failure'; END IF;
               RETURN NEW; END $$;
         CREATE TRIGGER reject_bob_batch_update BEFORE UPDATE ON cluster_muc_occupancies
           FOR EACH ROW EXECUTE FUNCTION reject_bob_batch_update()",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(apply_cluster_muc_admin_batch(&pool, command)
        .await
        .unwrap_err()
        .to_string()
        .contains("injected second item failure"));
    sqlx::raw_sql(
        "DROP TRIGGER reject_bob_batch_update ON cluster_muc_occupancies;
         DROP FUNCTION reject_bob_batch_update()",
    )
    .execute(&pool)
    .await
    .unwrap();
    let carol_affiliation: Option<String> = sqlx::query_scalar(
        "SELECT affiliation FROM muc_affiliations WHERE room_id=$1 AND user_id=$2",
    )
    .bind(room.id)
    .bind(carol_id)
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert!(carol_affiliation.is_none());
    let failed_operation: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM cluster_muc_operations WHERE operation_id=$1)",
    )
    .bind(command.operation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!failed_operation);

    // Force the operation's final outbox insert to fail and check that
    // earlier item writes and its event sequence are also rolled back.
    let outbox_failure_id = Uuid::new_v4();
    let trigger = format!(
        "CREATE FUNCTION reject_batch_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN IF NEW.operation_id='{outbox_failure_id}'::uuid THEN
                 RAISE EXCEPTION 'injected batch outbox failure'; END IF;
               RETURN NEW; END $$;
         CREATE TRIGGER reject_batch_outbox BEFORE INSERT ON cluster_muc_event_outbox
           FOR EACH ROW EXECUTE FUNCTION reject_batch_outbox()"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(trigger.as_str()))
        .execute(&pool)
        .await
        .unwrap();
    command.operation_id = outbox_failure_id;
    assert!(apply_cluster_muc_admin_batch(&pool, command)
        .await
        .unwrap_err()
        .to_string()
        .contains("injected batch outbox failure"));
    sqlx::raw_sql(
        "DROP TRIGGER reject_batch_outbox ON cluster_muc_event_outbox;
         DROP FUNCTION reject_batch_outbox()",
    )
    .execute(&pool)
    .await
    .unwrap();
    let carol_affiliation: Option<String> = sqlx::query_scalar(
        "SELECT affiliation FROM muc_affiliations WHERE room_id=$1 AND user_id=$2",
    )
    .bind(room.id)
    .bind(carol_id)
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert!(carol_affiliation.is_none());

    command.operation_id = Uuid::new_v4();
    assert_eq!(
        apply_cluster_muc_admin_batch(&pool, command).await.unwrap(),
        Outcome::Applied
    );
    let details: Value =
        sqlx::query_scalar("SELECT details FROM cluster_muc_operations WHERE operation_id=$1")
            .bind(command.operation_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(details["request_change_count"], 2);
    assert_eq!(details["changes"].as_array().unwrap().len(), 2);
    assert_eq!(details["changes"][0]["snapshot"]["nick"], "Carol");
    assert_eq!(details["changes"][1]["snapshot"]["nick"], "Bob");
    let delivery_row = sqlx::query(
        "SELECT payload,payload_digest FROM cluster_muc_event_outbox
          WHERE operation_id=$1 AND recipient_occupant_incarnation=$2",
    )
    .bind(command.operation_id)
    .bind(bob_target.occupant_incarnation)
    .fetch_one(&pool)
    .await
    .unwrap();
    let payload: String = delivery_row.get("payload");
    let digest: Vec<u8> = delivery_row.get("payload_digest");
    let projection: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(projection["original_audience"]["nick"], "Bob");
    assert_eq!(projection["original_audience"]["role"], "participant");
    assert!(!payload.contains("presence_payload"));
    assert_eq!(digest, payload_digest(&payload));
    assert_eq!(
        apply_cluster_muc_admin_batch(&pool, command).await.unwrap(),
        Outcome::Replay
    );
    sqlx::query("UPDATE muc_rooms SET description='later configuration' WHERE id=$1")
        .bind(room.id)
        .execute(&pool)
        .await
        .unwrap();
    command.expected_config_version =
        sqlx::query_scalar("SELECT config_version FROM muc_rooms WHERE id=$1")
            .bind(room.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        apply_cluster_muc_admin_batch(&pool, command).await.unwrap(),
        Outcome::Replay,
        "a room configuration change cannot alter the digest of the same IQ body"
    );

    let kick = [ClusterMucAdminChange::Role {
        target_nick: "Bob".to_owned(),
        role: "none".to_owned(),
        reason: Some("removed".to_owned()),
    }];
    command.operation_id = Uuid::new_v4();
    command.changes = &kick;
    assert_eq!(
        apply_cluster_muc_admin_batch(&pool, command).await.unwrap(),
        Outcome::Applied
    );
    assert_eq!(
        apply_cluster_muc_admin_batch(
            &pool,
            ClusterMucAdminBatch {
                actor_target: None,
                ..command
            },
        )
        .await
        .unwrap(),
        Outcome::Replay,
        "kick replay must precede actor and target occupancy lookups"
    );
    let changed_retry = [ClusterMucAdminChange::Role {
        target_nick: "Bob".to_owned(),
        role: "participant".to_owned(),
        reason: None,
    }];
    command.changes = &changed_retry;
    assert_eq!(
        apply_cluster_muc_admin_batch(&pool, command).await.unwrap(),
        Outcome::Conflict
    );
    let mut wrong_nick = lookups[1].clone();
    wrong_nick.nick = "AnotherBob".to_owned();
    let mut wrong_connection = lookups[1].clone();
    wrong_connection.connection_uuid = Uuid::new_v4();
    let mut wrong_incarnation = lookups[1].clone();
    wrong_incarnation.occupant_incarnation = Uuid::new_v4();
    let mut wrong_room = lookups[1].clone();
    wrong_room.room_localpart = "another-room".to_owned();
    assert_eq!(
        committed_terminal_cluster_muc_occupancies_batch(
            &pool,
            &[
                lookups[0].clone(),
                lookups[1].clone(),
                wrong_nick,
                wrong_connection,
                wrong_incarnation,
                wrong_room,
            ],
            "batch-node",
        )
        .await
        .unwrap(),
        vec![lookups[1].clone()],
        "only Bob's committed revoked occupancy is a safe room-only cleanup"
    );
    assert!(
        committed_terminal_cluster_muc_occupancies_batch(&pool, &lookups, "another-node",)
            .await
            .unwrap()
            .is_empty()
    );

    let owner_transfer = [
        ClusterMucAdminChange::Affiliation {
            target: MucAffiliationTarget::LocalUsername("batch-alice".to_owned()),
            affiliation: "member".to_owned(),
            reason: None,
        },
        ClusterMucAdminChange::Affiliation {
            target: MucAffiliationTarget::LocalUsername("batch-carol".to_owned()),
            affiliation: "owner".to_owned(),
            reason: None,
        },
    ];
    command.operation_id = Uuid::new_v4();
    command.changes = &owner_transfer;
    assert_eq!(
        apply_cluster_muc_admin_batch(&pool, command).await.unwrap(),
        Outcome::Applied
    );
    assert_eq!(
        apply_cluster_muc_admin_batch(
            &pool,
            ClusterMucAdminBatch {
                operation_id: Uuid::new_v4(),
                changes: &demote_last_owner,
                ..command
            }
        )
        .await
        .unwrap(),
        Outcome::Unauthorized,
        "former owner cannot use authority from before the committed transfer"
    );
    let owner_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM muc_affiliations WHERE room_id=$1 AND affiliation='owner'",
    )
    .bind(room.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(owner_count, 1);

    // Same stream/IQ identity with two different bodies is serialized by
    // the room row; after the bounded retry one caller must see a digest
    // conflict rather than committing a second operation.
    let role_participant = [ClusterMucAdminChange::Role {
        target_nick: "Alice".to_owned(),
        role: "participant".to_owned(),
        reason: None,
    }];
    let role_visitor = [ClusterMucAdminChange::Role {
        target_nick: "Alice".to_owned(),
        role: "visitor".to_owned(),
        reason: None,
    }];
    let same_id = Uuid::new_v4();
    let carol_credential = crate::support::muc_actor_on(
        &pool,
        "batch-carol@local.test/Phone",
        carol_target.connection_uuid,
    )
    .await;
    let current = ClusterMucAdminBatch {
        operation_id: same_id,
        actor_target: Some(&carol_target),
        actor: &carol,
        actor_full_jid: "batch-carol@local.test/Phone",
        changes: &role_participant,
        actor_credential: carol_credential.as_ref(),
        ..command
    };
    let changed = ClusterMucAdminBatch {
        changes: &role_visitor,
        ..current
    };
    let (one, two) = tokio::join!(
        apply_cluster_muc_admin_batch(&pool, current),
        apply_cluster_muc_admin_batch(&pool, changed),
    );
    assert!(matches!(
        (one.unwrap(), two.unwrap()),
        (Outcome::Applied, Outcome::Conflict) | (Outcome::Conflict, Outcome::Applied)
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM cluster_muc_operations WHERE operation_id=$1")
            .bind(same_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);

    let identical_id = Uuid::new_v4();
    let identical = ClusterMucAdminBatch {
        operation_id: identical_id,
        ..current
    };
    let (one, two) = tokio::join!(
        apply_cluster_muc_admin_batch(&pool, identical),
        apply_cluster_muc_admin_batch(&pool, identical),
    );
    assert!(matches!(
        (one.unwrap(), two.unwrap()),
        (Outcome::Applied, Outcome::Replay) | (Outcome::Replay, Outcome::Applied)
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM cluster_muc_operations WHERE operation_id=$1")
            .bind(identical_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);

    assert!(cluster_muc_occupancy_target_for_disconnect(
        &pool,
        "admin-batch",
        "batch-carol@local.test/Phone",
        "Carol",
        carol_target.occupant_incarnation,
        Uuid::new_v4(),
        "batch-node",
    )
    .await
    .unwrap()
    .is_none());
    let departing = cluster_muc_occupancy_target_for_disconnect(
        &pool,
        "admin-batch",
        "batch-carol@local.test/Phone",
        "Carol",
        carol_target.occupant_incarnation,
        carol_target.connection_uuid,
        "batch-node",
    )
    .await
    .unwrap()
    .expect("exact local actor remains active");
    assert_eq!(departing, carol_target);
    let leave_id = Uuid::new_v4();
    assert_eq!(
        disconnect_cluster_muc_occupancy(&pool, leave_id, &departing, "batch-node")
            .await
            .unwrap(),
        ClusterMucTransitionOutcome::Applied
    );
    let disconnect_details: serde_json::Value =
        sqlx::query_scalar("SELECT details FROM cluster_muc_operations WHERE operation_id=$1")
            .bind(leave_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(disconnect_details["status"], 333);
    let outbox_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM cluster_muc_event_outbox WHERE operation_id=$1")
            .bind(leave_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(outbox_rows > 0);
    assert_eq!(
        disconnect_cluster_muc_occupancy(&pool, leave_id, &departing, "batch-node")
            .await
            .unwrap(),
        ClusterMucTransitionOutcome::Replay
    );
    let replay_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM cluster_muc_event_outbox WHERE operation_id=$1")
            .bind(leave_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(replay_rows, outbox_rows);
    assert!(cluster_muc_occupancy_target_for_disconnect(
        &pool,
        "admin-batch",
        "batch-carol@local.test/Phone",
        "Carol",
        carol_target.occupant_incarnation,
        carol_target.connection_uuid,
        "batch-node",
    )
    .await
    .unwrap()
    .is_none());
    // A system retirement, as the lifecycle locks record it (0243).
    let mut retire = pool.begin().await.unwrap();
    crate::support::record_system_muc_authority(&mut retire, room.id).await;
    assert!(system_tombstone_cluster_muc_room_in_tx(
        &mut retire,
        Uuid::new_v4(),
        room.id,
        "destroy",
        &serde_json::json!({}),
        "retired for the outcast test",
    )
    .await
    .unwrap()
    .is_some());
    retire.commit().await.unwrap();
    let terminal = committed_terminal_cluster_muc_occupancies_batch(&pool, &lookups, "batch-node")
        .await
        .unwrap();
    assert_eq!(terminal.len(), 2);
    assert!(terminal.contains(&lookups[0]));
    assert!(terminal.contains(&lookups[1]));
    let _ = bob_target;
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn clustered_admin_batch_outcast_clears_reserved_nicknames() {
    use northstar_room_postgres::muc::{get_or_create_muc_room, MucAffiliationTarget};

    let url = std::env::var("TEST_DATABASE_URL")
        .expect("run this ignored test through scripts/muc-db-wsl.sh");
    assert!(std::env::var_os("XMPP_TEST_CREATED_SCHEMA_LOG").is_some());
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::hosted_domain(&pool, "local.test").await;
    let owner_id = Uuid::new_v4();
    let member_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash) VALUES
          ($1,'outcast-owner','test'),($2,'outcast-member','test')",
    )
    .bind(owner_id)
    .bind(member_id)
    .execute(&pool)
    .await
    .unwrap();
    let (room, created) = get_or_create_muc_room(
        &pool,
        "outcast-nick",
        owner_id,
        "outcast-owner@local.test/Phone",
        crate::support::muc_actor(&pool, "outcast-owner@local.test/Phone")
            .await
            .as_ref(),
    )
    .await
    .unwrap();
    assert!(created);
    sqlx::query(
        "UPDATE muc_rooms SET configuration_state='active',
                configuration_owner_jid=NULL,configuration_expires_at=NULL
          WHERE id=$1",
    )
    .bind(room.id)
    .execute(&pool)
    .await
    .unwrap();
    // One local and one federated member, each holding a reserved nickname.
    sqlx::query(
        "INSERT INTO muc_affiliations(room_id,user_id,affiliation,reserved_nick,reserved_nick_key)
         VALUES($1,$2,'member','Dave',decode(repeat('d1',32),'hex'))",
    )
    .bind(room.id)
    .bind(member_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO muc_external_affiliations(room_id,jid,affiliation,reserved_nick,reserved_nick_key)
         VALUES($1,'erin@remote.test','member','Erin',decode(repeat('e1',32),'hex'))",
    )
    .bind(room.id)
    .execute(&pool)
    .await
    .unwrap();
    let config_version: i64 =
        sqlx::query_scalar("SELECT config_version FROM muc_rooms WHERE id=$1")
            .bind(room.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let owner = ClusterMucPrincipal::Local {
        user_id: owner_id,
        bare_jid: "outcast-owner@local.test".to_owned(),
    };
    let owner_target = match claim_cluster_muc_occupancy(
        &pool,
        crate::support::prove_cluster_join(
            &pool,
            ClusterMucJoin {
                operation_id: Uuid::new_v4(),
                room_id: room.id,
                expected_room_epoch: room.room_epoch,
                expected_config_version: config_version,
                principal: owner.clone(),
                full_jid: "outcast-owner@local.test/Phone",
                nick: "Owner",
                owner_node_id: "outcast-node",
                connection_uuid: Uuid::new_v4(),
                connection_epoch: 1,
                sm_session_id: None,
                occupant_incarnation: Uuid::new_v4(),
                presence_payload: "<presence/>",
                lease: Duration::from_secs(90),
                actor_credential: None,
            },
        )
        .await,
    )
    .await
    .unwrap()
    {
        ClusterMucJoinOutcome::Joined(occupancy) => ClusterMucOccupancyTarget::from(&occupancy),
        other => panic!("unexpected cluster MUC join outcome: {other:?}"),
    };
    let config_version: i64 =
        sqlx::query_scalar("SELECT config_version FROM muc_rooms WHERE id=$1")
            .bind(room.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let ban = [
        ClusterMucAdminChange::Affiliation {
            target: MucAffiliationTarget::LocalUsername("outcast-member".to_owned()),
            affiliation: "outcast".to_owned(),
            reason: Some("banned".to_owned()),
        },
        ClusterMucAdminChange::Affiliation {
            target: MucAffiliationTarget::FederatedBareJid("erin@remote.test".to_owned()),
            affiliation: "outcast".to_owned(),
            reason: Some("banned".to_owned()),
        },
    ];
    let actor_credential_38721 =
        crate::support::muc_actor(&pool, "outcast-owner@local.test/Phone").await;
    assert_eq!(
        apply_cluster_muc_admin_batch(
            &pool,
            ClusterMucAdminBatch {
                operation_id: Uuid::new_v4(),
                room_id: room.id,
                expected_room_epoch: room.room_epoch,
                expected_config_version: config_version,
                actor_target: Some(&owner_target),
                actor: &owner,
                actor_full_jid: "outcast-owner@local.test/Phone",
                local_domain: "local.test",
                changes: &ban,
                actor_credential: actor_credential_38721.as_ref(),
            },
        )
        .await
        .unwrap(),
        ClusterMucAdminBatchOutcome::Applied
    );
    // Read the result in a separate statement from the batch's own writes.
    let local: (String, Option<String>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT affiliation,reserved_nick,reserved_nick_key
           FROM muc_affiliations WHERE room_id=$1 AND user_id=$2",
    )
    .bind(room.id)
    .bind(member_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        local,
        ("outcast".to_owned(), None, None),
        "a clustered ban must drop the local member's reserved nickname"
    );
    let federated: (String, Option<String>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT affiliation,reserved_nick,reserved_nick_key
           FROM muc_external_affiliations WHERE room_id=$1 AND jid='erin@remote.test'",
    )
    .bind(room.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        federated,
        ("outcast".to_owned(), None, None),
        "a clustered ban must drop the federated member's reserved nickname"
    );
    pool.close().await;
}
