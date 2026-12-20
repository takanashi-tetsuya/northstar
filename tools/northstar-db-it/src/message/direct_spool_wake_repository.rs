use northstar_message_application::direct_spool_wake::DirectSpoolWakeRepository;
use northstar_message_postgres::direct_spool_wake::*;
use northstar_postgres::cluster_lock::CLUSTER_KEY_AUTHORITY_LOCK;
use northstar_security::cluster_keys::ClusterKeyDeploymentIdentity;
use northstar_security::cluster_keys::ClusterReadinessAuthority;
use northstar_session_postgres::cluster_keys::{
    claim_cluster_node_instance, reconcile_cluster_key_deployment_before_instance_claim,
    release_cluster_node_instance,
};
use std::time::Duration;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires disposable TEST_DATABASE_URL; migrates and removes an isolated schema"]
async fn direct_spool_wake_commit_ack_takeover_and_cleanup_are_fenced() {
    let url = std::env::var("TEST_DATABASE_URL").expect("set disposable TEST_DATABASE_URL");
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let schema = format!("direct_spool_test_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    eprintln!("isolated_schema_created={schema}");
    let connection_schema = schema.clone();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |connection, _| {
            let statement = format!("SET search_path TO {connection_schema}");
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
    let suffix = Uuid::new_v4().simple().to_string();
    let domain = format!("wake-{suffix}.test");
    crate::support::hosted_domain(&pool, &domain).await;
    let node = format!("node-{suffix}");
    let key = ClusterKeyDeploymentIdentity {
        xmpp_domain: domain.clone(),
        node_id: node.clone(),
        epoch: 1,
        current_key_id: "AAAAAAAAAAAAAAAA".into(),
        current_public_key_sha256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        previous_key_id: None,
        previous_public_key_sha256: None,
        staged_next_key_id: None,
        staged_next_public_key_sha256: None,
    };
    reconcile_cluster_key_deployment_before_instance_claim(&pool, &key)
        .await
        .unwrap();
    let instance_uuid = Uuid::new_v4();
    let instance = claim_cluster_node_instance(
        &pool,
        &domain,
        &node,
        instance_uuid,
        &key.current_key_id,
        1,
        Duration::from_secs(90),
    )
    .await
    .unwrap();
    let authority = ClusterReadinessAuthority {
        key_identity: key,
        instance_node_id: node.clone(),
        instance_uuid,
        instance_epoch: instance.instance_epoch,
        signing_key_id: "AAAAAAAAAAAAAAAA".into(),
        signing_key_epoch: 1,
    };
    let recipient_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test')")
        .bind(recipient_id)
        .bind(format!("recipient-{}", &suffix[..8]))
        .execute(&pool)
        .await
        .unwrap();
    let repository = PostgresDirectSpoolWakeRepository::new(pool.clone());

    // An offline row and its wake share a transaction's rollback fate.
    let mut rolled_back = pool.begin().await.unwrap();
    northstar_postgres::cluster_lock::lock_direct_spool_instance_claims_in_transaction(
        &mut rolled_back,
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO offline_messages(id,recipient_id,sender_jid,stanza,encrypted) VALUES($1,$2,'sender@test','<message/>',FALSE)")
        .bind(Uuid::new_v4())
        .bind(recipient_id)
        .execute(&mut *rolled_back)
        .await
        .unwrap();
    record_direct_spool_wake_in_transaction(&mut rolled_back, &domain, recipient_id)
        .await
        .unwrap();
    rolled_back.rollback().await.unwrap();
    assert!(repository.claim(&authority, 1).await.unwrap().is_empty());
    let offline_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM offline_messages WHERE recipient_id=$1")
            .bind(recipient_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(offline_count, 0);

    let mut listener = sqlx::postgres::PgListener::connect(&url).await.unwrap();
    listener
        .listen("northstar_direct_spool_wake_v1")
        .await
        .unwrap();
    let mut committed = pool.begin().await.unwrap();
    northstar_postgres::cluster_lock::lock_direct_spool_instance_claims_in_transaction(
        &mut committed,
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO offline_messages(id,recipient_id,sender_jid,stanza,encrypted) VALUES($1,$2,'sender@test','<message/>',FALSE)")
        .bind(Uuid::new_v4())
        .bind(recipient_id)
        .execute(&mut *committed)
        .await
        .unwrap();
    record_direct_spool_wake_in_transaction(&mut committed, &domain, recipient_id)
        .await
        .unwrap();
    committed.commit().await.unwrap();
    let notification = tokio::time::timeout(Duration::from_secs(5), listener.recv())
        .await
        .expect("committed direct spool wake notification timed out")
        .unwrap();
    assert_eq!(notification.channel(), "northstar_direct_spool_wake_v1");
    assert_eq!(notification.payload(), schema);
    let first = repository.claim(&authority, 1).await.unwrap().remove(0);
    assert!(!repository
        .acknowledge_if_empty(&authority, recipient_id, first.revision, first.claim_token)
        .await
        .unwrap());

    // A queued live write loses to an exact replay claim without changing
    // it. The replay winner can fence, write and acknowledge; only then
    // may the same wake revision be acknowledged as empty.
    let raced_recipient = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test')")
        .bind(raced_recipient)
        .bind(format!("raced-{}", &suffix[..8]))
        .execute(&pool)
        .await
        .unwrap();
    let raced_message = Uuid::new_v4();
    let mut raced_producer = pool.begin().await.unwrap();
    northstar_postgres::cluster_lock::lock_direct_spool_instance_claims_in_transaction(
        &mut raced_producer,
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO offline_messages(id,recipient_id,sender_jid,stanza,encrypted) VALUES($1,$2,'sender@test','<message/>',FALSE)")
        .bind(raced_message)
        .bind(raced_recipient)
        .execute(&mut *raced_producer)
        .await
        .unwrap();
    record_direct_spool_wake_in_transaction(&mut raced_producer, &domain, raced_recipient)
        .await
        .unwrap();
    raced_producer.commit().await.unwrap();
    let raced_wake = repository.claim(&authority, 1).await.unwrap().remove(0);
    assert_eq!(raced_wake.recipient_id, raced_recipient);
    let replay_claim = Uuid::new_v4();
    sqlx::query("UPDATE offline_messages SET delivery_claim_id=$2,delivery_claim_expires_at=clock_timestamp()+INTERVAL '60 seconds' WHERE id=$1")
        .bind(raced_message)
        .bind(replay_claim)
        .execute(&pool)
        .await
        .unwrap();
    let live_delivery = northstar_stream::outbound::DurableDelivery {
        recipient_id: raced_recipient,
        message_id: raced_message,
        claim_id: None,
    };
    let loser =
        northstar_session_postgres::replay::fence_durable_socket_write(&pool, live_delivery)
            .await
            .unwrap_err();
    assert_eq!(
        loser.downcast_ref::<northstar_stream::outbound::DurableDeliverySuperseded>(),
        Some(&northstar_stream::outbound::DurableDeliverySuperseded {
            message_id: raced_message,
        })
    );
    let persisted_claim: Option<Uuid> =
        sqlx::query_scalar("SELECT delivery_claim_id FROM offline_messages WHERE id=$1")
            .bind(raced_message)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(persisted_claim, Some(replay_claim));
    let winner = northstar_session_postgres::replay::fence_durable_socket_write(
        &pool,
        northstar_stream::outbound::DurableDelivery {
            claim_id: Some(replay_claim),
            ..live_delivery
        },
    )
    .await
    .unwrap();
    northstar_session_postgres::replay::acknowledge_durable_delivery(&pool, winner)
        .await
        .unwrap();
    assert!(repository
        .acknowledge_if_empty(
            &authority,
            raced_recipient,
            raced_wake.revision,
            raced_wake.claim_token,
        )
        .await
        .unwrap());

    // A clustered live reservation is committed with its wake. The
    // socket fence rotates its initial token, so a late no-route cleanup
    // cannot erase transport ownership; an actual no-route CAS releases
    // and rearms the wake atomically.
    let reserved_recipient = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test')")
        .bind(reserved_recipient)
        .bind(format!("reserved-{}", &suffix[..8]))
        .execute(&pool)
        .await
        .unwrap();
    let reserved_message = Uuid::new_v4();
    let mut reserved_producer = pool.begin().await.unwrap();
    northstar_postgres::cluster_lock::lock_direct_spool_instance_claims_in_transaction(
        &mut reserved_producer,
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO offline_messages(id,recipient_id,sender_jid,stanza,encrypted) VALUES($1,$2,'sender@test','<message/>',FALSE)")
        .bind(reserved_message)
        .bind(reserved_recipient)
        .execute(&mut *reserved_producer)
        .await
        .unwrap();
    northstar_message_postgres::personal_history::reserve_cluster_live_delivery_in_transaction(
        &mut reserved_producer,
        reserved_recipient,
        reserved_message,
    )
    .await
    .unwrap();
    record_direct_spool_wake_in_transaction(&mut reserved_producer, &domain, reserved_recipient)
        .await
        .unwrap();
    reserved_producer.commit().await.unwrap();
    let initial_claim: Option<Uuid> =
        sqlx::query_scalar("SELECT delivery_claim_id FROM offline_messages WHERE id=$1")
            .bind(reserved_message)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(initial_claim, Some(reserved_message));
    let fenced = northstar_session_postgres::replay::fence_durable_socket_write(
        &pool,
        northstar_stream::outbound::DurableDelivery {
            recipient_id: reserved_recipient,
            message_id: reserved_message,
            claim_id: initial_claim,
        },
    )
    .await
    .unwrap();
    assert_ne!(fenced.claim_id, initial_claim);
    assert!(
        !northstar_message_postgres::personal_history::release_cluster_live_delivery_reservation_and_rearm(
            &pool,
            &domain,
            reserved_recipient,
            reserved_message,
            reserved_message,
        )
        .await
        .unwrap()
    );
    let persisted_fenced_claim: Option<Uuid> =
        sqlx::query_scalar("SELECT delivery_claim_id FROM offline_messages WHERE id=$1")
            .bind(reserved_message)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(persisted_fenced_claim, fenced.claim_id);
    northstar_session_postgres::replay::acknowledge_durable_delivery(&pool, fenced)
        .await
        .unwrap();

    let no_route_message = Uuid::new_v4();
    let mut no_route_producer = pool.begin().await.unwrap();
    northstar_postgres::cluster_lock::lock_direct_spool_instance_claims_in_transaction(
        &mut no_route_producer,
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO offline_messages(id,recipient_id,sender_jid,stanza,encrypted) VALUES($1,$2,'sender@test','<message/>',FALSE)")
        .bind(no_route_message)
        .bind(reserved_recipient)
        .execute(&mut *no_route_producer)
        .await
        .unwrap();
    northstar_message_postgres::personal_history::reserve_cluster_live_delivery_in_transaction(
        &mut no_route_producer,
        reserved_recipient,
        no_route_message,
    )
    .await
    .unwrap();
    record_direct_spool_wake_in_transaction(&mut no_route_producer, &domain, reserved_recipient)
        .await
        .unwrap();
    no_route_producer.commit().await.unwrap();
    let before_release: Uuid = sqlx::query_scalar(
        "SELECT revision FROM direct_spool_wake_outbox WHERE xmpp_domain=$1 AND node_id=$2 AND recipient_id=$3",
    )
    .bind(&domain)
    .bind(&node)
    .bind(reserved_recipient)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        northstar_message_postgres::personal_history::release_cluster_live_delivery_reservation_and_rearm(
            &pool,
            &domain,
            reserved_recipient,
            no_route_message,
            no_route_message,
        )
        .await
        .unwrap()
    );
    let after_release: Uuid = sqlx::query_scalar(
        "SELECT revision FROM direct_spool_wake_outbox WHERE xmpp_domain=$1 AND node_id=$2 AND recipient_id=$3",
    )
    .bind(&domain)
    .bind(&node)
    .bind(reserved_recipient)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_ne!(after_release, before_release);
    assert!(
        !northstar_message_postgres::personal_history::release_cluster_live_delivery_reservation_and_rearm(
            &pool,
            &domain,
            reserved_recipient,
            no_route_message,
            no_route_message,
        )
        .await
        .unwrap()
    );
    let after_repeat: Uuid = sqlx::query_scalar(
        "SELECT revision FROM direct_spool_wake_outbox WHERE xmpp_domain=$1 AND node_id=$2 AND recipient_id=$3",
    )
    .bind(&domain)
    .bind(&node)
    .bind(reserved_recipient)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_repeat, after_release);
    let released_claim: Option<Uuid> =
        sqlx::query_scalar("SELECT delivery_claim_id FROM offline_messages WHERE id=$1")
            .bind(no_route_message)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(released_claim, None);

    // The independent room-service MUC producer must reserve and wake
    // too: another direct message's recipient wake scans all offline
    // rows, and a process can crash before this invite's live route.
    let inviter_id = Uuid::new_v4();
    let inviter_name = format!("inviter-{}", &suffix[..8]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test')")
        .bind(inviter_id)
        .bind(&inviter_name)
        .execute(&pool)
        .await
        .unwrap();
    let inviter_bare = format!("{inviter_name}@{domain}");
    let inviter_full = format!("{inviter_bare}/desk");
    let (room, created) = northstar_room_postgres::muc::get_or_create_muc_room(
        &pool,
        &format!("room-{}", &suffix[..8]),
        inviter_id,
        &inviter_full,
        crate::support::muc_actor(&pool, &inviter_full)
            .await
            .as_ref(),
    )
    .await
    .unwrap();
    assert!(created);
    let invitee_bare = format!("reserved-{}@{domain}", &suffix[..8]);
    let muc_authority = northstar_room_postgres::cluster_muc::ClusterMucInviteAuthority {
        operation_id: Uuid::new_v4(),
        expected_room_epoch: room.room_epoch,
        expected_config_version: room.config_version,
        actor: northstar_room_postgres::cluster_muc::ClusterMucPrincipal::Local {
            user_id: inviter_id,
            bare_jid: inviter_bare.clone(),
        },
        actor_full_jid: inviter_full.clone(),
        actor_target: None,
        subject: northstar_room_postgres::cluster_muc::ClusterMucAffiliationSubject::Local {
            user_id: reserved_recipient,
            bare_jid: invitee_bare.clone(),
        },
        reason: None,
        actor_credential: crate::support::muc_actor(&pool, &inviter_full).await,
    };
    let room_invite_id = Uuid::new_v4();
    let room_invite =
        format!("<message from='room@conference.{domain}' to='{invitee_bare}' type='normal'/>");
    let room_outcome = northstar_room_postgres::muc::admit_local_muc_invite(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        room_invite_id,
        room.id,
        reserved_recipient,
        &invitee_bare,
        &muc_authority.actor_full_jid,
        &room_invite,
        false,
        northstar_message_core::OfflineStorePolicy {
            max_messages: 100,
            max_bytes: 1_000_000,
            ttl_days: 30,
            mam_backed: false,
        },
        Some(&muc_authority),
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        room_outcome,
        northstar_room_postgres::muc::DurableMucInviteOutcome::Stored {
            id,
            live_claim_id: Some(claim),
            ..
        } if id == room_invite_id && claim == room_invite_id
    ));
    let room_claim: Option<Uuid> =
        sqlx::query_scalar("SELECT delivery_claim_id FROM offline_messages WHERE id=$1")
            .bind(room_invite_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(room_claim, Some(room_invite_id));
    let room_revision: Uuid = sqlx::query_scalar(
        "SELECT revision FROM direct_spool_wake_outbox WHERE xmpp_domain=$1 AND node_id=$2 AND recipient_id=$3",
    )
    .bind(&domain)
    .bind(&node)
    .bind(reserved_recipient)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_ne!(room_revision, after_release);
    assert!(
        northstar_message_postgres::personal_history::release_cluster_live_delivery_reservation_and_rearm(
            &pool,
            &domain,
            reserved_recipient,
            room_invite_id,
            room_invite_id,
        )
        .await
        .unwrap()
    );
    sqlx::query("DELETE FROM offline_messages WHERE recipient_id=$1")
        .bind(reserved_recipient)
        .execute(&pool)
        .await
        .unwrap();
    let reserved_wake = repository
        .claim(&authority, 256)
        .await
        .unwrap()
        .into_iter()
        .find(|wake| wake.recipient_id == reserved_recipient)
        .expect("the reserved recipient wake remains claimable");
    assert!(repository
        .acknowledge_if_empty(
            &authority,
            reserved_recipient,
            reserved_wake.revision,
            reserved_wake.claim_token,
        )
        .await
        .unwrap());

    // A producer that updates the stable row before an old ACK makes the
    // old revision ineligible, even after all offline rows are drained.
    sqlx::query("DELETE FROM offline_messages WHERE recipient_id=$1")
        .bind(recipient_id)
        .execute(&pool)
        .await
        .unwrap();
    let mut second = pool.begin().await.unwrap();
    northstar_postgres::cluster_lock::lock_direct_spool_instance_claims_in_transaction(&mut second)
        .await
        .unwrap();
    record_direct_spool_wake_in_transaction(&mut second, &domain, recipient_id)
        .await
        .unwrap();
    let ack_repository = repository.clone();
    let ack_authority = authority.clone();
    let first_revision = first.revision;
    let first_claim_token = first.claim_token;
    let old_ack = tokio::spawn(async move {
        ack_repository
            .acknowledge_if_empty(
                &ack_authority,
                recipient_id,
                first_revision,
                first_claim_token,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!old_ack.is_finished());
    second.commit().await.unwrap();
    assert!(!old_ack.await.unwrap().unwrap());

    // Stable node key survives exact instance replacement; the new epoch
    // can claim the still-pending newer revision.
    assert!(release_cluster_node_instance(
        &pool,
        &domain,
        &node,
        instance_uuid,
        instance.instance_epoch,
        "AAAAAAAAAAAAAAAA",
        1,
    )
    .await
    .unwrap());
    let replacement_uuid = Uuid::new_v4();
    let replacement = claim_cluster_node_instance(
        &pool,
        &domain,
        &node,
        replacement_uuid,
        "AAAAAAAAAAAAAAAA",
        1,
        Duration::from_secs(90),
    )
    .await
    .unwrap();
    let replacement_authority = ClusterReadinessAuthority {
        instance_uuid: replacement_uuid,
        instance_epoch: replacement.instance_epoch,
        ..authority
    };
    let latest = repository
        .claim(&replacement_authority, 1)
        .await
        .unwrap()
        .remove(0);
    assert_ne!(latest.revision, first_revision);
    assert!(repository
        .acknowledge_if_empty(
            &replacement_authority,
            recipient_id,
            latest.revision,
            latest.claim_token,
        )
        .await
        .unwrap());

    // A replacement claim holding the exclusive advisory gate prevents
    // stale-row cleanup from deleting a wake on its newly live node.
    let mut expired = pool.begin().await.unwrap();
    northstar_postgres::cluster_lock::lock_direct_spool_instance_claims_in_transaction(
        &mut expired,
    )
    .await
    .unwrap();
    record_direct_spool_wake_in_transaction(&mut expired, &domain, recipient_id)
        .await
        .unwrap();
    expired.commit().await.unwrap();
    sqlx::query("UPDATE direct_spool_wake_outbox SET updated_at=clock_timestamp()-INTERVAL '8 days' WHERE recipient_id=$1")
        .bind(recipient_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE cluster_node_instances SET lease_until=clock_timestamp()-INTERVAL '8 days' WHERE xmpp_domain=$1 AND node_id=$2")
        .bind(&domain)
        .bind(&node)
        .execute(&pool)
        .await
        .unwrap();
    let mut claim_turn = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(CLUSTER_KEY_AUTHORITY_LOCK)
        .execute(&mut *claim_turn)
        .await
        .unwrap();
    sqlx::query("UPDATE cluster_node_instances SET lease_until=clock_timestamp()+INTERVAL '90 seconds' WHERE xmpp_domain=$1 AND node_id=$2")
        .bind(&domain)
        .bind(&node)
        .execute(&mut *claim_turn)
        .await
        .unwrap();
    let cleanup_repository = repository.clone();
    let cleanup = tokio::spawn(async move { cleanup_repository.cleanup(1).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!cleanup.is_finished());
    claim_turn.commit().await.unwrap();
    assert_eq!(cleanup.await.unwrap().unwrap(), 0);

    // A bounded 257th live node fails the message transaction instead of
    // allowing unbounded per-message fanout.
    sqlx::query(
        "INSERT INTO cluster_key_deployments
           (xmpp_domain,node_id,epoch,current_key_id,current_public_key_sha256)
         SELECT $1,'extra-'||n,1,'AAAAAAAAAAAAAAAA',
                'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
           FROM generate_series(1,256) AS n",
    )
    .bind(&domain)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO cluster_node_instances
           (xmpp_domain,node_id,instance_uuid,instance_epoch,
            signing_key_id,signing_key_epoch,lease_until)
         SELECT $1,'extra-'||n,pg_catalog.gen_random_uuid(),1,
                'AAAAAAAAAAAAAAAA',1,clock_timestamp()+INTERVAL '90 seconds'
           FROM generate_series(1,256) AS n",
    )
    .bind(&domain)
    .execute(&pool)
    .await
    .unwrap();
    let mut over_capacity = pool.begin().await.unwrap();
    northstar_postgres::cluster_lock::lock_direct_spool_instance_claims_in_transaction(
        &mut over_capacity,
    )
    .await
    .unwrap();
    assert!(
        record_direct_spool_wake_in_transaction(&mut over_capacity, &domain, recipient_id,)
            .await
            .is_err()
    );
    over_capacity.rollback().await.unwrap();

    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
}
