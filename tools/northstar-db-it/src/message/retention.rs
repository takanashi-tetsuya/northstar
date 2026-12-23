use northstar_time::DateTime;
use northstar_time::Duration;
use northstar_time::Utc;
use northstar_workflows::retention::*;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use sqlx::Row;
use std::sync::Arc;
use tokio::sync::Barrier;
use uuid::Uuid;

fn personal_identity<'a>(
    payload: &str,
) -> northstar_message_postgres::personal_history::PersonalHistoryIdentity<'a> {
    northstar_message_postgres::personal_history::PersonalHistoryIdentity {
        kind: "local-origin",
        actor_scope_raw: "sender@example.test",
        actor_scope: "sender@example.test",
        target_scope: "recipient@example.test",
        identity_value: "retention-origin",
        payload_authenticators:
            northstar_abuse_application::guard::test_personal_message_content_keyring()
                .authenticators(payload.as_bytes()),
        legacy_payload_digest: Sha256::digest(payload.as_bytes()).into(),
    }
}

fn offline_retention_capability(name: &str) -> &'static str {
    capability_body(
        include_str!("../../../../migrations/0197_offline_message_capabilities.sql"),
        name,
    )
}

fn personal_archive_retention_capability(name: &str) -> &'static str {
    capability_body(
        include_str!("../../../../migrations/0198_personal_archive_capabilities.sql"),
        name,
    )
}

fn muc_archive_retention_capability(name: &str) -> &'static str {
    capability_body(
        include_str!("../../../../migrations/0202_muc_capabilities.sql"),
        name,
    )
}

fn capability_body(migration: &'static str, name: &str) -> &'static str {
    let start = migration
        .find(&format!("CREATE FUNCTION {name}("))
        .expect("retention capability");
    let tail = &migration[start..];
    let end = tail
        .find(&format!("${name}$;"))
        .expect("retention capability end");
    &tail[..end]
}

#[test]
fn zero_disables_cleanup_and_the_cutoff_is_strictly_age_based() {
    let now = Utc::now();
    assert_eq!(retention_cutoff(now, 0), None);
    assert_eq!(retention_cutoff(now, -1), None);
    assert_eq!(retention_cutoff(now, 30), Some(now - Duration::days(30)));
}

#[test]
fn every_cleanup_statement_is_bounded_lock_skipping_and_evidence_safe() {
    assert_eq!(
        retention_delete_sql(RetentionStore::PersonalDeliveryAdmissions),
        "SELECT northstar_personal_admissions_expire($1,$2)"
    );
    let capability =
        include_str!("../../../../migrations/0187_personal_message_admission_capabilities.sql")
            .split("CREATE FUNCTION northstar_personal_admissions_expire(")
            .nth(1)
            .and_then(|tail| tail.split("$northstar_personal_admissions_expire$;").next())
            .expect("personal admission expiry capability");
    for evidence in [
        "ORDER BY admission.delivery_completed_at,admission.id",
        "LIMIT batch_limit",
        "FOR UPDATE SKIP LOCKED",
        "INTERVAL '720 hours'",
        "admission.sender_archive_id IS NULL",
        "admission.recipient_archive_id IS NULL",
        "admission.offline_message_id IS NULL",
        "admission.s2s_outbox_id IS NULL",
    ] {
        assert!(
            capability.contains(evidence),
            "admission expiry must keep {evidence}"
        );
    }
    assert_eq!(
        retention_delete_sql(RetentionStore::OfflineMessages),
        "SELECT northstar_offline_messages_expire_before($1,$2)"
    );
    let offline = offline_retention_capability("northstar_offline_messages_expire_before");
    for evidence in [
        "ORDER BY message.created_at, message.id",
        "LIMIT batch_limit",
        "FOR UPDATE OF message SKIP LOCKED",
        "sm_resume_stanzas",
        "bosh_delivery_fences",
        "delivery_claim_expires_at",
        "legal_holds",
        "released_at IS NULL",
        "batch_limit NOT BETWEEN 1 AND 10000",
    ] {
        assert!(
            offline.contains(evidence),
            "offline expiry must keep {evidence}"
        );
    }
    assert!(!offline.contains("OFFSET"));
    assert_eq!(
        retention_delete_sql(RetentionStore::PersonalMam),
        "SELECT northstar_personal_archive_expire_before($1,$2)"
    );
    let personal =
        personal_archive_retention_capability("northstar_personal_archive_expire_before");
    for evidence in [
        "ORDER BY archive.created_at, archive.id",
        "LIMIT batch_limit",
        "FOR UPDATE OF archive SKIP LOCKED",
        "legal_holds",
        "released_at IS NULL",
        "scope_link.scope_type='personal_archive_owner'",
        "batch_limit NOT BETWEEN 1 AND 10000",
    ] {
        assert!(
            personal.contains(evidence),
            "personal archive expiry must keep {evidence}"
        );
    }
    for protected in [
        "OFFSET",
        "abuse_reports",
        "abuse_report_evidence",
        "abuse_appeals",
        "audit_log",
        "mam_preferences",
    ] {
        assert!(!personal.contains(protected));
    }
    assert_eq!(
        retention_delete_sql(RetentionStore::MucMam),
        "SELECT northstar_muc_archive_expire_before($1,$2)"
    );
    let muc = muc_archive_retention_capability("northstar_muc_archive_expire_before");
    for evidence in [
        "ORDER BY archive.created_at, archive.id",
        "LIMIT batch_limit",
        "FOR UPDATE OF archive SKIP LOCKED",
        "legal_holds",
        "released_at IS NULL",
    ] {
        assert!(
            muc.contains(evidence),
            "MUC archive expiry must keep {evidence}"
        );
    }
    for protected in [
        "OFFSET",
        "abuse_reports",
        "abuse_report_evidence",
        "abuse_appeals",
        "audit_log",
        "mam_preferences",
    ] {
        assert!(!muc.contains(protected));
    }
}

#[test]
fn resolved_cleanup_uses_subject_policy_and_active_hold_in_one_statement() {
    assert_eq!(
        resolved_retention_delete_sql(RetentionStore::OfflineMessages).unwrap(),
        "SELECT northstar_offline_messages_expire_by_policy($1,$2,$3)"
    );
    let offline = offline_retention_capability("northstar_offline_messages_expire_by_policy");
    for evidence in [
        "COALESCE(policy.offline_message_days,NULLIF(default_days,0))",
        "legal_holds",
        "released_at IS NULL",
        "FOR UPDATE OF message SKIP LOCKED",
        "LIMIT batch_limit",
    ] {
        assert!(
            offline.contains(evidence),
            "offline policy expiry must keep {evidence}"
        );
    }
    assert_eq!(
        resolved_retention_delete_sql(RetentionStore::PersonalMam).unwrap(),
        "SELECT northstar_personal_archive_expire_by_policy($1,$2,$3)"
    );
    let personal =
        personal_archive_retention_capability("northstar_personal_archive_expire_by_policy");
    for evidence in [
        "COALESCE(policy.personal_mam_days,NULLIF(default_days,0))",
        "legal_holds",
        "released_at IS NULL",
        "FOR UPDATE OF archive SKIP LOCKED",
        "LIMIT batch_limit",
    ] {
        assert!(
            personal.contains(evidence),
            "personal archive policy expiry must keep {evidence}"
        );
    }
    assert_eq!(
        resolved_retention_delete_sql(RetentionStore::MucMam).unwrap(),
        "SELECT northstar_muc_archive_expire_by_policy($1,$2,$3)"
    );
    let muc = muc_archive_retention_capability("northstar_muc_archive_expire_by_policy");
    for evidence in [
        "COALESCE(policy.retention_days,NULLIF(default_days,0))",
        "legal_holds",
        "released_at IS NULL",
        "FOR UPDATE OF archive SKIP LOCKED",
        "LIMIT batch_limit",
    ] {
        assert!(
            muc.contains(evidence),
            "MUC archive policy expiry must keep {evidence}"
        );
    }
}

async fn insert_user(pool: &PgPool, prefix: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, is_admin)
         VALUES ($1, $2, 'retention-test-only', FALSE)",
    )
    .bind(id)
    .bind(format!("{prefix}-{}", &id.simple().to_string()[..12]))
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn count(pool: &PgPool, table: &str, owner_column: &str, owner: Uuid) -> i64 {
    let sql = format!("SELECT COUNT(*) FROM {table} WHERE {owner_column}=$1");
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(owner)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn bounded_concurrent_cleanup_is_restart_safe_and_preserves_evidence() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(16)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();

    let user = insert_user(&pool, "retention").await;
    let room = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO muc_rooms (id, localpart, owner_id, persistent)
         VALUES ($1, $2, $3, TRUE)",
    )
    .bind(room)
    .bind(format!("retention-{}", &room.simple().to_string()[..12]))
    .bind(user)
    .execute(&pool)
    .await
    .unwrap();

    let cutoff = Utc::now() - Duration::days(30);
    for position in 0..5_i64 {
        let created_at = cutoff - Duration::seconds(position + 1);
        sqlx::query(
            "INSERT INTO message_archive
             (id, owner_id, peer_jid, peer_full_jid, stanza, encrypted, created_at)
             VALUES ($1,$2,'peer@example.test','peer@example.test/device',$3,TRUE,$4)",
        )
        .bind(Uuid::new_v4())
        .bind(user)
        .bind(format!("<message id='personal-{position}'/>"))
        .bind(created_at)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO muc_messages
             (id, room_id, sender_jid, nick, stanza, encrypted, created_at)
             VALUES ($1,$2,'sender@example.test/device','sender',$3,TRUE,$4)",
        )
        .bind(Uuid::new_v4())
        .bind(room)
        .bind(format!("<message id='muc-{position}'/>"))
        .bind(created_at)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO offline_messages
             (id, recipient_id, sender_jid, stanza, encrypted, created_at)
             VALUES ($1,$2,'sender@example.test',$3,TRUE,$4)",
        )
        .bind(Uuid::new_v4())
        .bind(user)
        .bind(format!("<message id='offline-{position}'/>"))
        .bind(created_at)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Exact-cutoff and newer rows are outside the strict `< cutoff`
    // predicate and must survive every sweep.
    for created_at in [cutoff, cutoff + Duration::seconds(1)] {
        sqlx::query(
            "INSERT INTO message_archive
             (id, owner_id, peer_jid, peer_full_jid, stanza, encrypted, created_at)
             VALUES ($1,$2,'boundary@example.test','boundary@example.test/device','<message/>',TRUE,$3)",
        )
        .bind(Uuid::new_v4())
        .bind(user)
        .bind(created_at)
        .execute(&pool)
        .await
        .unwrap();
    }

    let report = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO abuse_reports
         (id, reporter_id, reported_jid, category, description, created_at, updated_at)
         VALUES ($1,$2,'reported@example.test','illegal','preserve',$3,$3)",
    )
    .bind(report)
    .bind(user)
    .bind(cutoff - Duration::days(365))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO abuse_report_evidence
         (id, report_id, sender_jid, body_text, encrypted, position, created_at)
         VALUES ($1,$2,'sender@example.test','copied evidence',TRUE,0,$3)",
    )
    .bind(Uuid::new_v4())
    .bind(report)
    .bind(cutoff - Duration::days(365))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mam_preferences (user_id, default_policy, updated_at)
         VALUES ($1,'never',$2)",
    )
    .bind(user)
    .bind(cutoff - Duration::days(365))
    .execute(&pool)
    .await
    .unwrap();

    // Two workers may overlap safely. SKIP LOCKED prevents waiting on or
    // deleting the same batch; a later stateless call represents a worker
    // restart and drains the final expired row without a persisted cursor.
    let barrier = Arc::new(Barrier::new(3));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let pool = pool.clone();
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            purge_retention_batch(&pool, RetentionStore::PersonalMam, cutoff, 2)
                .await
                .unwrap()
        }));
    }
    barrier.wait().await;
    let concurrently_deleted = tasks.remove(0).await.unwrap() + tasks.remove(0).await.unwrap();
    assert_eq!(concurrently_deleted, 4);
    assert_eq!(
        purge_retention_batch(&pool, RetentionStore::PersonalMam, cutoff, 2)
            .await
            .unwrap(),
        1
    );
    assert_eq!(count(&pool, "message_archive", "owner_id", user).await, 2);

    assert_eq!(
        purge_retention_batch(&pool, RetentionStore::MucMam, cutoff, 2)
            .await
            .unwrap(),
        2
    );
    assert_eq!(count(&pool, "muc_messages", "room_id", room).await, 3);
    assert_eq!(
        purge_retention_batch(&pool, RetentionStore::OfflineMessages, cutoff, 10)
            .await
            .unwrap(),
        5
    );
    assert_eq!(
        count(&pool, "offline_messages", "recipient_id", user).await,
        0
    );

    let evidence_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM abuse_report_evidence WHERE report_id=$1")
            .bind(report)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(evidence_count, 1);
    let preference = sqlx::query("SELECT default_policy FROM mam_preferences WHERE user_id=$1")
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap()
        .get::<String, _>("default_policy");
    assert_eq!(preference, "never");

    sqlx::query("DELETE FROM muc_rooms WHERE id=$1")
        .bind(room)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn asymmetric_mam_retention_preserves_admission_until_the_last_projection_ends() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();

    let sender = insert_user(&pool, "admission-retention-sender").await;
    let recipient = insert_user(&pool, "admission-retention-recipient").await;
    let sender_archive_id = Uuid::new_v4();
    let recipient_archive_id = Uuid::new_v4();
    let stanza = "<message id='retention-identity'><origin-id xmlns='urn:xmpp:sid:0' id='retention-origin'/></message>";
    let identity = personal_identity(stanza);
    let writes = [
        northstar_message_postgres::personal_history::PersonalArchiveWrite {
            id: sender_archive_id,
            owner_id: sender,
            peer_jid: "recipient@example.test/phone",
            stanza,
            encrypted: true,
            stanza_id: Some("retention-origin"),
        },
        northstar_message_postgres::personal_history::PersonalArchiveWrite {
            id: recipient_archive_id,
            owner_id: recipient,
            peer_jid: "sender@example.test/laptop",
            stanza,
            encrypted: true,
            stanza_id: Some("retention-origin"),
        },
    ];
    assert_eq!(
        northstar_workflows::personal_history::admit_personal_history(
            &pool,
            Some(&identity),
            &writes
        )
        .await
        .unwrap(),
        northstar_message_postgres::personal_history::PersonalHistoryAdmission::Stored(vec![
            sender_archive_id,
            recipient_archive_id
        ])
    );
    sqlx::query(
        "UPDATE message_archive
            SET created_at=clock_timestamp()-INTERVAL '31 days'
          WHERE id=ANY($1::UUID[])",
    )
    .bind(vec![sender_archive_id, recipient_archive_id])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO user_retention_policies(user_id,personal_mam_days)
         VALUES($1,1),($2,365)",
    )
    .bind(sender)
    .bind(recipient)
    .execute(&pool)
    .await
    .unwrap();

    let now = Utc::now();
    assert_eq!(
        purge_resolved_retention_batch(&pool, RetentionStore::PersonalMam, now, 0, 10)
            .await
            .unwrap(),
        1,
        "only the owner with the shorter MAM policy may expire"
    );
    let first_projection_state = sqlx::query_as::<
        _,
        (
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
            Option<DateTime<Utc>>,
        ),
    >(
        "SELECT sender_archive_id,recipient_archive_id,offline_message_id,
                s2s_outbox_id,delivery_completed_at
           FROM personal_message_admissions
          WHERE identity_value='retention-origin'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(first_projection_state.0, None);
    assert_eq!(first_projection_state.1, Some(recipient_archive_id));
    assert_eq!(first_projection_state.2, None);
    assert_eq!(first_projection_state.3, None);
    assert!(first_projection_state.4.is_some());

    let replay_writes = [
        northstar_message_postgres::personal_history::PersonalArchiveWrite {
            id: Uuid::new_v4(),
            ..writes[0].clone()
        },
        northstar_message_postgres::personal_history::PersonalArchiveWrite {
            id: Uuid::new_v4(),
            ..writes[1].clone()
        },
    ];
    assert_eq!(
        northstar_workflows::personal_history::admit_personal_history(
            &pool,
            Some(&identity),
            &replay_writes
        )
        .await
        .unwrap(),
        northstar_message_postgres::personal_history::PersonalHistoryAdmission::Replay(vec![
            recipient_archive_id
        ]),
        "the surviving recipient projection must keep exact replay suppression alive"
    );
    let changed_identity = personal_identity("<message id='changed-retention-payload'/>");
    assert!(
        northstar_workflows::personal_history::admit_personal_history(
            &pool,
            Some(&changed_identity),
            &replay_writes
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("conflicting personal history identity")
    );

    // Prove that finalization refreshes, rather than preserves, an older
    // completion timestamp left by an earlier projection.
    let deliberately_old_completion = now - Duration::days(31);
    sqlx::query(
        "UPDATE personal_message_admissions
            SET delivery_completed_at=$1
          WHERE identity_value='retention-origin'",
    )
    .bind(deliberately_old_completion)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE user_retention_policies SET personal_mam_days=1 WHERE user_id=$1")
        .bind(recipient)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        purge_resolved_retention_batch(&pool, RetentionStore::PersonalMam, Utc::now(), 0, 10)
            .await
            .unwrap(),
        1
    );
    let terminal_state = sqlx::query_as::<
        _,
        (
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
            DateTime<Utc>,
        ),
    >(
        "SELECT sender_archive_id,recipient_archive_id,offline_message_id,
                s2s_outbox_id,delivery_completed_at
           FROM personal_message_admissions
          WHERE identity_value='retention-origin'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (
            terminal_state.0,
            terminal_state.1,
            terminal_state.2,
            terminal_state.3
        ),
        (None, None, None, None)
    );
    assert!(terminal_state.4 > deliberately_old_completion);
    assert_eq!(
        purge_retention_batch(
            &pool,
            RetentionStore::PersonalDeliveryAdmissions,
            terminal_state.4 - Duration::seconds(1),
            10,
        )
        .await
        .unwrap(),
        0,
        "the 30-day grace must begin after the final projection ends"
    );
    assert_eq!(
        northstar_workflows::personal_history::admit_personal_history(
            &pool,
            Some(&identity),
            &replay_writes
        )
        .await
        .unwrap(),
        northstar_message_postgres::personal_history::PersonalHistoryAdmission::Replay(Vec::new())
    );

    // Simulate the fixed 30-day worker horizon and prove that the keyed
    // identity tombstone is eventually released rather than retained
    // indefinitely.
    sqlx::query(
        "UPDATE personal_message_admissions
            SET delivery_completed_at=clock_timestamp()-INTERVAL '31 days'
          WHERE identity_value='retention-origin'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        purge_retention_batch(
            &pool,
            RetentionStore::PersonalDeliveryAdmissions,
            Utc::now() - Duration::days(30),
            10,
        )
        .await
        .unwrap(),
        1
    );
    assert_eq!(
        northstar_workflows::personal_history::admit_personal_history(
            &pool,
            Some(&identity),
            &replay_writes
        )
        .await
        .unwrap(),
        northstar_message_postgres::personal_history::PersonalHistoryAdmission::Stored(
            replay_writes.iter().map(|write| write.id).collect()
        ),
        "once the bounded tombstone expires, the identity may be admitted again"
    );

    sqlx::query("DELETE FROM personal_message_admissions WHERE identity_value=$1")
        .bind(identity.identity_value)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id=ANY($1::UUID[])")
        .bind(vec![sender, recipient])
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn offline_retention_and_admin_clear_respect_sm_and_bosh_owners() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(6)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    let user = insert_user(&pool, "retention-fence").await;
    let username: String = sqlx::query_scalar("SELECT username FROM users WHERE id=$1")
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
    let cutoff = Utc::now() - Duration::days(30);

    async fn old_message(pool: &PgPool, user: Uuid, marker: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO offline_messages(
                id,recipient_id,sender_jid,stanza,encrypted,mam_backed,created_at
             ) VALUES($1,$2,'sender@example.test',$3,FALSE,FALSE,
                      clock_timestamp()-INTERVAL '31 days')",
        )
        .bind(id)
        .bind(user)
        .bind(format!("<message id='{marker}'/>"))
        .execute(pool)
        .await
        .unwrap();
        id
    }

    let unowned = old_message(&pool, user, "unowned").await;
    let bosh_message = old_message(&pool, user, "bosh-owned").await;
    let sm_message = old_message(&pool, user, "sm-owned").await;
    let bosh_session = Uuid::new_v4();
    northstar_session_postgres::replay::bind_bosh_delivery_response(
        &pool,
        bosh_session,
        41,
        &[northstar_stream::outbound::DurableDelivery {
            recipient_id: user,
            message_id: bosh_message,
            claim_id: None,
        }],
        60,
    )
    .await
    .unwrap();

    let sm_connection = Uuid::new_v4();
    let sm_snapshot = northstar_workflows::sm::SmSessionSnapshot {
        inbound_h: 0,
        outbound_h: 1,
        acked_h: 0,
        available: true,
        carbons: false,
        priority: 0,
        blocklist_requested: false,
        roster_requested: false,
        roster_version: None,
        active_privacy_list: None,
        privacy_requested: false,
        peer_ip: "192.0.2.80".parse().unwrap(),
        user_agent_id: None,
        joined_rooms: vec![],
        directed_presence: vec![],
        last_presence: Some("<presence xmlns='jabber:client'/>".to_owned()),
        unacked: vec![northstar_stream::outbound::SmUnackedStanza::with_delivery(
            "<message id='sm-owned'/>".to_owned(),
            Some(northstar_stream::outbound::DurableDelivery {
                recipient_id: user,
                message_id: sm_message,
                claim_id: None,
            }),
        )],
    };
    let sm_session = northstar_workflows::sm::create_sm_session(
        &pool,
        &northstar_session_core::SessionEntropy::default(),
        &[81_u8; 32],
        user,
        0,
        &format!("{username}@example.test/retention"),
        "retention",
        "example.test",
        sm_connection,
        &sm_snapshot,
        300,
        30,
    )
    .await
    .unwrap();

    assert_eq!(
        purge_retention_batch(&pool, RetentionStore::OfflineMessages, cutoff, 10)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM offline_messages WHERE id=ANY($1::UUID[])"
        )
        .bind(vec![unowned, bosh_message, sm_message])
        .fetch_one(&pool)
        .await
        .unwrap(),
        2
    );

    // Admission's foreground TTL cleanup is also a capacity operation;
    // it must count, rather than destroy, transport-owned old rows.
    assert_eq!(
        northstar_message_postgres::offline::store_offline(
            &pool,
            user,
            "sender@example.test",
            "<message id='new-capacity-probe'/>",
            false,
            northstar_message_core::OfflineStorePolicy {
                max_messages: 100,
                max_bytes: 1_000_000,
                ttl_days: 30,
                mam_backed: false,
            },
        )
        .await
        .unwrap(),
        northstar_message_core::OfflineStoreOutcome::Stored
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM offline_messages WHERE id=ANY($1::UUID[])"
        )
        .bind(vec![bosh_message, sm_message])
        .fetch_one(&pool)
        .await
        .unwrap(),
        2
    );

    let bearer = northstar_auth_postgres::users::create_api_session(&pool, user, 1)
        .await
        .unwrap();
    let mut clear = pool.begin().await.unwrap();
    let error = northstar_workflows::admin_accounts::clear_offline_messages_in_tx(
        &mut clear, user, &bearer, None,
    )
    .await
    .unwrap_err();
    assert!(error
        .downcast_ref::<northstar_workflows::admin_accounts::OfflineMessagesTransportOwned>()
        .is_some());
    clear.rollback().await.unwrap();

    northstar_session_postgres::replay::release_bosh_delivery_fences(&pool, bosh_session)
        .await
        .unwrap();
    northstar_workflows::sm::revoke_sm_session(&pool, sm_session)
        .await
        .unwrap();
    assert_eq!(
        purge_retention_batch(&pool, RetentionStore::OfflineMessages, cutoff, 10)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM offline_messages WHERE id=ANY($1::UUID[])"
        )
        .bind(vec![bosh_message, sm_message])
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
    // Only an enabled administrator may clear the queue.
    let mut refused = pool.begin().await.unwrap();
    let error = northstar_workflows::admin_accounts::clear_offline_messages_in_tx(
        &mut refused,
        user,
        &bearer,
        None,
    )
    .await
    .expect_err("a non-administrator must not clear the queue");
    assert!(error.is::<northstar_workflows::admin_accounts::OfflineMessagesClearForbidden>());
    refused.rollback().await.unwrap();
    sqlx::query("UPDATE users SET is_admin=TRUE WHERE id=$1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    let mut clear = pool.begin().await.unwrap();
    assert_eq!(
        northstar_workflows::admin_accounts::clear_offline_messages_in_tx(
            &mut clear, user, &bearer, None
        )
        .await
        .unwrap(),
        1
    );
    clear.commit().await.unwrap();

    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn personal_mam_paging_across_deletion_preserves_surviving_cursors() {
    use northstar_archive_core::{MamArchiveQuery, MamRsmPage::*};
    use northstar_archive_postgres::mam_user_archive_page;

    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    let owner = insert_user(&pool, "mam-paging").await;
    let [a, b, c, d, e, f, g] = [(); 7].map(|()| Uuid::new_v4());
    for (id, second) in [a, b, c, d, e, f, g].into_iter().zip(0_i32..7) {
        sqlx::query(
            "INSERT INTO message_archive(id,owner_id,peer_jid,peer_full_jid,stanza,encrypted,created_at)
             VALUES($1,$2,'peer@example.test','peer@example.test','<message/>',FALSE,
                    TIMESTAMPTZ '2026-01-01 00:00:00Z' + $3::integer * INTERVAL '1 second')",
        )
        .bind(id)
        .bind(owner)
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();
    }

    let read = async |page, max| {
        let query = MamArchiveQuery {
            with_jid: None,
            start: None,
            end: None,
            before_id: None,
            after_id: None,
            ids: Vec::new(),
            page,
            max,
        };
        mam_user_archive_page(&pool, owner, &query).await.unwrap()
    };
    let check = async |page, max, ids: &[Uuid], total, index, complete| {
        let result = read(page, max)
            .await
            .unwrap_or_else(|| panic!("expected a personal MAM page for {page:?}"));
        let actual: Vec<_> = result.rows.iter().map(|row| row.id).collect();
        assert_eq!(actual.as_slice(), ids, "{page:?}");
        assert_eq!(
            (result.total, result.first_index, result.complete),
            (Some(total), Some(index), complete),
            "{page:?}"
        );
    };
    let delete = async |id: Uuid| {
        assert_eq!(
            sqlx::query("DELETE FROM message_archive WHERE owner_id=$1 AND id=$2")
                .bind(owner)
                .bind(id)
                .execute(&pool)
                .await
                .unwrap()
                .rows_affected(),
            1
        );
        for cursor in [Before(id), After(id)] {
            assert!(read(cursor, 2).await.is_none(), "{cursor:?}");
        }
    };

    check(First, 4, &[a, b, c, d], 7, 0, false).await;
    check(After(d), 2, &[e, f], 7, 4, false).await;
    check(Before(d), 2, &[b, c], 7, 1, false).await;
    check(Index(4), 2, &[e, f], 7, 4, false).await;

    delete(b).await;
    check(After(d), 2, &[e, f], 6, 3, false).await;
    check(Before(d), 2, &[a, c], 6, 0, true).await;
    // Resuming after four consumed rows by offset skips the unseen row e.
    check(Index(4), 2, &[f, g], 6, 4, true).await;

    delete(f).await;
    check(After(d), 2, &[e, g], 5, 3, true).await;
    check(Before(d), 2, &[a, c], 5, 0, true).await;

    check(After(e), 2, &[g], 5, 4, true).await;
    check(Before(e), 2, &[c, d], 5, 1, false).await;
    delete(d).await;
    check(After(e), 2, &[g], 4, 3, true).await;
    check(Before(e), 2, &[a, c], 4, 0, true).await;

    check(First, 0, &[], 4, 0, false).await;
    check(After(g), 0, &[], 4, 0, true).await;
    check(Before(a), 0, &[], 4, 0, true).await;
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
}
