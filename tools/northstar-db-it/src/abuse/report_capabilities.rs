//! Migration 0208 moves every runtime write and lock on `abuse_reports`,
//! `abuse_report_evidence` and `abuse_appeals` behind capability functions.
//! Runtime keeps only SELECT on the tables, so these tests call the routines
//! directly with the arguments a compromised runtime could choose, and pin
//! the invariants the routines now own.

use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

async fn account(connection: &mut PgConnection, prefix: &str, admin: bool, disabled: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin,is_disabled)
         VALUES($1,$2,'test-only',$3,$4)",
    )
    .bind(id)
    .bind(format!("{prefix}-{}", &id.simple().to_string()[..12]))
    .bind(admin)
    .bind(disabled)
    .execute(&mut *connection)
    .await
    .unwrap();
    // Migration 0237: moderation requires the administrator's own live
    // bearer, so every fixture account holds one.
    crate::support::issue_fixture_session(&mut *connection, id).await;
    id
}

async fn archive(
    connection: &mut PgConnection,
    owner: Uuid,
    stanza: &str,
    encrypted: bool,
    stanza_id: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO message_archive(id,owner_id,peer_jid,peer_full_jid,stanza,encrypted,stanza_id)
         VALUES($1,$2,'peer@example.test','peer@example.test/phone',$3,$4,$5)",
    )
    .bind(id)
    .bind(owner)
    .bind(stanza)
    .bind(encrypted)
    .bind(stanza_id)
    .execute(&mut *connection)
    .await
    .unwrap();
    id
}

async fn create_report(
    connection: &mut PgConnection,
    reporter: Uuid,
    report: Uuid,
    archives: &[Uuid],
    senders: &[&str],
    bodies: &[&str],
) -> Option<bool> {
    // Migration 0246: the reporter presents its own fixture bearer.
    let bearer = crate::support::fixture_bearer(reporter);
    report_with(
        connection,
        reporter,
        report,
        archives,
        senders,
        bodies,
        Some(&bearer),
    )
    .await
}

async fn report_with(
    connection: &mut PgConnection,
    reporter: Uuid,
    report: Uuid,
    archives: &[Uuid],
    senders: &[&str],
    bodies: &[&str],
    bearer: Option<&str>,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_abuse_report_create($1,$2,'peer@example.test','spam','fixture',$3,$4,$5,NULL,$6)",
    )
    .bind(reporter)
    .bind(report)
    .bind(archives)
    .bind(senders)
    .bind(bodies)
    .bind(bearer)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

/// A resolved report filed by `reporter` with one plaintext piece of
/// evidence, resolved through the moderation capability by `admin`.
async fn resolved_report(connection: &mut PgConnection, reporter: Uuid, admin: Uuid) -> Uuid {
    let evidence = archive(
        connection,
        reporter,
        "<message xmlns='jabber:client' from='peer@example.test/phone'><body>hi</body></message>",
        false,
        "resolved",
    )
    .await;
    let report = Uuid::new_v4();
    assert_eq!(
        create_report(
            connection,
            reporter,
            report,
            &[evidence],
            &["peer@example.test/phone"],
            &["hi"]
        )
        .await,
        Some(true)
    );
    assert_eq!(
        moderate(connection, "report", report, admin, "closed", "handled").await,
        Some(("updated".to_owned(), Some("submitted".to_owned())))
    );
    report
}

async fn moderate(
    connection: &mut PgConnection,
    kind: &str,
    record: Uuid,
    actor: Uuid,
    status: &str,
    resolution: &str,
) -> Option<(String, Option<String>)> {
    sqlx::query_as(
        "SELECT outcome,previous_status
           FROM northstar_abuse_moderation_update($1,$2,$3,$4,$5,NULL,
                repeat(replace($3::text,'-',''),2))",
    )
    .bind(kind)
    .bind(record)
    .bind(actor)
    .bind(status)
    .bind(resolution)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
}

async fn appeal(
    connection: &mut PgConnection,
    report: Uuid,
    appellant: Uuid,
    appeal: Uuid,
    reason: &str,
) -> Option<bool> {
    let bearer = crate::support::fixture_bearer(appellant);
    appeal_with(connection, report, appellant, appeal, reason, Some(&bearer)).await
}

async fn appeal_with(
    connection: &mut PgConnection,
    report: Uuid,
    appellant: Uuid,
    appeal: Uuid,
    reason: &str,
    bearer: Option<&str>,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_abuse_appeal_create($1,$2,$3,$4,NULL,$5)")
        .bind(report)
        .bind(appellant)
        .bind(appeal)
        .bind(reason)
        .bind(bearer)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn audit_details(connection: &mut PgConnection, action: &str, target: Uuid) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT details::text FROM audit_log WHERE action=$1 AND target=$2 ORDER BY id",
    )
    .bind(action)
    .bind(target.to_string())
    .fetch_all(&mut *connection)
    .await
    .unwrap()
}

fn lock_wait(error: sqlx::Error) {
    assert_eq!(
        error
            .as_database_error()
            .and_then(|database| database.code())
            .as_deref(),
        Some("55P03"),
        "{error}"
    );
}

const REASON: &str = "Please review the original moderation decision.";

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_report_evidence_is_derived_from_the_reporters_own_visible_archive() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let reporter = account(tx, "reporter", false, false).await;
    let other = account(tx, "other", false, false).await;
    let disabled = account(tx, "disabled", false, true).await;
    let plaintext_stanza =
        "<message xmlns='jabber:client' from='peer@example.test/phone'><body>plain</body></message>";
    let plaintext = archive(tx, reporter, plaintext_stanza, false, "client-plain").await;
    let encrypted = archive(
        tx,
        reporter,
        "<message xmlns='jabber:client' from='peer@example.test/phone'><encrypted xmlns='urn:xmpp:omemo:2'/></message>",
        true,
        "client-omemo",
    )
    .await;
    let foreign = archive(tx, other, plaintext_stanza, false, "client-foreign").await;
    let disabled_archive = archive(tx, disabled, plaintext_stanza, false, "client-off").await;
    let sender = "peer@example.test/phone";

    // Another account's archive row, a disabled reporter and an unknown row
    // are refused without a write.
    for (reporter_id, archive_id) in [
        (reporter, foreign),
        (disabled, disabled_archive),
        (reporter, Uuid::new_v4()),
    ] {
        assert_eq!(
            create_report(
                tx,
                reporter_id,
                Uuid::new_v4(),
                &[archive_id],
                &[sender],
                &["x"]
            )
            .await,
            Some(false)
        );
    }
    // Malformed requests return NULL.
    let twenty_one = (0..21).map(|_| Uuid::new_v4()).collect::<Vec<_>>();
    for (archives, senders, bodies) in [
        (vec![], vec![], vec![]),
        (
            vec![plaintext, plaintext],
            vec![sender, sender],
            vec!["a", "b"],
        ),
        (vec![plaintext], vec![sender, sender], vec!["a"]),
        (vec![plaintext], vec![sender], vec![""]),
        (twenty_one, vec![sender; 21], vec!["a"; 21]),
    ] {
        assert_eq!(
            create_report(tx, reporter, Uuid::new_v4(), &archives, &senders, &bodies).await,
            None
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM abuse_reports")
            .fetch_one(&mut *tx)
            .await
            .unwrap(),
        0
    );

    let report = Uuid::new_v4();
    assert_eq!(
        create_report(
            tx,
            reporter,
            report,
            &[encrypted, plaintext],
            &[sender, sender],
            &["decrypted text", "plain"]
        )
        .await,
        Some(true)
    );
    // The same report id cannot be filed twice.
    assert_eq!(
        create_report(tx, reporter, report, &[plaintext], &[sender], &["plain"]).await,
        Some(false)
    );
    let rows = sqlx::query(
        "SELECT evidence.archive_id,evidence.position,evidence.client_message_id,
                evidence.encrypted,evidence.evidence_source,evidence.archive_stanza_hash,
                evidence.sent_at=ma.created_at AS sent_matches
           FROM abuse_report_evidence evidence
           JOIN message_archive ma ON ma.id=evidence.archive_id
          WHERE evidence.report_id=$1 ORDER BY evidence.position",
    )
    .bind(report)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<Uuid, _>("archive_id"), encrypted);
    assert_eq!(rows[0].get::<i32, _>("position"), 0);
    assert_eq!(
        rows[0].get::<String, _>("evidence_source"),
        "user_decrypted_omemo_unverified"
    );
    assert!(rows[0].get::<bool, _>("encrypted"));
    assert_eq!(rows[1].get::<Uuid, _>("archive_id"), plaintext);
    assert_eq!(rows[1].get::<i32, _>("position"), 1);
    assert_eq!(
        rows[1].get::<String, _>("client_message_id"),
        "client-plain"
    );
    assert_eq!(
        rows[1].get::<String, _>("evidence_source"),
        "server_verified_plaintext"
    );
    assert_eq!(
        rows[1].get::<Vec<u8>, _>("archive_stanza_hash"),
        Sha256::digest(plaintext_stanza.as_bytes()).to_vec()
    );
    assert!(rows.iter().all(|row| row.get::<bool, _>("sent_matches")));
    assert_eq!(
        audit_details(tx, "abuse.report.create", report).await,
        [r#"{"reported_jid": "peer@example.test", "evidence_count": 2}"#]
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_appeals_and_moderation_follow_the_case_rules_and_audit_every_attempt() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let reporter = account(tx, "reporter", false, false).await;
    let other = account(tx, "other", false, false).await;
    let admin = account(tx, "admin", true, false).await;
    let disabled_admin = account(tx, "offadmin", true, true).await;
    let evidence = archive(
        tx,
        reporter,
        "<message xmlns='jabber:client' from='peer@example.test/phone'><body>x</body></message>",
        false,
        "client-1",
    )
    .await;
    let report = Uuid::new_v4();
    assert_eq!(
        create_report(
            tx,
            reporter,
            report,
            &[evidence],
            &["peer@example.test/phone"],
            &["x"]
        )
        .await,
        Some(true)
    );

    // An unresolved report cannot be appealed.
    assert_eq!(
        appeal(tx, report, reporter, Uuid::new_v4(), REASON).await,
        Some(false)
    );
    // Only an enabled administrator decides, and a terminal decision needs
    // a resolution: both leave no audit row.
    assert_eq!(
        moderate(tx, "report", report, other, "reviewing", "").await,
        None
    );
    assert_eq!(
        moderate(tx, "report", report, disabled_admin, "reviewing", "").await,
        None
    );
    assert_eq!(
        moderate(tx, "report", report, admin, "closed", "").await,
        None
    );
    assert_eq!(
        moderate(tx, "bogus", report, admin, "reviewing", "").await,
        None
    );
    assert!(audit_details(tx, "admin.report.update", report)
        .await
        .is_empty());

    assert_eq!(
        moderate(tx, "report", report, admin, "reviewing", "").await,
        Some(("updated".to_owned(), Some("submitted".to_owned())))
    );
    assert_eq!(
        moderate(tx, "report", report, admin, "closed", "handled").await,
        Some(("updated".to_owned(), Some("reviewing".to_owned())))
    );
    // A terminal report cannot be reopened, and the attempt is audited.
    assert_eq!(
        moderate(tx, "report", report, admin, "submitted", "").await,
        Some(("invalid_transition".to_owned(), Some("closed".to_owned())))
    );
    let missing = Uuid::new_v4();
    assert_eq!(
        moderate(tx, "report", missing, admin, "reviewing", "").await,
        Some(("not_found".to_owned(), None))
    );
    let (status, assigned, resolved): (String, Option<Uuid>, bool) = sqlx::query_as(
        "SELECT status,assigned_admin_id,resolved_at IS NOT NULL FROM abuse_reports WHERE id=$1",
    )
    .bind(report)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        (status.as_str(), assigned, resolved),
        ("closed", Some(admin), true)
    );
    assert_eq!(
        audit_details(tx, "admin.report.update", report).await,
        [
            r#"{"status": "reviewing", "outcome": "updated"}"#,
            r#"{"status": "closed", "outcome": "updated"}"#,
            r#"{"status": "submitted", "outcome": "invalid_transition", "previous_status": "closed"}"#,
        ]
    );
    assert_eq!(
        audit_details(tx, "admin.report.update", missing).await,
        [r#"{"status": "reviewing", "outcome": "not_found"}"#]
    );

    // Only the reporter appeals a resolved report, once, with a bounded
    // reason.
    assert_eq!(
        appeal(tx, report, other, Uuid::new_v4(), REASON).await,
        Some(false)
    );
    assert_eq!(
        appeal(tx, report, reporter, Uuid::new_v4(), "too short").await,
        None
    );
    let appeal_id = Uuid::new_v4();
    assert_eq!(
        appeal(tx, report, reporter, appeal_id, REASON).await,
        Some(true)
    );
    assert_eq!(
        appeal(tx, report, reporter, Uuid::new_v4(), REASON).await,
        Some(false)
    );
    assert_eq!(
        audit_details(tx, "abuse.appeal.create", appeal_id).await,
        [format!(r#"{{"report_id": "{report}"}}"#)]
    );
    assert_eq!(
        moderate(tx, "appeal", appeal_id, admin, "closed", "handled").await,
        Some((
            "invalid_transition".to_owned(),
            Some("submitted".to_owned())
        ))
    );
    assert_eq!(
        moderate(tx, "appeal", appeal_id, admin, "upheld", "reinstated").await,
        Some(("updated".to_owned(), Some("submitted".to_owned())))
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_report_locks_and_the_evidence_barrier_follow_their_callers() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let reporter = account(tx, "reporter", false, false).await;
    let admin = account(tx, "admin", true, false).await;
    let report = resolved_report(tx, reporter, admin).await;
    let evidence: Uuid =
        sqlx::query_scalar("SELECT id FROM abuse_report_evidence WHERE report_id=$1")
            .bind(report)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    for (actor, expected) in [(reporter, Some(false)), (admin, Some(true))] {
        assert_eq!(
            sqlx::query_scalar::<_, Option<bool>>(
                "SELECT northstar_abuse_report_evidence_lock_table_share($1)"
            )
            .bind(actor)
            .fetch_one(&mut *tx)
            .await
            .unwrap(),
            expected
        );
    }
    let locked: Vec<(Uuid, Uuid, bool)> = sqlx::query_as(
        "SELECT id,report_id,encrypted FROM northstar_abuse_report_evidence_lock_record($1)",
    )
    .bind(evidence)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(locked, [(evidence, report, false)]);
    for statement in [
        "SELECT id FROM northstar_abuse_report_evidence_lock_record($1)",
        "SELECT id FROM northstar_abuse_report_key_share($1)",
    ] {
        assert!(sqlx::query_scalar::<_, Uuid>(statement)
            .bind(Uuid::new_v4())
            .fetch_all(&mut *tx)
            .await
            .unwrap()
            .is_empty());
    }
    assert_eq!(
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM northstar_abuse_report_key_share($1)")
            .bind(report)
            .fetch_all(&mut *tx)
            .await
            .unwrap(),
        [report]
    );
    // The private RFC 7622 rewrite changes only differing rows.
    let rewrite = "SELECT northstar_abuse_report_identity_rewrite($1,$2,$3,$4)";
    for (reported, sender, expected) in [
        (
            "other@example.test",
            "other@example.test/phone",
            Some(2_i64),
        ),
        ("other@example.test", "other@example.test/phone", Some(0)),
    ] {
        assert_eq!(
            sqlx::query_scalar::<_, Option<i64>>(rewrite)
                .bind(vec![report])
                .bind(vec![reported])
                .bind(vec![evidence])
                .bind(vec![sender])
                .fetch_one(&mut *tx)
                .await
                .unwrap(),
            expected
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, Option<i64>>(rewrite)
            .bind(vec![report])
            .bind(Vec::<String>::new())
            .bind(Vec::<Uuid>::new())
            .bind(Vec::<String>::new())
            .fetch_one(&mut *tx)
            .await
            .unwrap(),
        None
    );
    // Purge bounds are re-checked by the database.
    for (days, batch) in [(-1_i64, 1_i64), (36_501, 1), (0, 0), (0, 10_001)] {
        assert!(sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM northstar_abuse_moderation_purge_candidates($1,$2)"
        )
        .bind(days)
        .bind(batch)
        .fetch_all(&mut *tx)
        .await
        .unwrap()
        .is_empty());
    }
    assert_eq!(
        sqlx::query_scalar::<_, Option<i64>>(
            "SELECT northstar_abuse_moderation_purge_delete(365,ARRAY[NULL]::uuid[])"
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap(),
        None
    );
    transaction.rollback().await.unwrap();
}

/// The purge's first capability locks its candidates; an appeal of one of
/// them waits for the purge, and a purge's second capability waits for an
/// appeal that holds the report lock and then keeps the appealed report.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_moderation_purge_and_appeals_wait_for_each_others_report_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let reporter = account(&mut setup, "reporter", false, false).await;
    let admin = account(&mut setup, "admin", true, false).await;
    let report = resolved_report(&mut setup, reporter, admin).await;
    sqlx::query(
        "UPDATE abuse_reports SET resolved_at=clock_timestamp()-INTERVAL '400 days' WHERE id=$1",
    )
    .bind(report)
    .execute(&mut *setup)
    .await
    .unwrap();
    setup.commit().await.unwrap();

    // The purge's first statement holds the candidate lock.
    let mut purge = pool.begin().await.unwrap();
    let candidates: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM northstar_abuse_moderation_purge_candidates(365,10000)")
            .fetch_all(&mut *purge)
            .await
            .unwrap();
    assert!(candidates.contains(&report));
    let mut appellant = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *appellant)
        .await
        .unwrap();
    lock_wait(
        sqlx::query("SELECT northstar_abuse_appeal_create($1,$2,$3,$4,NULL,$5)")
            .bind(report)
            .bind(reporter)
            .bind(Uuid::new_v4())
            .bind(REASON)
            .bind(crate::support::fixture_bearer(reporter))
            .execute(&mut *appellant)
            .await
            .expect_err("an appeal must wait for the purge's candidate lock"),
    );
    appellant.rollback().await.unwrap();
    purge.rollback().await.unwrap();

    // An appeal holds the report lock: the purge's delete waits for it.
    let mut appellant = pool.begin().await.unwrap();
    assert_eq!(
        appeal(&mut appellant, report, reporter, Uuid::new_v4(), REASON).await,
        Some(true)
    );
    let mut purge = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *purge)
        .await
        .unwrap();
    lock_wait(
        sqlx::query("SELECT northstar_abuse_moderation_purge_delete(365,$1)")
            .bind(vec![report])
            .execute(&mut *purge)
            .await
            .expect_err("the purge's delete must wait for the appeal's report lock"),
    );
    purge.rollback().await.unwrap();
    appellant.commit().await.unwrap();

    // Once the appeal committed, the delete keeps the appealed report.
    let mut purge = pool.begin().await.unwrap();
    let deleted: Option<i64> =
        sqlx::query_scalar("SELECT northstar_abuse_moderation_purge_delete(365,$1)")
            .bind(vec![report])
            .fetch_one(&mut *purge)
            .await
            .unwrap();
    assert_eq!(deleted, Some(0));
    purge.commit().await.unwrap();
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM abuse_reports WHERE id=$1)"
    )
    .bind(report)
    .fetch_one(&pool)
    .await
    .unwrap());
}

/// Migration 0246: filing a report or an appeal needs the actor's own live
/// API session bearer. Runtime SQL that names an enabled account but presents
/// no bearer, a forged one, another account's, or one whose session expired
/// or was revoked files nothing; the actor's own bearer still files.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_reports_and_appeals_need_the_actors_own_api_session() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let reporter = account(tx, "bearer-reporter", false, false).await;
    let other = account(tx, "bearer-other", false, false).await;
    let admin = account(tx, "bearer-admin", true, false).await;
    let sender = "peer@example.test/phone";
    let evidence = archive(
        tx,
        reporter,
        "<message xmlns='jabber:client' from='peer@example.test/phone'><body>plain</body></message>",
        false,
        "client-bearer",
    )
    .await;
    let own = crate::support::fixture_bearer(reporter);
    let foreign = crate::support::fixture_bearer(other);
    let forged = "F".repeat(64);
    let stages = [
        "UPDATE api_sessions SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE user_id=$1",
        "DELETE FROM api_sessions WHERE user_id=$1",
    ];

    let report = Uuid::new_v4();
    for bearer in [None, Some(forged.as_str()), Some(foreign.as_str())] {
        assert_eq!(
            report_with(
                tx,
                reporter,
                report,
                &[evidence],
                &[sender],
                &["plain"],
                bearer
            )
            .await,
            Some(false),
        );
    }
    for stage in stages {
        sqlx::query("SAVEPOINT stage")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(stage)
            .bind(reporter)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(
            report_with(
                tx,
                reporter,
                report,
                &[evidence],
                &[sender],
                &["plain"],
                Some(&own)
            )
            .await,
            Some(false),
        );
        sqlx::query("ROLLBACK TO SAVEPOINT stage")
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let filed: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM abuse_reports WHERE id=$1)
              + (SELECT count(*) FROM audit_log WHERE target=$1::text)",
    )
    .bind(report)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(filed, 0, "a refused report writes nothing");
    assert_eq!(
        report_with(
            tx,
            reporter,
            report,
            &[evidence],
            &[sender],
            &["plain"],
            Some(&own)
        )
        .await,
        Some(true),
    );

    let resolved = resolved_report(tx, reporter, admin).await;
    let appeal_id = Uuid::new_v4();
    for bearer in [None, Some(forged.as_str()), Some(foreign.as_str())] {
        assert_eq!(
            appeal_with(tx, resolved, reporter, appeal_id, REASON, bearer).await,
            Some(false),
        );
    }
    for stage in stages {
        sqlx::query("SAVEPOINT stage")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(stage)
            .bind(reporter)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(
            appeal_with(tx, resolved, reporter, appeal_id, REASON, Some(&own)).await,
            Some(false),
        );
        sqlx::query("ROLLBACK TO SAVEPOINT stage")
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let appealed: i64 = sqlx::query_scalar("SELECT count(*) FROM abuse_appeals WHERE report_id=$1")
        .bind(resolved)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(appealed, 0, "a refused appeal writes nothing");
    assert_eq!(
        appeal_with(tx, resolved, reporter, appeal_id, REASON, Some(&own)).await,
        Some(true),
    );
    transaction.rollback().await.unwrap();
}
