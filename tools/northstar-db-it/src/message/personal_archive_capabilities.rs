//! Migration 0198 moves every runtime write and lock on `message_archive`
//! behind capability functions. Runtime keeps only SELECT on the table, so
//! these tests call the routines directly with the arguments a compromised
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
    user
}

async fn store(connection: &mut PgConnection, owner: Uuid, stanza: &str) -> Uuid {
    let archive = Uuid::new_v4();
    let stored: bool = sqlx::query_scalar(
        "SELECT northstar_personal_archive_store($1,$2,'peer@remote.test','peer@remote.test/a',$3,FALSE,'origin-1')",
    )
    .bind(archive)
    .bind(owner)
    .bind(stanza)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert!(stored);
    archive
}

async fn stanza(connection: &mut PgConnection, archive: Uuid) -> Option<String> {
    sqlx::query_scalar("SELECT stanza FROM message_archive WHERE id=$1")
        .bind(archive)
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
}

async fn replace(
    connection: &mut PgConnection,
    owner: Uuid,
    archive: Uuid,
    expected: &str,
) -> bool {
    sqlx::query_scalar("SELECT northstar_personal_archive_replace_display($1,$2,'<retracted/>',$3)")
        .bind(owner)
        .bind(archive)
        .bind(expected)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn store_mix(
    connection: &mut PgConnection,
    archive: Uuid,
    owner: Uuid,
    source: Uuid,
) -> bool {
    sqlx::query_scalar(
        "SELECT northstar_personal_archive_store_mix_source(
             $1,$2,'channel@mix.test','<message/>',FALSE,NULL,$3,pg_catalog.decode(pg_catalog.repeat('01',32),'hex'))",
    )
    .bind(archive)
    .bind(owner)
    .bind(source)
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
async fn personal_archive_display_replaces_only_its_exact_unchanged_original() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "archive-cap-owner").await;
    let stranger = account(tx, "archive-cap-stranger").await;
    let archive = store(tx, owner, "<message>one</message>").await;

    // Only the owner locks the original row.
    let lock = "SELECT northstar_personal_archive_lock_original($1,$2)";
    for (who, expected) in [(stranger, false), (owner, true)] {
        let locked: bool = sqlx::query_scalar(lock)
            .bind(who)
            .bind(archive)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(locked, expected);
    }

    // A stranger or a stale stanza replaces nothing.
    assert!(!replace(tx, stranger, archive, "<message>one</message>").await);
    assert!(!replace(tx, owner, archive, "<message>changed</message>").await);
    assert_eq!(
        stanza(tx, archive).await.as_deref(),
        Some("<message>one</message>")
    );

    // A row with a display overlay keeps its original stanza.
    let overlaid = store(tx, owner, "<message>two</message>").await;
    sqlx::query(
        "INSERT INTO personal_archive_display_changes
            (archive_id,display_stanza,change_kind,actor_bare_jid,action_id)
         VALUES ($1,'<retracted/>','personal_retraction','owner@local.test','action-1')",
    )
    .bind(overlaid)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert!(!replace(tx, owner, overlaid, "<message>two</message>").await);
    assert_eq!(
        stanza(tx, overlaid).await.as_deref(),
        Some("<message>two</message>")
    );

    // The exact unchanged original is replaced once.
    assert!(replace(tx, owner, archive, "<message>one</message>").await);
    assert!(!replace(tx, owner, archive, "<message>one</message>").await);
    assert_eq!(stanza(tx, archive).await.as_deref(), Some("<retracted/>"));

    // A MIX source row is stored once per source identity, is never an
    // original for a display change, and is locked only by its source.
    let source = Uuid::new_v4();
    let mix = Uuid::new_v4();
    assert!(store_mix(tx, mix, owner, source).await);
    assert!(!store_mix(tx, Uuid::new_v4(), owner, source).await);
    assert!(!replace(tx, owner, mix, "<message/>").await);
    let locked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM northstar_personal_archive_lock_mix_source($1,'channel@mix.test',$2)",
    )
    .bind(owner)
    .bind(source)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(locked, vec![mix]);
    let foreign: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM northstar_personal_archive_lock_mix_source($1,'channel@mix.test',$2)",
    )
    .bind(stranger)
    .bind(source)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(foreign.is_empty());

    // Report evidence covers only the reporter's own rows without overlays.
    let evidence: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM northstar_personal_archive_lock_report_evidence($1,$2)")
            .bind(owner)
            .bind(vec![archive, overlaid])
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(evidence, vec![archive]);
    let foreign: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM northstar_personal_archive_lock_report_evidence($1,$2)")
            .bind(stranger)
            .bind(vec![archive])
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert!(foreign.is_empty());
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn personal_archive_capabilities_refuse_malformed_requests() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    for sql in [
        "SELECT northstar_personal_archive_store(NULL,gen_random_uuid(),'a@b.test','a@b.test','<m/>',FALSE,NULL)",
        "SELECT northstar_personal_archive_store(gen_random_uuid(),gen_random_uuid(),NULL,'a@b.test','<m/>',FALSE,NULL)",
        "SELECT northstar_personal_archive_store_mix_source(gen_random_uuid(),gen_random_uuid(),'c@mix.test','<m/>',FALSE,NULL,NULL,pg_catalog.decode(pg_catalog.repeat('01',32),'hex'))",
        "SELECT northstar_personal_archive_store_mix_source(gen_random_uuid(),gen_random_uuid(),'c@mix.test','<m/>',FALSE,NULL,gen_random_uuid(),NULL)",
        "SELECT * FROM northstar_personal_archive_lock_mix_source(gen_random_uuid(),NULL,gen_random_uuid())",
        "SELECT northstar_personal_archive_lock_original(NULL,gen_random_uuid())",
        "SELECT northstar_personal_archive_replace_display(gen_random_uuid(),gen_random_uuid(),'<r/>',NULL)",
        "SELECT * FROM northstar_personal_archive_lock_record(NULL)",
        "SELECT * FROM northstar_personal_archive_lock_report_evidence(gen_random_uuid(),ARRAY[]::uuid[])",
        "SELECT * FROM northstar_personal_archive_lock_report_evidence(gen_random_uuid(),array_fill(gen_random_uuid(),ARRAY[21]))",
        "SELECT * FROM northstar_personal_archive_mam_proofs(gen_random_uuid(),ARRAY[gen_random_uuid()],ARRAY[true,false],NULL,true)",
        "SELECT * FROM northstar_personal_archive_mam_proofs(gen_random_uuid(),array_fill(gen_random_uuid(),ARRAY[257]),array_fill(true,ARRAY[257]),NULL,false)",
        "SELECT * FROM northstar_personal_archive_mam_proofs(gen_random_uuid(),ARRAY[gen_random_uuid()],ARRAY[true],NULL,NULL)",
        "SELECT * FROM northstar_personal_archive_lock_retraction_projection(gen_random_uuid(),gen_random_uuid(),'p@b.test',NULL)",
        "SELECT * FROM northstar_personal_archive_lock_retraction_originals(ARRAY[gen_random_uuid()],ARRAY['a@b.test','c@d.test'],'t')",
        "SELECT * FROM northstar_personal_archive_lock_retraction_originals(ARRAY[]::uuid[],ARRAY[]::text[],'t')",
        "SELECT northstar_personal_archive_expire_before(clock_timestamp(),0)",
        "SELECT northstar_personal_archive_expire_before(NULL,10)",
        "SELECT northstar_personal_archive_expire_by_policy(clock_timestamp(),36501,10)",
        "SELECT northstar_personal_archive_expire_by_policy(clock_timestamp(),30,10001)",
    ] {
        assert_eq!(refusal(tx, sql).await, "22023", "{sql}");
    }
    transaction.rollback().await.unwrap();
}
