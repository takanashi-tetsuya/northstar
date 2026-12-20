//! Atomic RFC 7622 identity migration.
//!
//! Every durable JID-bearing subsystem participates in one PostgreSQL
//! transaction.  This is deliberately stricter than running the individual
//! migrations one after another: a collision or malformed identity anywhere
//! rolls the complete A-label-to-U-label transition back.

use anyhow::{Context, Result};
use sqlx::PgPool;

pub mod authorization_identity;
pub mod jid_identity;
#[cfg(test)]
mod migration_upgrade_test;
pub mod profile_identity;
pub mod push_identity;
pub mod remaining_identity;
pub mod session_identity;

pub async fn migrate_for_domain(pool: &PgPool, domain: &str) -> Result<()> {
    // Serialize DDL/identity migration with privilege reconciliation. The
    // dedicated pooled connection holds this session lock while SQLx uses the
    // remaining migrator connection; the production migrator pool is bounded
    // to two connections and the role itself to four.
    let mut policy_lock = pool
        .acquire()
        .await
        .context("could not acquire the database policy migration lock connection")?;
    sqlx::query(
        "SELECT pg_catalog.pg_advisory_lock(
           pg_catalog.hashtextextended('northstar-database-role-policy-v1',0)
         )",
    )
    .execute(&mut *policy_lock)
    .await
    .context("could not acquire the database policy migration lock")?;

    let migration_result = async {
        // Keep admission and SQLx on the same session: a pool connection's
        // search_path or CURRENT_USER must not differ between the check and
        // its DDL. Release this second connection before canonicalization,
        // which also uses the bounded migrator pool.
        {
            let mut migration_connection = pool
                .acquire()
                .await
                .context("could not acquire the database migration connection")?;
            northstar_postgres::migration_preflight::attest_schema_owner(&mut migration_connection)
                .await?;
            northstar_postgres::MIGRATOR
                .run(&mut *migration_connection)
                .await
                .context("database migration failed")?;
        }
        canonicalize_all_identity_storage(pool, domain)
            .await
            .context("atomic RFC 7622 A-label to U-label identity migration failed")?;
        record_hosted_domain(pool, domain)
            .await
            .context("could not record the hosted XMPP domain")?;
        // Migration 0195 adds MUC nickname comparison keys that only Rust can
        // compute. Rows without one are still compared in Rust, so this fill
        // is idempotent and safe to repeat on every migration run.
        northstar_room_postgres::muc::backfill_muc_nick_keys(pool)
            .await
            .context("MUC nickname comparison key backfill failed")?;
        Ok(())
    }
    .await;
    let unlock_result = sqlx::query_scalar::<_, bool>(
        "SELECT pg_catalog.pg_advisory_unlock(
           pg_catalog.hashtextextended('northstar-database-role-policy-v1',0)
         )",
    )
    .fetch_one(&mut *policy_lock)
    .await
    .context("could not release the database policy migration lock")
    .and_then(|unlocked| {
        anyhow::ensure!(
            unlocked,
            "database policy migration lock ownership was lost"
        );
        Ok(())
    });

    match (migration_result, unlock_result) {
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

/// Record the hosted XMPP domain for the database's actor checks (0243).
/// Only the migrator can write it, so the runtime cannot call a hosted
/// address remote to skip a stream credential.
pub async fn record_hosted_domain(pool: &PgPool, domain: &str) -> Result<()> {
    let hosted = northstar_xmpp_types::jid::CanonicalJid::parse(domain)
        .context("the configured XMPP domain is not a valid JID domain")?;
    anyhow::ensure!(
        hosted.localpart().is_none() && hosted.resourcepart().is_none(),
        "the configured XMPP domain must be a bare domain"
    );
    sqlx::query(
        "INSERT INTO deployment_xmpp_domain(singleton,domain) VALUES(TRUE,$1)
         ON CONFLICT (singleton) DO UPDATE
           SET domain=EXCLUDED.domain,updated_at=clock_timestamp()
         WHERE deployment_xmpp_domain.domain IS DISTINCT FROM EXCLUDED.domain",
    )
    .bind(hosted.domainpart())
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn canonicalize_all_identity_storage(pool: &PgPool, domain: &str) -> Result<()> {
    let mut transaction = pool
        .begin()
        .await
        .context("could not begin atomic RFC 7622 identity migration")?;

    // A single outer gate makes the transaction boundary explicit even though
    // the subsystem helpers retain their own stable advisory-lock keys.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 7622))")
        .bind("northstar-rfc7622-ulabel-v2")
        .execute(&mut *transaction)
        .await
        .context("could not acquire the atomic RFC 7622 identity migration gate")?;

    jid_identity::canonicalize_identity_storage_in_transaction(&mut transaction)
        .await
        .context("PubSub/PEP identity migration failed")?;
    authorization_identity::canonicalize_authorization_identity_storage_in_transaction(
        &mut transaction,
    )
    .await
    .context("authorization identity migration failed")?;
    push_identity::canonicalize_push_identity_storage_in_transaction(&mut transaction)
        .await
        .context("push identity migration failed")?;
    northstar_room_postgres::mix_identity::canonicalize_mix_identity_storage_in_transaction(
        &mut transaction,
    )
    .await
    .context("MIX identity migration failed")?;
    profile_identity::canonicalize_profile_identity_storage_in_transaction(&mut transaction)
        .await
        .context("profile PEP identity migration failed")?;
    remaining_identity::canonicalize_remaining_identity_storage_in_transaction(&mut transaction)
        .await
        .context("remaining durable identity metadata migration failed")?;
    session_identity::canonicalize_session_authorization_storage_in_transaction(
        &mut transaction,
        domain,
    )
    .await
    .context("session authorization identity migration failed")?;

    transaction
        .commit()
        .await
        .context("could not commit atomic RFC 7622 identity migration")?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub async fn migrate_for_tests(pool: &PgPool) -> Result<()> {
    northstar_postgres::MIGRATOR
        .run(pool)
        .await
        .context("database migration failed")?;
    jid_identity::canonicalize_identity_storage(pool)
        .await
        .context("RFC 7622 PubSub/PEP identity migration failed")?;
    authorization_identity::canonicalize_authorization_identity_storage(pool)
        .await
        .context("RFC 7622 authorization JID identity migration failed")?;
    push_identity::canonicalize_push_identity_storage(pool)
        .await
        .context("RFC 7622 push service JID identity migration failed")?;
    northstar_room_postgres::mix_identity::canonicalize_mix_identity_storage(pool)
        .await
        .context("RFC 7622 MIX JID identity migration failed")?;
    profile_identity::canonicalize_profile_identity_storage(pool)
        .await
        .context("RFC 7622 profile PEP ItemID migration failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Row;
    use uuid::Uuid;

    const PUBSUB_MARKER: &str = "pubsub-pep-rfc7622-ulabel-v2";
    const REMAINING_MARKER: &str = "remaining-identity-metadata-rfc7622-ulabel-v2";

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing at a disposable random PostgreSQL schema"]
    async fn global_ulabel_migration_rolls_back_every_subsystem_then_retries_idempotently() {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("set TEST_DATABASE_URL to a disposable random PostgreSQL schema");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .unwrap();
        migrate_for_tests(&pool).await.unwrap();

        // Re-run two independently keyed subsystems as one global migration.
        // A late outbox collision must roll back the earlier PubSub rewrite and
        // both marker writes, proving that startup never exposes mixed A/U-label
        // authorization state.
        sqlx::query("DELETE FROM jid_identity_migrations WHERE migration=ANY($1)")
            .bind(vec![PUBSUB_MARKER, REMAINING_MARKER])
            .execute(&pool)
            .await
            .unwrap();
        let node_id = Uuid::new_v4();
        sqlx::query("INSERT INTO pubsub_nodes(id,node,creator_jid) VALUES($1,$2,$3)")
            .bind(node_id)
            .bind(format!("identity-migration-{}", Uuid::new_v4().simple()))
            .bind("Alice@xn--bcher-kva.example")
            .execute(&pool)
            .await
            .unwrap();

        let first_outbox = Uuid::new_v4();
        let second_outbox = Uuid::new_v4();
        let admission_key = vec![0x5a_u8; 32];
        for (id, target) in [
            (first_outbox, "xn--bcher-kva.example"),
            (second_outbox, "bücher.example"),
        ] {
            sqlx::query(
                "INSERT INTO s2s_outbox(id,target_domain,bounce_to,stanza,dedupe_hash,expires_at)
                 VALUES($1,$2,$3,'<message/>',$4,NOW()+INTERVAL '1 hour')",
            )
            .bind(id)
            .bind(target)
            .bind("Bob@xn--bcher-kva.example/Phone")
            .bind(&admission_key)
            .execute(&pool)
            .await
            .unwrap();
        }

        let error = format!(
            "{:#}",
            canonicalize_all_identity_storage(&pool, "example.test")
                .await
                .unwrap_err()
        );
        assert!(error.contains("outbox identity collision"), "{error}");
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT creator_jid FROM pubsub_nodes WHERE id=$1",)
                .bind(node_id)
                .fetch_one(&pool)
                .await
                .unwrap(),
            "Alice@xn--bcher-kva.example"
        );
        for marker in [PUBSUB_MARKER, REMAINING_MARKER] {
            assert!(!sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM jid_identity_migrations WHERE migration=$1)",
            )
            .bind(marker)
            .fetch_one(&pool)
            .await
            .unwrap());
        }

        sqlx::query("DELETE FROM s2s_outbox WHERE id=$1")
            .bind(second_outbox)
            .execute(&pool)
            .await
            .unwrap();
        canonicalize_all_identity_storage(&pool, "example.test")
            .await
            .unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT creator_jid FROM pubsub_nodes WHERE id=$1",)
                .bind(node_id)
                .fetch_one(&pool)
                .await
                .unwrap(),
            "alice@bücher.example"
        );
        let outbox = sqlx::query("SELECT target_domain,bounce_to FROM s2s_outbox WHERE id=$1")
            .bind(first_outbox)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(outbox.get::<String, _>("target_domain"), "bücher.example");
        assert_eq!(
            outbox.get::<Option<String>, _>("bounce_to").as_deref(),
            Some("bob@bücher.example/Phone")
        );

        let markers_before =
            sqlx::query_as::<_, (String, i64, northstar_time::DateTime<northstar_time::Utc>)>(
                "SELECT migration,transformed_rows,completed_at
               FROM jid_identity_migrations
              WHERE migration=ANY($1)
              ORDER BY migration",
            )
            .bind(vec![PUBSUB_MARKER, REMAINING_MARKER])
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(markers_before.len(), 2);
        canonicalize_all_identity_storage(&pool, "example.test")
            .await
            .unwrap();
        let markers_after =
            sqlx::query_as::<_, (String, i64, northstar_time::DateTime<northstar_time::Utc>)>(
                "SELECT migration,transformed_rows,completed_at
               FROM jid_identity_migrations
              WHERE migration=ANY($1)
              ORDER BY migration",
            )
            .bind(vec![PUBSUB_MARKER, REMAINING_MARKER])
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(markers_before, markers_after);
    }
}
