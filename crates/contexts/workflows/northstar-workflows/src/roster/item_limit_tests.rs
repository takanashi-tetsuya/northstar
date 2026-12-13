//! The roster item limit, enforced inside the roster transaction.

use super::*;
use northstar_roster_application::presence::RosterItemLimitError;

/// The workflow effects with a small, explicit limit.
struct LimitedEffects(i64);

impl RosterTransactionEffects for LimitedEffects {
    fn roster_item_limit(&self) -> i64 {
        self.0
    }

    async fn cancel_inaccessible_pep_subscriptions(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        owner_id: Uuid,
        contact_jid: &str,
    ) -> Result<()> {
        WorkflowRosterEffects
            .cancel_inaccessible_pep_subscriptions(transaction, owner_id, contact_jid)
            .await
    }

    async fn enqueue_federated_stanza(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        target_domain: &str,
        stanza: &str,
        bounce_to: Option<&str>,
        policy: S2sOutboxPolicy,
    ) -> Result<()> {
        WorkflowRosterEffects
            .enqueue_federated_stanza(transaction, target_domain, stanza, bounce_to, policy)
            .await
    }

    async fn mix_participants(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        owner_id: Uuid,
    ) -> Result<HashMap<String, String>> {
        WorkflowRosterEffects
            .mix_participants(transaction, owner_id)
            .await
    }
}

#[test]
fn the_default_limit_is_one_thousand_items() {
    assert_eq!(WorkflowRosterEffects.roster_item_limit(), 1_000);
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn roster_item_limit_refuses_new_items_exactly_and_keeps_updates() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let schema = format!("roster_limit_test_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    let connection_schema = schema.clone();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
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
    crate::identity_migration::migrate_for_tests(&pool)
        .await
        .unwrap();

    let owner_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'integration-test')")
        .bind(owner_id)
        .bind(format!(
            "limit-owner-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ))
        .execute(&pool)
        .await
        .unwrap();
    let generation: i64 = sqlx::query_scalar("SELECT auth_generation FROM users WHERE id=$1")
        .bind(owner_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let effects = LimitedEffects(5);
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM roster_items WHERE owner_id=$1")
            .bind(owner_id)
            .fetch_one(&pool)
            .await
            .unwrap()
    };

    // Concurrent additions from an empty roster stop exactly at the limit.
    let results = futures::future::join_all((0..12).map(|n| {
        let pool = &pool;
        let effects = &effects;
        async move {
            northstar_roster_postgres::roster::upsert_roster_authorized(
                effects,
                pool,
                owner_id,
                generation,
                &format!("contact-{n}@remote.example"),
                None,
                &[],
            )
            .await
        }
    }))
    .await;
    let admitted = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(admitted, 5);
    for result in results.into_iter().filter_map(Result::err) {
        assert_eq!(
            result.downcast_ref::<RosterItemLimitError>(),
            Some(&RosterItemLimitError { limit: 5 })
        );
    }
    assert_eq!(count().await, 5);

    // An existing item can still be renamed, and its subscription changed.
    let existing: String = sqlx::query_scalar(
        "SELECT contact_jid FROM roster_items WHERE owner_id=$1 ORDER BY contact_jid LIMIT 1",
    )
    .bind(owner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(northstar_roster_postgres::roster::upsert_roster_authorized(
        &effects,
        &pool,
        owner_id,
        generation,
        &existing,
        Some("Renamed"),
        &["Friends".to_owned()],
    )
    .await
    .unwrap()
    .is_some());
    let mut transaction = pool.begin().await.unwrap();
    northstar_roster_postgres::roster::update_subscription_in_transaction(
        &effects,
        &mut transaction,
        owner_id,
        &existing,
        "to",
        None,
        None,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();

    // A subscription change that would add a new contact is refused too,
    // and rolls back with its transaction.
    let mut transaction = pool.begin().await.unwrap();
    let error = northstar_roster_postgres::roster::update_subscription_in_transaction(
        &effects,
        &mut transaction,
        owner_id,
        "newcomer@remote.example",
        "none",
        Some("subscribe"),
        None,
    )
    .await
    .unwrap_err();
    assert!(error.is::<RosterItemLimitError>());
    transaction.rollback().await.unwrap();
    assert_eq!(count().await, 5);

    // A higher limit admits more.
    assert!(northstar_roster_postgres::roster::upsert_roster_authorized(
        &LimitedEffects(6),
        &pool,
        owner_id,
        generation,
        "newcomer@remote.example",
        None,
        &[],
    )
    .await
    .unwrap()
    .is_some());
    assert_eq!(count().await, 6);

    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
}
