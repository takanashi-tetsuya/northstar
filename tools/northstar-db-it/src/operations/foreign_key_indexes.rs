//! Migration 0190: a delete or key change on a referenced row finds its
//! referencing rows through an index rather than a scan of the whole
//! referencing table.

/// Tables whose foreign keys had no index on the referencing columns.
const TABLES: [&str; 5] = [
    "personal_retraction_intents",
    "admin_service_message_deliveries",
    "deployment_session_binding_claims",
    "direct_spool_wake_outbox",
    "push_delivery_attempts",
];

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL schema"]
async fn every_foreign_key_of_these_tables_has_a_referencing_index() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    // An index serves a foreign key when its leading columns are the key's
    // columns, in any order. A partial index restricted to non-NULL keys
    // still serves the equality lookups of the referential actions.
    let unindexed: Vec<String> = sqlx::query_scalar(
        "SELECT relation.relname||'.'||constraint_row.conname
           FROM pg_constraint constraint_row
           JOIN pg_class relation ON relation.oid=constraint_row.conrelid
           JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace
          WHERE constraint_row.contype='f'
            AND namespace.nspname=current_schema()
            AND relation.relname=ANY($1)
            AND NOT EXISTS (
                SELECT 1 FROM pg_index definition
                 WHERE definition.indrelid=constraint_row.conrelid
                   AND (definition.indpred IS NULL
                        OR pg_get_expr(definition.indpred,definition.indrelid)
                           ~ ' IS NOT NULL\\)?$')
                   AND (SELECT array_agg(key ORDER BY key)
                          FROM unnest((definition.indkey::int2[])
                               [0:cardinality(constraint_row.conkey)-1]) AS key)
                     = (SELECT array_agg(key ORDER BY key)
                          FROM unnest(constraint_row.conkey) AS key))
          ORDER BY 1",
    )
    .bind(TABLES.map(str::to_owned).to_vec())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(unindexed, Vec::<String>::new());

    // Each table still has the foreign key the index serves.
    let constrained: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT relation.relname)
           FROM pg_constraint constraint_row
           JOIN pg_class relation ON relation.oid=constraint_row.conrelid
           JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace
          WHERE constraint_row.contype='f'
            AND namespace.nspname=current_schema()
            AND relation.relname=ANY($1)",
    )
    .bind(TABLES.map(str::to_owned).to_vec())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(constrained, 5);
}
