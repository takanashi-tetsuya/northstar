//! Migration 0191: no index on the message tables repeats another index's
//! leading columns, so a write maintains only btrees that a query can use.

/// Tables written on every message.
const TABLES: [&str; 3] = ["message_archive", "muc_messages", "offline_messages"];

/// Indexes that served the dropped ones and must remain.
const KEPT: [&str; 4] = [
    "message_archive_owner_time_id_idx",
    "message_archive_owner_peer_bare_time_id_idx",
    "muc_messages_room_sender_full_time_id_idx",
    "offline_messages_replay_claim_idx",
];

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL schema"]
async fn no_message_table_index_repeats_another_index() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    // A plain btree index is redundant when its key columns are the leading
    // key columns of another plain btree index on the same table. Of two
    // identical indexes, both are reported.
    let redundant: Vec<String> = sqlx::query_scalar(
        "SELECT short_index.relname||' repeats '||long_index.relname
           FROM pg_index short_definition
           JOIN pg_index long_definition
             ON long_definition.indrelid=short_definition.indrelid
            AND long_definition.indexrelid<>short_definition.indexrelid
           JOIN pg_class relation ON relation.oid=short_definition.indrelid
           JOIN pg_namespace namespace ON namespace.oid=relation.relnamespace
           JOIN pg_class short_index ON short_index.oid=short_definition.indexrelid
           JOIN pg_class long_index ON long_index.oid=long_definition.indexrelid
           JOIN pg_am short_method ON short_method.oid=short_index.relam
           JOIN pg_am long_method ON long_method.oid=long_index.relam
          WHERE namespace.nspname=current_schema()
            AND relation.relname=ANY($1)
            AND short_method.amname='btree' AND long_method.amname='btree'
            AND NOT short_definition.indisunique
            AND short_definition.indexprs IS NULL
            AND long_definition.indexprs IS NULL
            AND short_definition.indpred IS NULL
            AND long_definition.indpred IS NULL
            AND short_definition.indnkeyatts<=long_definition.indnkeyatts
            AND (short_definition.indkey::int2[])[0:short_definition.indnkeyatts-1]
              = (long_definition.indkey::int2[])[0:short_definition.indnkeyatts-1]
          ORDER BY 1",
    )
    .bind(TABLES.map(str::to_owned).to_vec())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(redundant, Vec::<String>::new());

    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*)
           FROM pg_class index_relation
           JOIN pg_namespace namespace ON namespace.oid=index_relation.relnamespace
          WHERE namespace.nspname=current_schema()
            AND index_relation.relkind='i'
            AND index_relation.relname=ANY($1)",
    )
    .bind(KEPT.map(str::to_owned).to_vec())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kept, KEPT.len() as i64);
}
