//! Migration 0192: the PEP subscription quota counts a subscriber's
//! subscriptions through an index on the bare subscriber JID instead of
//! reading every row of `pep_subscriptions`.

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL schema"]
async fn pep_subscriber_quota_count_uses_the_bare_jid_index() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    let mut connection = pool.acquire().await.unwrap();
    // An empty table would make any plan cheap; rule out the sequential scan
    // so the plan shows whether an index matches the expression at all.
    sqlx::query("SET enable_seqscan = off")
        .execute(&mut *connection)
        .await
        .unwrap();
    let plan: Vec<String> = sqlx::query_scalar(
        "EXPLAIN SELECT COUNT(*) FROM pep_subscriptions p
          WHERE split_part(p.subscriber_jid, '/', 1)='bob@example.test'",
    )
    .fetch_all(&mut *connection)
    .await
    .unwrap();
    let plan = plan.join("\n");
    assert!(
        plan.contains("pep_subscriptions_subscriber_bare_idx") && plan.contains("Index Cond"),
        "{plan}"
    );
    drop(connection);
    pool.close().await;
}
