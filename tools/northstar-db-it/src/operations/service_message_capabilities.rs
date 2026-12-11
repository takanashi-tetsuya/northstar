//! The migration 0188 administrator service message delivery capabilities
//! hold their invariants against any caller, not only the Rust adapter:
//! runtime has no other way to write or lock
//! `admin_service_message_deliveries`, so each test calls the routines
//! directly with the arguments a compromised runtime could choose. Rows a
//! test needs in a state the capabilities never write, such as an old
//! delivery, are written as the fixture schema owner. Every test runs in one
//! transaction it rolls back.

use sqlx::PgConnection;
use uuid::Uuid;

const WELCOME_DATE: &str = "1970-01-01";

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

/// Publish `body` as a new revision of `kind`, as the operator command does.
async fn publish(connection: &mut PgConnection, kind: &str, body: &str) -> Uuid {
    let revision = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO admin_service_messages(kind,body,revision) VALUES($1,$2,$3)
         ON CONFLICT(kind) DO UPDATE SET body=EXCLUDED.body,revision=EXCLUDED.revision",
    )
    .bind(kind)
    .bind(body)
    .bind(revision)
    .execute(&mut *connection)
    .await
    .unwrap();
    revision
}

async fn today(connection: &mut PgConnection) -> String {
    sqlx::query_scalar("SELECT CURRENT_DATE::text")
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

/// The kind, body, revision, delivery date and claim of one leased message.
type Claimed = (String, String, Uuid, String, Uuid);

async fn claim(
    connection: &mut PgConnection,
    user: Option<Uuid>,
    generation: Option<i64>,
) -> Vec<Claimed> {
    sqlx::query_as(
        "SELECT message_kind,message_body,message_revision,message_date::text,message_claim
           FROM northstar_admin_service_messages_claim($1,$2)",
    )
    .bind(user)
    .bind(generation)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
}

async fn complete(
    connection: &mut PgConnection,
    kind: Option<&str>,
    revision: Uuid,
    user: Uuid,
    date: &str,
    claim: Option<Uuid>,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_admin_service_message_complete($1,$2,$3,$4::date,$5)")
        .bind(kind)
        .bind(revision)
        .bind(user)
        .bind(date)
        .bind(claim)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

/// Let every live lease of `user` lapse, as 30 seconds would.
async fn lapse(connection: &mut PgConnection, user: Uuid) {
    sqlx::query(
        "UPDATE admin_service_message_deliveries
            SET claim_expires_at=clock_timestamp()-INTERVAL '1 second'
          WHERE user_id=$1 AND delivered_at IS NULL",
    )
    .bind(user)
    .execute(&mut *connection)
    .await
    .unwrap();
}

async fn deliveries(connection: &mut PgConnection, user: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM admin_service_message_deliveries WHERE user_id=$1",
    )
    .bind(user)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn only_a_current_enabled_account_leases_each_message_once() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let user = account(tx, "service-claim").await;
    let welcome = publish(tx, "welcome", "Welcome").await;
    let motd = publish(tx, "motd", "Daily").await;
    let day = today(tx).await;

    for (requested, generation) in [
        (None, Some(0)),
        (Some(user), None),
        (Some(user), Some(-1)),
        (Some(user), Some(1)),
        (Some(Uuid::new_v4()), Some(0)),
    ] {
        assert!(claim(tx, requested, generation).await.is_empty());
    }
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(claim(tx, Some(user), Some(0)).await.is_empty());
    sqlx::query("UPDATE users SET is_disabled=FALSE WHERE id=$1")
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(deliveries(tx, user).await, 0);

    let first = claim(tx, Some(user), Some(0)).await;
    let shape = |claims: &[Claimed]| {
        claims
            .iter()
            .map(|(kind, body, revision, date, _)| {
                (kind.clone(), body.clone(), *revision, date.clone())
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        shape(&first),
        [
            ("motd".to_owned(), "Daily".to_owned(), motd, day.clone()),
            (
                "welcome".to_owned(),
                "Welcome".to_owned(),
                welcome,
                WELCOME_DATE.to_owned()
            ),
        ]
    );
    // A live lease is not leased again.
    assert!(claim(tx, Some(user), Some(0)).await.is_empty());

    // An expired, never-completed lease is leased again under a new claim.
    lapse(tx, user).await;
    let second = claim(tx, Some(user), Some(0)).await;
    assert_eq!(shape(&second), shape(&first));
    assert_ne!(second[0].4, first[0].4);
    assert_ne!(second[1].4, first[1].4);

    // The welcome message is delivered once per account, not per revision.
    let (kind, _, revision, date, claimed) = &second[1];
    assert_eq!(
        complete(tx, Some(kind), *revision, user, date, Some(*claimed)).await,
        Some(true)
    );
    publish(tx, "welcome", "Edited welcome").await;
    lapse(tx, user).await;
    assert_eq!(
        shape(&claim(tx, Some(user), Some(0)).await),
        [("motd".to_owned(), "Daily".to_owned(), motd, day)]
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn a_delivery_completes_only_under_its_exact_claim() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let user = account(tx, "service-complete").await;
    let other = account(tx, "service-complete-other").await;
    publish(tx, "motd", "Daily").await;
    let claims = claim(tx, Some(user), Some(0)).await;
    assert_eq!(claims.len(), 1);
    let (kind, _, revision, date, claimed) = &claims[0];
    let kind = Some(kind.as_str());

    assert_eq!(
        complete(tx, kind, *revision, user, date, Some(Uuid::new_v4())).await,
        Some(false)
    );
    assert_eq!(
        complete(tx, kind, Uuid::new_v4(), user, date, Some(*claimed)).await,
        Some(false)
    );
    assert_eq!(
        complete(tx, kind, *revision, other, date, Some(*claimed)).await,
        Some(false)
    );
    assert_eq!(
        complete(tx, kind, *revision, user, WELCOME_DATE, Some(*claimed)).await,
        Some(false)
    );
    assert_eq!(
        complete(tx, Some("welcome"), *revision, user, date, Some(*claimed)).await,
        Some(false)
    );
    assert_eq!(
        complete(tx, Some("banner"), *revision, user, date, Some(*claimed)).await,
        None
    );
    assert_eq!(complete(tx, kind, *revision, user, date, None).await, None);

    assert_eq!(
        complete(tx, kind, *revision, user, date, Some(*claimed)).await,
        Some(true)
    );
    let (delivered, claim_id): (bool, Option<Uuid>) = sqlx::query_as(
        "SELECT delivered_at IS NOT NULL,claim_id
           FROM admin_service_message_deliveries WHERE user_id=$1",
    )
    .bind(user)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!((delivered, claim_id), (true, None));
    assert_eq!(
        complete(tx, kind, *revision, user, date, Some(*claimed)).await,
        Some(false)
    );
    // A delivered message of the day is not leased again that day.
    assert!(claim(tx, Some(user), Some(0)).await.is_empty());
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn a_claim_purges_only_old_message_of_the_day_deliveries() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let user = account(tx, "service-purge").await;
    let other = account(tx, "service-purge-other").await;

    // (kind, delivery date, delivered days ago, lease lapsed days ago)
    let rows = [
        ("motd", "2000-01-01", Some(91), None),
        ("motd", "2000-01-02", None, Some(91)),
        ("motd", "2000-01-03", Some(89), None),
        ("motd", "2000-01-04", None, Some(89)),
        ("welcome", WELCOME_DATE, Some(400), None),
    ];
    for (kind, date, delivered, lapsed) in rows {
        sqlx::query(
            "INSERT INTO admin_service_message_deliveries(
                 kind,revision,user_id,delivery_date,delivered_at,claim_id,claim_expires_at)
             VALUES($1,$2,$3,$4::date,
                 clock_timestamp()-make_interval(days=>$5),
                 CASE WHEN $6::int IS NULL THEN NULL ELSE $7::uuid END,
                 clock_timestamp()-make_interval(days=>$6))",
        )
        .bind(kind)
        .bind(Uuid::new_v4())
        .bind(other)
        .bind(date)
        .bind(delivered)
        .bind(lapsed)
        .bind(Uuid::new_v4())
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    // A refused claim purges nothing.
    assert!(claim(tx, Some(user), Some(5)).await.is_empty());
    assert_eq!(deliveries(tx, other).await, 5);

    // Any account's claim keeps the ledger bounded, even with nothing to
    // deliver.
    assert!(claim(tx, Some(user), Some(0)).await.is_empty());
    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT delivery_date::text FROM admin_service_message_deliveries
          WHERE user_id=$1 ORDER BY delivery_date",
    )
    .bind(other)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(kept, [WELCOME_DATE, "2000-01-03", "2000-01-04"]);
    transaction.rollback().await.unwrap();
}

/// Migration 0189: the claim's purge range-scans the partial
/// message-of-the-day index rather than filtering the welcome row that every
/// account keeps. Unlike the tests above, this one migrates its own schema
/// from `TEST_DATABASE_URL`, since it needs a large, analyzed ledger.
#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL schema"]
async fn a_claim_purge_does_not_scan_welcome_deliveries() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    let mut connection = pool.acquire().await.unwrap();
    let tx = &mut *connection;
    let user = account(tx, "service-scan").await;
    publish(tx, "welcome", "Welcome").await;
    publish(tx, "motd", "Daily").await;
    // Twenty thousand accounts that each received the welcome message long
    // ago and yesterday's message of the day, still within retention, and
    // the claiming account's own completed welcome.
    sqlx::query(
        "WITH accounts AS (
             INSERT INTO users(id,username,password_hash)
             SELECT gen_random_uuid(),'welcomed-'||n,'test-only' FROM generate_series(1,20000) n
             RETURNING id
         )
         INSERT INTO admin_service_message_deliveries(kind,revision,user_id,delivery_date,delivered_at)
         SELECT 'welcome',gen_random_uuid(),id,DATE '1970-01-01',clock_timestamp()-INTERVAL '400 days'
           FROM accounts
         UNION ALL
         SELECT 'motd',gen_random_uuid(),id,CURRENT_DATE-1,clock_timestamp()-INTERVAL '1 day'
           FROM accounts
         UNION ALL
         SELECT 'welcome',gen_random_uuid(),$1,DATE '1970-01-01',clock_timestamp()-INTERVAL '400 days'",
    )
    .bind(user)
    .execute(&mut *tx)
    .await
    .unwrap();
    // Three message-of-the-day deliveries: two past retention, one recent.
    for (date, days) in [("2000-01-01", 91), ("2000-01-02", 120), ("2000-01-03", 10)] {
        sqlx::query(
            "INSERT INTO admin_service_message_deliveries(kind,revision,user_id,delivery_date,delivered_at)
             VALUES('motd',gen_random_uuid(),$1,$2::date,clock_timestamp()-make_interval(days=>$3))",
        )
        .bind(user)
        .bind(date)
        .bind(days)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    sqlx::query("ANALYZE admin_service_message_deliveries")
        .execute(&mut *tx)
        .await
        .unwrap();

    // The cutoff a claim reads now; every welcome row is older than it.
    let cutoff: String = sqlx::query_scalar("SELECT (clock_timestamp()-INTERVAL '90 days')::text")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let plan: serde_json::Value = sqlx::query_scalar(
        "EXPLAIN (FORMAT JSON)
         SELECT delivery.kind FROM admin_service_message_deliveries delivery
          WHERE delivery.kind='motd'
            AND COALESCE(delivery.delivered_at,delivery.claim_expires_at)
                < $1::timestamptz
          ORDER BY COALESCE(delivery.delivered_at,delivery.claim_expires_at)
          LIMIT 1000",
    )
    .bind(&cutoff)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(
        plan.to_string()
            .contains("admin_service_message_deliveries_motd_retention_idx"),
        "{plan}"
    );

    let generation: i64 = sqlx::query_scalar("SELECT auth_generation FROM users WHERE id=$1")
        .bind(user)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let mut transaction = pool.begin().await.unwrap();
    let claimed = claim(&mut transaction, Some(user), Some(generation)).await;
    assert_eq!(
        claimed
            .iter()
            .map(|claimed| claimed.0.as_str())
            .collect::<Vec<_>>(),
        ["motd"]
    );
    // Statistics for this transaction alone: the claim touched only the rows
    // it leased, looked up or purged, not the welcome rows or the deliveries
    // still within retention.
    let (seq_scans, tuples_read): (i64, i64) = sqlx::query_as(
        "SELECT seq_scan,seq_tup_read+COALESCE(idx_tup_fetch,0)
           FROM pg_stat_xact_user_tables
          WHERE schemaname=current_schema() AND relname='admin_service_message_deliveries'",
    )
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(seq_scans, 0);
    assert!(tuples_read < 100, "the claim read {tuples_read} deliveries");
    transaction.commit().await.unwrap();

    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT delivery_date::text FROM admin_service_message_deliveries
          WHERE user_id=$1 AND kind='motd' AND delivery_date<DATE '2001-01-01'
          ORDER BY delivery_date",
    )
    .bind(user)
    .fetch_all(&mut *connection)
    .await
    .unwrap();
    assert_eq!(kept, ["2000-01-03"]);
    assert_eq!(deliveries(&mut connection, user).await, 3);
}
