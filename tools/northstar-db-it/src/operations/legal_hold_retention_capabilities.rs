//! Migration 0209 moves every runtime write and row lock on
//! `user_retention_policies`, `legal_holds` and the six legal hold target
//! tables behind capability functions. Runtime keeps only SELECT on the
//! tables, so these tests call the routines directly with the arguments a
//! compromised runtime could choose, and pin the invariants the routines now
//! own: who may change a policy, that a hold and all of its targets are
//! written together, and that the routines wait on the same locks the
//! runtime statements took.

use sqlx::{PgConnection, Row};
use uuid::Uuid;

const NO_CEILING: [i64; 3] = [0, 0, 0];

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
    // Migration 0236: the REST capabilities also need one of the account's
    // own live API sessions; every fixture account gets one.
    crate::support::issue_fixture_session(&mut *connection, id).await;
    id
}

async fn archived(connection: &mut PgConnection, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO message_archive(id,owner_id,peer_jid,peer_full_jid,stanza,encrypted)
         VALUES($1,$2,'peer@local.test','peer@local.test/device','<message/>',FALSE)",
    )
    .bind(id)
    .bind(owner)
    .execute(&mut *connection)
    .await
    .unwrap();
    id
}

/// The outcome and the policy it replaced, or None for rejected input.
async fn apply(
    connection: &mut PgConnection,
    actor: Uuid,
    user: Uuid,
    requested: [Option<i32>; 3],
    limits: [i64; 3],
) -> Option<(String, [Option<i32>; 3])> {
    sqlx::query(
        "SELECT outcome,previous_personal_mam_days,previous_offline_message_days,
                previous_moderation_evidence_days
           FROM northstar_user_retention_policy_apply($1,$2,$3,$4,$5,$6,$7,$8,
                                                      repeat(replace($1::text,'-',''),2))",
    )
    .bind(actor)
    .bind(user)
    .bind(requested[0])
    .bind(requested[1])
    .bind(requested[2])
    .bind(limits[0])
    .bind(limits[1])
    .bind(limits[2])
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
    .map(|row| {
        (
            row.get("outcome"),
            [
                row.get("previous_personal_mam_days"),
                row.get("previous_offline_message_days"),
                row.get("previous_moderation_evidence_days"),
            ],
        )
    })
}

async fn policy(connection: &mut PgConnection, user: Uuid) -> Option<([Option<i32>; 3], Uuid)> {
    sqlx::query(
        "SELECT personal_mam_days,offline_message_days,moderation_evidence_days,updated_by
           FROM user_retention_policies WHERE user_id=$1",
    )
    .bind(user)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
    .map(|row| {
        (
            [
                row.get("personal_mam_days"),
                row.get("offline_message_days"),
                row.get("moderation_evidence_days"),
            ],
            row.get("updated_by"),
        )
    })
}

async fn create_hold(
    connection: &mut PgConnection,
    actor: Uuid,
    hold: Uuid,
    title: &str,
    request: Uuid,
    targets: &[(&str, Uuid)],
) -> Result<Option<String>, sqlx::Error> {
    let (kinds, ids): (Vec<&str>, Vec<Uuid>) = targets.iter().copied().unzip();
    sqlx::query_scalar(
        "SELECT northstar_legal_hold_create($1,$2,$3,'ref-1','reason',$4,$5,$6,
         repeat(replace($1::text,'-',''),2))",
    )
    .bind(actor)
    .bind(hold)
    .bind(title)
    .bind(request)
    .bind(&kinds)
    .bind(&ids)
    .fetch_one(&mut *connection)
    .await
}

async fn hold_exists(connection: &mut PgConnection, hold: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM legal_holds WHERE id=$1)")
        .bind(hold)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn target_count(connection: &mut PgConnection, hold: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM legal_hold_personal_archives WHERE hold_id=$1)
              + (SELECT count(*) FROM legal_hold_muc_archives WHERE hold_id=$1)
              + (SELECT count(*) FROM legal_hold_offline_messages WHERE hold_id=$1)
              + (SELECT count(*) FROM legal_hold_report_evidence WHERE hold_id=$1)
              + (SELECT count(*) FROM legal_hold_scopes WHERE hold_id=$1)",
    )
    .bind(hold)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

fn lock_timeout(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .as_deref()
        == Some("55P03")
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn user_retention_policy_is_owner_or_admin_and_an_owner_never_extends_it() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let admin = account(tx, "retention-admin", true, false).await;
    let owner = account(tx, "retention-owner", false, false).await;
    let other = account(tx, "retention-other", false, false).await;
    let limits = [365, 30, 365];

    // Invalid input and limits are rejected without a row.
    for (requested, limits) in [
        ([Some(30), None, None], [-1, 0, 0]),
        ([Some(30), None, None], [36_501, 0, 0]),
    ] {
        assert_eq!(apply(tx, owner, owner, requested, limits).await, None);
    }
    // The floors and the operator ceiling hold for every caller.
    for requested in [
        [Some(0), None, None],
        [None, Some(31), None],
        [None, None, Some(29)],
        [Some(366), None, None],
    ] {
        assert_eq!(
            apply(tx, admin, owner, requested, limits).await,
            Some(("forbidden".into(), [None, None, None]))
        );
    }
    assert_eq!(policy(tx, owner).await, None);

    // The owner shortens its own cutoffs.
    assert_eq!(
        apply(tx, owner, owner, [Some(90), Some(14), Some(180)], limits).await,
        Some(("applied".into(), [None, None, None]))
    );
    assert_eq!(
        policy(tx, owner).await,
        Some(([Some(90), Some(14), Some(180)], owner))
    );
    // It never moves one later, and another account never touches it.
    assert_eq!(
        apply(tx, owner, owner, [Some(91), Some(14), Some(180)], limits).await,
        Some(("forbidden".into(), [Some(90), Some(14), Some(180)]))
    );
    assert_eq!(
        apply(tx, owner, owner, [None, Some(14), Some(180)], limits).await,
        Some(("forbidden".into(), [Some(90), Some(14), Some(180)]))
    );
    assert_eq!(
        apply(tx, other, owner, [Some(30), Some(14), Some(180)], limits).await,
        Some(("forbidden".into(), [None, None, None]))
    );
    assert_eq!(
        policy(tx, owner).await,
        Some(([Some(90), Some(14), Some(180)], owner))
    );
    // An unknown actor is refused; an unknown subject is missing.
    assert_eq!(
        apply(tx, Uuid::new_v4(), owner, [Some(30), None, None], limits).await,
        Some(("forbidden".into(), [None, None, None]))
    );
    assert_eq!(
        apply(tx, admin, Uuid::new_v4(), [Some(30), None, None], limits).await,
        Some(("missing".into(), [None, None, None]))
    );

    // An administrator lengthens or clears the policy.
    assert_eq!(
        apply(tx, admin, owner, [Some(365), Some(30), None], limits).await,
        Some(("applied".into(), [Some(90), Some(14), Some(180)]))
    );
    assert_eq!(
        policy(tx, owner).await,
        Some(([Some(365), Some(30), None], admin))
    );
    assert_eq!(
        apply(tx, admin, owner, [None, None, None], NO_CEILING).await,
        Some(("applied".into(), [Some(365), Some(30), None]))
    );
    assert_eq!(policy(tx, owner).await, None);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn legal_hold_create_is_admin_only_and_writes_every_target_or_none() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let admin = account(tx, "hold-admin", true, false).await;
    let disabled_admin = account(tx, "hold-disabled", true, true).await;
    let member = account(tx, "hold-member", false, false).await;
    let record = archived(tx, member).await;

    // Malformed input is rejected before any lock or row.
    let malformed: [(&str, Vec<(&str, Uuid)>); 5] = [
        (" ", vec![("personal_archive", record)]),
        (&"x".repeat(257), vec![("personal_archive", record)]),
        ("title", vec![]),
        (
            "title",
            vec![("personal_archive", record), ("personal_archive", record)],
        ),
        ("title", vec![("personal_archive_record", record)]),
    ];
    for (title, targets) in malformed {
        let hold = Uuid::new_v4();
        assert_eq!(
            create_hold(tx, admin, hold, title, Uuid::new_v4(), &targets)
                .await
                .unwrap(),
            None
        );
        assert!(!hold_exists(tx, hold).await);
    }
    let mismatched: Option<String> = sqlx::query_scalar(
        "SELECT northstar_legal_hold_create($1,$2,'t','r','r',$3,
                ARRAY['personal_archive','personal_archive_owner'],ARRAY[$4]::uuid[],
                repeat(replace($1::text,'-',''),2))",
    )
    .bind(admin)
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(record)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(mismatched, None);

    // Only an enabled administrator creates a hold.
    for actor in [member, disabled_admin, Uuid::new_v4()] {
        let hold = Uuid::new_v4();
        assert_eq!(
            create_hold(
                tx,
                actor,
                hold,
                "title",
                Uuid::new_v4(),
                &[("personal_archive", record)]
            )
            .await
            .unwrap()
            .as_deref(),
            Some("forbidden")
        );
        assert!(!hold_exists(tx, hold).await);
    }

    // A missing target leaves neither the hold nor the earlier targets.
    let hold = Uuid::new_v4();
    let request = Uuid::new_v4();
    assert_eq!(
        create_hold(
            tx,
            admin,
            hold,
            "title",
            request,
            &[
                ("personal_archive", record),
                ("personal_archive_owner", member),
                ("muc_archive_room", Uuid::new_v4())
            ],
        )
        .await
        .unwrap()
        .as_deref(),
        Some("not_found")
    );
    assert!(!hold_exists(tx, hold).await);
    assert_eq!(target_count(tx, hold).await, 0);

    // The same request id is free again and creates the whole hold once.
    assert_eq!(
        create_hold(
            tx,
            admin,
            hold,
            " title ",
            request,
            &[
                ("personal_archive", record),
                ("personal_archive_owner", member),
                ("offline_message_recipient", member)
            ],
        )
        .await
        .unwrap()
        .as_deref(),
        Some("created")
    );
    let (title, created_by): (String, Uuid) =
        sqlx::query_as("SELECT title,created_by FROM legal_holds WHERE id=$1")
            .bind(hold)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!((title.as_str(), created_by), ("title", admin));
    assert_eq!(target_count(tx, hold).await, 3);
    let second = Uuid::new_v4();
    assert_eq!(
        create_hold(
            tx,
            admin,
            second,
            "title",
            request,
            &[("personal_archive", record)]
        )
        .await
        .unwrap()
        .as_deref(),
        Some("conflict")
    );
    assert!(!hold_exists(tx, second).await);
    transaction.rollback().await.unwrap();
}

/// The policy row is locked FOR UPDATE (or its insertion is pending), so a
/// second change of the same account waits for the first instead of
/// comparing against a cutoff that is about to change.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn user_retention_policy_apply_waits_for_a_concurrent_change_of_the_same_account() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let owner = account(&mut setup, "retention-race", false, false).await;
    drop(setup);
    for existing in [false, true] {
        let mut first = pool.begin().await.unwrap();
        assert_eq!(
            apply(&mut first, owner, owner, [Some(60), None, None], NO_CEILING)
                .await
                .map(|(outcome, _)| outcome)
                .as_deref(),
            Some("applied")
        );
        let mut second = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '300ms'")
            .execute(&mut *second)
            .await
            .unwrap();
        let error = sqlx::query(
            "SELECT outcome FROM northstar_user_retention_policy_apply($1,$1,30,NULL,NULL,0,0,0,
             repeat(replace($1::text,'-',''),2))",
        )
        .bind(owner)
        .fetch_optional(&mut *second)
        .await
        .expect_err("a concurrent change of the same account must wait for its lock");
        assert!(lock_timeout(&error), "{existing}: {error}");
        second.rollback().await.unwrap();
        if existing {
            first.rollback().await.unwrap();
        } else {
            first.commit().await.unwrap();
        }
    }
    let mut cleanup = pool.acquire().await.unwrap();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(owner)
        .execute(&mut *cleanup)
        .await
        .unwrap();
}

/// An exact target is locked FOR UPDATE and a scope takes the SHARE barrier
/// on its data table, so creating a hold waits for an uncommitted change of
/// that row or table instead of recording a row that is about to go.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn legal_hold_create_waits_for_a_locked_target_and_the_scope_barrier() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let admin = account(&mut setup, "hold-lock-admin", true, false).await;
    let member = account(&mut setup, "hold-lock-member", false, false).await;
    let record = archived(&mut setup, member).await;
    drop(setup);
    for (holder, target) in [
        (
            "SELECT 1 FROM message_archive WHERE id=$1 FOR UPDATE",
            ("personal_archive", record),
        ),
        (
            "UPDATE message_archive SET stanza=stanza WHERE id=$1",
            ("personal_archive_owner", member),
        ),
    ] {
        let mut first = pool.begin().await.unwrap();
        sqlx::query(holder)
            .bind(record)
            .execute(&mut *first)
            .await
            .unwrap();
        let mut second = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '300ms'")
            .execute(&mut *second)
            .await
            .unwrap();
        let error = create_hold(
            &mut second,
            admin,
            Uuid::new_v4(),
            "title",
            Uuid::new_v4(),
            &[target],
        )
        .await
        .expect_err("creating a hold must wait for the locked target or table");
        assert!(lock_timeout(&error), "{}: {error}", target.0);
        second.rollback().await.unwrap();
        first.rollback().await.unwrap();
    }
}

/// Two holds created with one request id have exactly one winner: the second
/// waits on the first's uncommitted row and then reports the conflict.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn legal_hold_create_with_one_request_id_has_one_winner() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let admin = account(&mut setup, "hold-winner-admin", true, false).await;
    let member = account(&mut setup, "hold-winner-member", false, false).await;
    drop(setup);
    let request = Uuid::new_v4();
    let (winner, loser) = (Uuid::new_v4(), Uuid::new_v4());
    let mut first = pool.begin().await.unwrap();
    assert_eq!(
        create_hold(
            &mut first,
            admin,
            winner,
            "title",
            request,
            &[("personal_archive_owner", member)]
        )
        .await
        .unwrap()
        .as_deref(),
        Some("created")
    );
    let second_pool = pool.clone();
    let second = tokio::spawn(async move {
        let mut second = second_pool.begin().await.unwrap();
        let outcome = create_hold(
            &mut second,
            admin,
            loser,
            "title",
            request,
            &[("personal_archive_owner", member)],
        )
        .await
        .unwrap();
        second.commit().await.unwrap();
        outcome
    });
    // Let the second call reach the unique index before the first commits.
    let mut probe = pool.acquire().await.unwrap();
    let mut waited = false;
    for _ in 0..100 {
        waited = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks
                            WHERE locktype='transactionid' AND NOT granted)",
        )
        .fetch_one(&mut *probe)
        .await
        .unwrap();
        if waited {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(waited, "the second create never waited for the first");
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap().as_deref(), Some("conflict"));
    assert!(hold_exists(&mut probe, winner).await);
    assert!(!hold_exists(&mut probe, loser).await);
    assert_eq!(target_count(&mut probe, winner).await, 1);
}
