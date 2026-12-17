//! Migration 0229 moves every runtime write and row lock on the cluster key
//! authority and node-instance tables behind six capability functions. Runtime
//! keeps only SELECT, so these tests call the routines directly with the
//! arguments a compromised runtime could choose, and pin the invariants the
//! routines now own: key generations change only by the prepare, activate and
//! retire rules, a peer allowlist cannot change another node's keys, a live
//! process lease is never taken over, every claim and release appends history,
//! the history stays append-only, and claims and reconciliation wait on the
//! same cluster key authority lock and row locks as before.

use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

const KEY_A: &str = "AAAAAAAAAAAAAAAA";
const KEY_B: &str = "BBBBBBBBBBBBBBBB";
const KEY_C: &str = "CCCCCCCCCCCCCCCC";
const SHA_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SHA_B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const SHA_C: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
const NODE: &str = "node-a";

fn domain() -> String {
    format!(
        "cluster-cap-{}.test",
        &Uuid::new_v4().simple().to_string()[..12]
    )
}

struct Generation<'a> {
    epoch: i64,
    current: (&'a str, &'a str),
    previous: Option<(&'a str, &'a str)>,
    staged: Option<(&'a str, &'a str)>,
}

async fn reconcile(
    pool: &PgPool,
    domain: &str,
    generation: &Generation<'_>,
    owns_node: bool,
    permit_retire: bool,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_cluster_key_deployment_reconcile($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(domain)
    .bind(NODE)
    .bind(generation.epoch)
    .bind(generation.current.0)
    .bind(generation.current.1)
    .bind(generation.previous.map(|pair| pair.0))
    .bind(generation.previous.map(|pair| pair.1))
    .bind(generation.staged.map(|pair| pair.0))
    .bind(generation.staged.map(|pair| pair.1))
    .bind(owns_node)
    .bind(permit_retire)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn authority(pool: &PgPool, domain: &str) -> (i64, String, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT epoch,current_key_id,previous_key_id,staged_next_key_id
           FROM cluster_key_deployments WHERE xmpp_domain=$1 AND node_id=$2",
    )
    .bind(domain)
    .bind(NODE)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn key_history(pool: &PgPool, domain: &str) -> Vec<(i64, String)> {
    sqlx::query_as(
        "SELECT epoch,operation FROM cluster_key_deployment_history
          WHERE xmpp_domain=$1 AND node_id=$2 ORDER BY sequence",
    )
    .bind(domain)
    .bind(NODE)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn instance_history(pool: &PgPool, domain: &str) -> Vec<(Uuid, i64, String)> {
    sqlx::query_as(
        "SELECT instance_uuid,instance_epoch,operation FROM cluster_node_instance_history
          WHERE xmpp_domain=$1 AND node_id=$2 ORDER BY sequence",
    )
    .bind(domain)
    .bind(NODE)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn claim(
    pool: &PgPool,
    domain: &str,
    instance: Uuid,
    key: &str,
    key_epoch: i64,
    lease_seconds: i64,
) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT instance_epoch FROM northstar_cluster_node_instance_claim($1,$2,$3,$4,$5,$6)",
    )
    .bind(domain)
    .bind(NODE)
    .bind(instance)
    .bind(key)
    .bind(key_epoch)
    .bind(lease_seconds)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn heartbeat(
    pool: &PgPool,
    domain: &str,
    instance: Uuid,
    instance_epoch: i64,
    key: &str,
    key_epoch: i64,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_cluster_node_instance_heartbeat($1,$2,$3,$4,$5,$6,90)")
        .bind(domain)
        .bind(NODE)
        .bind(instance)
        .bind(instance_epoch)
        .bind(key)
        .bind(key_epoch)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn release(
    pool: &PgPool,
    domain: &str,
    instance: Uuid,
    instance_epoch: i64,
    key: &str,
    key_epoch: i64,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_cluster_node_instance_release($1,$2,$3,$4,$5,$6)")
        .bind(domain)
        .bind(NODE)
        .bind(instance)
        .bind(instance_epoch)
        .bind(key)
        .bind(key_epoch)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn first() -> Generation<'static> {
    Generation {
        epoch: 1,
        current: (KEY_A, SHA_A),
        previous: None,
        staged: None,
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn key_generations_change_only_by_prepare_activate_and_retire() {
    let pool = crate::support::operation_mutation_pool().await;
    let domain = domain();

    // Invalid input returns NULL and writes nothing.
    let bad_key = Generation {
        current: ("short", SHA_A),
        ..first()
    };
    let same_as_current = Generation {
        previous: Some((KEY_A, SHA_B)),
        ..first()
    };
    let half_pair: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_cluster_key_deployment_reconcile($1,$2,1,$3,$4,$3,NULL,NULL,NULL,TRUE,TRUE)",
    )
    .bind(&domain)
    .bind(NODE)
    .bind(KEY_B)
    .bind(SHA_A)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(half_pair, None);
    assert_eq!(reconcile(&pool, &domain, &bad_key, true, true).await, None);
    assert_eq!(
        reconcile(&pool, &domain, &same_as_current, true, true).await,
        None
    );
    let zero_epoch = Generation {
        epoch: 0,
        ..first()
    };
    assert_eq!(
        reconcile(&pool, &domain, &zero_epoch, true, true).await,
        None
    );
    assert!(key_history(&pool, &domain).await.is_empty());

    // Bootstrap, then an unchanged restart writes nothing more.
    assert_eq!(
        reconcile(&pool, &domain, &first(), true, true).await,
        Some(true)
    );
    assert_eq!(
        reconcile(&pool, &domain, &first(), true, true).await,
        Some(true)
    );
    assert_eq!(
        key_history(&pool, &domain).await,
        vec![(1, "insert".into())]
    );

    // Different key material for the recorded epoch is refused, by owner and peer.
    let rogue = Generation {
        current: (KEY_C, SHA_C),
        ..first()
    };
    assert_eq!(
        reconcile(&pool, &domain, &rogue, true, true).await,
        Some(false)
    );
    assert_eq!(
        reconcile(&pool, &domain, &rogue, false, false).await,
        Some(false)
    );
    // An epoch may not skip ahead.
    let skipped = Generation {
        epoch: 3,
        current: (KEY_B, SHA_B),
        previous: Some((KEY_A, SHA_A)),
        staged: None,
    };
    assert_eq!(
        reconcile(&pool, &domain, &skipped, true, true).await,
        Some(false)
    );

    // Prepare: a peer allowlist may stage the next key.
    let prepared = Generation {
        staged: Some((KEY_B, SHA_B)),
        ..first()
    };
    assert_eq!(
        reconcile(&pool, &domain, &prepared, false, false).await,
        Some(true)
    );
    assert_eq!(
        authority(&pool, &domain).await,
        (1, KEY_A.into(), None, Some(KEY_B.into()))
    );

    // Activation consumes the staged key. A peer accepts the next generation
    // without writing it; only the owning node activates.
    let activated = Generation {
        epoch: 2,
        current: (KEY_B, SHA_B),
        previous: Some((KEY_A, SHA_A)),
        staged: None,
    };
    assert_eq!(
        reconcile(&pool, &domain, &activated, false, false).await,
        Some(true)
    );
    assert_eq!(authority(&pool, &domain).await.0, 1);
    let wrong_activation = Generation {
        epoch: 2,
        current: (KEY_C, SHA_C),
        previous: Some((KEY_A, SHA_A)),
        staged: None,
    };
    assert_eq!(
        reconcile(&pool, &domain, &wrong_activation, true, true).await,
        Some(false)
    );
    assert_eq!(
        reconcile(&pool, &domain, &activated, true, true).await,
        Some(true)
    );
    assert_eq!(
        authority(&pool, &domain).await,
        (2, KEY_B.into(), Some(KEY_A.into()), None)
    );

    // Retirement is deferred without permission, only accepted (never
    // written) by a peer, and refused until the current key owns a live
    // instance beyond the grace.
    let retired = Generation {
        epoch: 2,
        current: (KEY_B, SHA_B),
        previous: None,
        staged: None,
    };
    assert_eq!(
        reconcile(&pool, &domain, &retired, true, false).await,
        Some(true)
    );
    assert_eq!(
        reconcile(&pool, &domain, &retired, false, false).await,
        Some(true)
    );
    assert_eq!(
        reconcile(&pool, &domain, &retired, true, true).await,
        Some(false)
    );
    let instance = Uuid::new_v4();
    assert_eq!(claim(&pool, &domain, instance, KEY_B, 2, 90).await, Some(1));
    assert_eq!(
        reconcile(&pool, &domain, &retired, true, true).await,
        Some(false)
    );
    assert_eq!(
        authority(&pool, &domain).await,
        (2, KEY_B.into(), Some(KEY_A.into()), None)
    );
    assert_eq!(
        key_history(&pool, &domain).await,
        vec![
            (1, "insert".into()),
            (1, "update".into()),
            (2, "update".into())
        ]
    );

    // The key history is append-only for the runtime.
    for statement in [
        "UPDATE cluster_key_deployment_history SET epoch=epoch WHERE xmpp_domain=$1",
        "DELETE FROM cluster_key_deployment_history WHERE xmpp_domain=$1",
        "DELETE FROM cluster_key_deployments WHERE xmpp_domain=$1",
    ] {
        assert!(sqlx::query(statement)
            .bind(&domain)
            .execute(&pool)
            .await
            .is_err());
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn node_instance_leases_are_never_taken_over_while_live_and_always_leave_history() {
    let pool = crate::support::operation_mutation_pool().await;
    let domain = domain();
    let first_process = Uuid::new_v4();
    let second_process = Uuid::new_v4();

    // No key authority yet, or invalid input: no claim.
    assert_eq!(
        claim(&pool, &domain, first_process, KEY_A, 1, 90).await,
        None
    );
    assert_eq!(
        reconcile(&pool, &domain, &first(), true, true).await,
        Some(true)
    );
    assert_eq!(
        claim(&pool, &domain, first_process, KEY_A, 1, 89).await,
        None
    );
    assert_eq!(
        claim(&pool, &domain, first_process, KEY_A, 1, 3601).await,
        None
    );
    assert_eq!(claim(&pool, &domain, Uuid::nil(), KEY_A, 1, 90).await, None);
    // Only the active current key may claim.
    assert_eq!(
        claim(&pool, &domain, first_process, KEY_B, 1, 90).await,
        None
    );
    assert_eq!(
        claim(&pool, &domain, first_process, KEY_A, 2, 90).await,
        None
    );
    assert!(instance_history(&pool, &domain).await.is_empty());

    // First claim, then a restart of the same process keeps its epoch.
    assert_eq!(
        claim(&pool, &domain, first_process, KEY_A, 1, 90).await,
        Some(1)
    );
    assert_eq!(
        claim(&pool, &domain, first_process, KEY_A, 1, 90).await,
        Some(1)
    );
    // A different process cannot take over the live lease.
    assert_eq!(
        claim(&pool, &domain, second_process, KEY_A, 1, 90).await,
        None
    );

    // Heartbeat and the fences accept only the exact live process.
    assert_eq!(
        heartbeat(&pool, &domain, first_process, 1, KEY_A, 1).await,
        Some(true)
    );
    assert_eq!(
        heartbeat(&pool, &domain, first_process, 2, KEY_A, 1).await,
        Some(false)
    );
    assert_eq!(
        heartbeat(&pool, &domain, second_process, 1, KEY_A, 1).await,
        Some(false)
    );
    let bad_lease: Option<bool> =
        sqlx::query_scalar("SELECT northstar_cluster_node_instance_heartbeat($1,$2,$3,1,$4,1,30)")
            .bind(&domain)
            .bind(NODE)
            .bind(first_process)
            .bind(KEY_A)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(bad_lease, None);
    for exclusive in [false, true] {
        let mut tx = pool.begin().await.unwrap();
        let key: Option<bool> =
            sqlx::query_scalar("SELECT northstar_cluster_key_authority_lock($1,$2,1,$3,$4,$5)")
                .bind(&domain)
                .bind(NODE)
                .bind(KEY_A)
                .bind(SHA_A)
                .bind(exclusive)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        let live: Option<bool> =
            sqlx::query_scalar("SELECT northstar_cluster_node_instance_lock($1,$2,$3,1,$4,1,$5)")
                .bind(&domain)
                .bind(NODE)
                .bind(first_process)
                .bind(KEY_A)
                .bind(exclusive)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        let stale: Option<bool> =
            sqlx::query_scalar("SELECT northstar_cluster_node_instance_lock($1,$2,$3,1,$4,1,$5)")
                .bind(&domain)
                .bind(NODE)
                .bind(second_process)
                .bind(KEY_A)
                .bind(exclusive)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!((key, live, stale), (Some(true), Some(true), Some(false)));
    }

    // A clean release expires the lease, records it, and lets the next
    // process claim with the next instance epoch.
    assert_eq!(
        release(&pool, &domain, second_process, 1, KEY_A, 1).await,
        Some(false)
    );
    assert_eq!(
        release(&pool, &domain, first_process, 1, KEY_A, 1).await,
        Some(true)
    );
    assert_eq!(
        heartbeat(&pool, &domain, first_process, 1, KEY_A, 1).await,
        Some(false)
    );
    assert_eq!(
        claim(&pool, &domain, second_process, KEY_A, 1, 90).await,
        Some(2)
    );
    assert_eq!(
        instance_history(&pool, &domain).await,
        vec![
            (first_process, 1, "claim".into()),
            (first_process, 1, "claim".into()),
            (first_process, 1, "release".into()),
            (second_process, 2, "claim".into()),
        ]
    );

    // The instance history is append-only for the runtime.
    for statement in [
        "UPDATE cluster_node_instance_history SET lease_until=lease_until WHERE xmpp_domain=$1",
        "DELETE FROM cluster_node_instance_history WHERE xmpp_domain=$1",
    ] {
        assert!(sqlx::query(statement)
            .bind(&domain)
            .execute(&pool)
            .await
            .is_err());
    }
}

async fn waiting_on_cluster_key_authority_lock(pool: &PgPool) -> bool {
    for _ in 0..100 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks
                            WHERE locktype='advisory' AND NOT granted
                              AND classid=1103866388 AND objid=461218914
                              AND objsubid=1)",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn claims_and_rotation_wait_on_the_cluster_key_authority_lock_and_fences() {
    let pool = crate::support::operation_mutation_pool().await;
    let domain = domain();
    assert_eq!(
        reconcile(&pool, &domain, &first(), true, true).await,
        Some(true)
    );

    // A claim waits on the advisory lock that direct commits take shared.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(4741070036074865762)")
        .execute(&mut *holder)
        .await
        .unwrap();
    let claim_pool = pool.clone();
    let claim_domain = domain.clone();
    let process = Uuid::new_v4();
    let claimer =
        tokio::spawn(async move { claim(&claim_pool, &claim_domain, process, KEY_A, 1, 90).await });
    assert!(
        waiting_on_cluster_key_authority_lock(&pool).await,
        "the claim did not wait on the cluster key authority lock"
    );
    assert!(!claimer.is_finished());
    assert!(instance_history(&pool, &domain).await.is_empty());
    holder.commit().await.unwrap();
    assert_eq!(claimer.await.unwrap(), Some(1));

    // Concurrent claims by two processes have exactly one winner.
    assert_eq!(
        release(&pool, &domain, process, 1, KEY_A, 1).await,
        Some(true)
    );
    let racers = (0..2)
        .map(|_| {
            let racer_pool = pool.clone();
            let racer_domain = domain.clone();
            tokio::spawn(async move {
                claim(&racer_pool, &racer_domain, Uuid::new_v4(), KEY_A, 1, 90).await
            })
        })
        .collect::<Vec<_>>();
    let mut winners = Vec::new();
    for racer in racers {
        winners.extend(racer.await.unwrap());
    }
    assert_eq!(winners, vec![2]);

    // A direct commit's shared key fence holds back a key rotation until it
    // commits, as the runtime's FOR SHARE did.
    let mut fence = pool.begin().await.unwrap();
    let fenced: Option<bool> =
        sqlx::query_scalar("SELECT northstar_cluster_key_authority_lock($1,$2,1,$3,$4,FALSE)")
            .bind(&domain)
            .bind(NODE)
            .bind(KEY_A)
            .bind(SHA_A)
            .fetch_one(&mut *fence)
            .await
            .unwrap();
    assert_eq!(fenced, Some(true));
    let rotate_pool = pool.clone();
    let rotate_domain = domain.clone();
    let rotation = tokio::spawn(async move {
        let prepared = Generation {
            staged: Some((KEY_B, SHA_B)),
            ..first()
        };
        reconcile(&rotate_pool, &rotate_domain, &prepared, true, true).await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !rotation.is_finished(),
        "rotation ignored the direct-commit fence"
    );
    assert_eq!(authority(&pool, &domain).await.3, None);
    fence.commit().await.unwrap();
    assert_eq!(rotation.await.unwrap(), Some(true));
    assert_eq!(authority(&pool, &domain).await.3, Some(KEY_B.into()));
}
