//! C9-04: a deletion commits its remote subscription cancellations to the
//! durable S2S outbox, on the self-service and the administrator path alike,
//! and an administrator batch returns its local fanout for delivery.

use super::*;
use northstar_operations_postgres::admin_commands::{
    begin_admin_command_execution, create_admin_command_session, AdminAccountMutationAction,
    AdminAccountMutationTarget, AdminBatchAccountWriteOutcome, AdminCommandExecutionState,
    AdminCommandFence,
};
use northstar_roster_postgres::RosterTransactionEffects;
use northstar_workflows::roster::WorkflowRosterEffects;
use sha2::Digest;
use sqlx::PgPool;

async fn database() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    pool
}

async fn add_roster_item(pool: &PgPool, owner: Uuid, contact: &str, subscription: &str) {
    sqlx::query("INSERT INTO roster_items(owner_id,contact_jid,subscription) VALUES($1,$2,$3)")
        .bind(owner)
        .bind(contact)
        .bind(subscription)
        .execute(pool)
        .await
        .unwrap();
}

/// `(target domain, stanza, bounce address)` of every outbox row sent from
/// `account`, sorted.
async fn cancellations(pool: &PgPool, account: &str) -> Vec<(String, String, Option<String>)> {
    let mut rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT target_domain,stanza,bounce_to FROM s2s_outbox
          WHERE stanza LIKE '%from=''' || $1 || '''%'",
    )
    .bind(account)
    .fetch_all(pool)
    .await
    .unwrap();
    rows.sort();
    rows
}

async fn outbox_rows_for(pool: &PgPool, domain: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM s2s_outbox WHERE target_domain=$1")
        .bind(domain)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn cancellation(
    domain: &str,
    account: &str,
    contact: &str,
    kind: &str,
) -> (String, String, Option<String>) {
    (
        domain.to_owned(),
        format!("<presence xmlns='jabber:client' from='{account}' to='{contact}' type='{kind}'/>"),
        None,
    )
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_deletion_commits_its_remote_cancellations_with_the_account_removal() {
    let pool = database().await;
    let suffix = &Uuid::new_v4().simple().to_string()[..12];
    let remote = format!("r-{suffix}.example");
    let other = format!("o-{suffix}.example");
    let capped = format!("c-{suffix}.example");
    let username = format!("delete-fed-{suffix}");
    let user = northstar_auth_postgres::users::create_user(
        &pool,
        &username,
        "federation-passphrase",
        false,
        true,
        4096,
        false,
    )
    .await
    .unwrap();
    let account = format!("{username}@example.test");
    let bob = format!("bob@{remote}");
    let carol = format!("carol@{other}");
    let eve = format!("eve@{capped}");
    for (contact, subscription) in [
        (bob.as_str(), "both"),
        (remote.as_str(), "to"),
        (carol.as_str(), "from"),
        (eve.as_str(), "both"),
        ("room@conference.example.test", "both"),
        ("peer@example.test", "both"),
    ] {
        add_roster_item(&pool, user.id, contact, subscription).await;
    }
    add_roster_item(&pool, user.id, &format!("dave@{other}"), "none").await;

    // The capped peer already holds its whole per-domain allowance.
    let policy = S2sOutboxPolicy::new(300, 1_000_000, 1 << 40, 4);
    let mut filler = pool.begin().await.unwrap();
    for _ in 0..4 {
        WorkflowRosterEffects
            .enqueue_federated_stanza(
                &mut filler,
                &capped,
                &format!("<presence xmlns='jabber:client' from='filler@example.test' to='{eve}' type='probe'/>"),
                None,
                policy,
            )
            .await
            .unwrap();
    }
    filler.commit().await.unwrap();
    let (federation, mut woken) = deletion_federation(policy);

    assert!(
        northstar_workflows::account_lifecycle::begin_account_deletion_quiesce(&pool, user.id)
            .await
            .unwrap()
    );
    let lost = claimed(
        claim_account_deletion_job(&pool, user.id, 60)
            .await
            .unwrap(),
    );
    assert!(release_account_deletion_job(&pool, &lost, "lost")
        .await
        .unwrap());

    // A finalizer without the lease rolls the cancellations back with the
    // deletion and does not wake the outbox.
    assert!(matches!(
        delete_leased_federated(&pool, &lost, &federation).await,
        LeasedDeletion::LeaseLost
    ));
    assert!(cancellations(&pool, &account).await.is_empty());
    assert!(woken.try_recv().is_err());

    let job = claimed(
        claim_account_deletion_job(&pool, user.id, 60)
            .await
            .unwrap(),
    );
    let LeasedDeletion::Deleted(removed) = delete_leased_federated(&pool, &job, &federation).await
    else {
        panic!("the current lease deletes the account");
    };
    assert!(!user_exists(&pool, user.id).await);
    // Hosted and local contacts are not federated, a full peer drops its
    // cancellations without holding the deletion back, and each subscription
    // direction owes its own cancellation.
    assert_eq!(removed.federated_cancellations, 4);
    let mut expected = vec![
        cancellation(&remote, &account, &bob, "unsubscribe"),
        cancellation(&remote, &account, &bob, "unsubscribed"),
        cancellation(&remote, &account, &remote, "unsubscribe"),
        cancellation(&other, &account, &carol, "unsubscribed"),
    ];
    expected.sort();
    assert_eq!(cancellations(&pool, &account).await, expected);
    assert_eq!(outbox_rows_for(&pool, &capped).await, 4);
    assert!(woken.try_recv().is_ok());
}

async fn insert_user(pool: &PgPool, id: Uuid, username: &str, admin: bool) {
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin) VALUES($1,$2,'test-only',$3)",
    )
    .bind(id)
    .bind(username)
    .bind(admin)
    .execute(pool)
    .await
    .unwrap();
}

async fn delete_users(pool: &PgPool, ids: &[Uuid]) {
    // Later suites in the schema configure account capacity from an empty
    // ledger; do not leave accounts behind.
    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind(ids)
        .execute(pool)
        .await
        .unwrap();
}

/// Delete `targets` through the XEP-0133 batch as administrator `actor`.
async fn administrator_delete(
    pool: &PgPool,
    (actor_id, actor_name): (Uuid, &str),
    targets: &[(Uuid, &str)],
    federation: &AccountDeletionFederation,
) -> northstar_workflows::admin_accounts::AdminAccountBatch {
    let node = "http://jabber.org/protocol/admin#delete-user";
    let owner = format!("{actor_name}@example.test/console");
    let bearer = create_admin_command_session(
        pool,
        actor_id,
        &owner,
        "example.test",
        0,
        node,
        "form",
        &crate::support::stream_credential(pool, actor_id, &owner, 0).await,
    )
    .await
    .unwrap()
    .expect("test command session must be created");
    let digest = sha2::Sha256::digest(Uuid::new_v4().as_bytes()).to_vec();
    let AdminCommandExecutionState::Started(claim) =
        begin_admin_command_execution(pool, bearer.as_str(), actor_id, &owner, 0, node, &digest)
            .await
            .unwrap()
    else {
        panic!("the delete command execution starts");
    };
    let targets = targets
        .iter()
        .map(|(id, username)| AdminAccountMutationTarget {
            id: *id,
            username: (*username).to_owned(),
            exact_full_jid: None,
        })
        .collect::<Vec<_>>();
    northstar_workflows::admin_accounts::mutate_admin_accounts_federated(
        &WorkflowRosterEffects,
        pool,
        federation,
        AdminCommandFence {
            claim_token: claim.token.as_str(),
            actor_id,
            actor_username: actor_name,
            actor_generation: 0,
            node,
            target_digest: &digest,
            result_payload: "<done/>",
        },
        &targets,
        AdminAccountMutationAction::Delete,
        "example.test",
    )
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn an_administrator_deletion_federates_the_same_cancellations() {
    let pool = database().await;
    let suffix = &Uuid::new_v4().simple().to_string()[..12];
    let remote = format!("r-{suffix}.example");
    let actor_id = Uuid::new_v4();
    let target_id = Uuid::new_v4();
    let actor_name = format!("fed-admin-{suffix}");
    let username = format!("fed-target-{suffix}");
    insert_user(&pool, actor_id, &actor_name, true).await;
    insert_user(&pool, target_id, &username, false).await;
    let account = format!("{username}@example.test");
    let bob = format!("bob@{remote}");
    add_roster_item(&pool, target_id, &bob, "to").await;
    add_roster_item(&pool, target_id, "room@conference.example.test", "both").await;

    let (federation, mut woken) = deletion_federation(outbox_policy());
    let batch = administrator_delete(
        &pool,
        (actor_id, &actor_name),
        &[(target_id, &username)],
        &federation,
    )
    .await;
    assert!(matches!(
        batch.outcome,
        AdminBatchAccountWriteOutcome::Applied(_)
    ));
    assert!(batch.deleted.is_empty());
    assert!(!user_exists(&pool, target_id).await);
    assert_eq!(
        cancellations(&pool, &account).await,
        [cancellation(&remote, &account, &bob, "unsubscribe")]
    );
    assert!(woken.try_recv().is_ok());
    delete_users(&pool, &[actor_id]).await;
}

/// C9-04: an administrator batch returns each deletion's local fanout for
/// delivery after commit, owed only to the contacts that survive the batch.
#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn an_administrator_batch_owes_its_fanout_only_to_surviving_contacts() {
    let pool = database().await;
    let suffix = &Uuid::new_v4().simple().to_string()[..12];
    let [actor_id, target_id, codeleted_id, peer_id] = [(); 4].map(|_| Uuid::new_v4());
    let actor_name = format!("fan-admin-{suffix}");
    let target = format!("fan-target-{suffix}");
    let codeleted = format!("fan-codeleted-{suffix}");
    let peer = format!("fan-peer-{suffix}");
    insert_user(&pool, actor_id, &actor_name, true).await;
    for (id, username) in [
        (target_id, &target),
        (codeleted_id, &codeleted),
        (peer_id, &peer),
    ] {
        insert_user(&pool, id, username, false).await;
    }
    sqlx::query("UPDATE users SET auth_generation=7 WHERE id=$1")
        .bind(peer_id)
        .execute(&pool)
        .await
        .unwrap();
    for (owner, contact) in [
        (target_id, &peer),
        (peer_id, &target),
        (target_id, &codeleted),
        (codeleted_id, &target),
    ] {
        add_roster_item(&pool, owner, &format!("{contact}@example.test"), "both").await;
    }

    let (federation, _woken) = deletion_federation(outbox_policy());
    let batch = administrator_delete(
        &pool,
        (actor_id, &actor_name),
        &[(target_id, &target), (codeleted_id, &codeleted)],
        &federation,
    )
    .await;
    assert!(matches!(
        batch.outcome,
        AdminBatchAccountWriteOutcome::Applied(_)
    ));
    assert!(!user_exists(&pool, target_id).await && !user_exists(&pool, codeleted_id).await);
    // The co-deleted account is owed nothing, and its own fanout named only
    // the target.
    let [fanout] = batch.deleted.as_slice() else {
        panic!(
            "only the target's fanout survives the batch: {:?}",
            batch.deleted
        );
    };
    assert_eq!(fanout.account.id, target_id);
    let [owed] = fanout.contacts.as_slice() else {
        panic!("only the surviving peer is owed the target's fanout");
    };
    assert_eq!(
        (owed.contact.id, owed.contact.auth_generation),
        (peer_id, 7)
    );
    assert_eq!(
        owed.cancellations,
        [
            northstar_roster_core::SubscriptionCancellation::Unsubscribe,
            northstar_roster_core::SubscriptionCancellation::Unsubscribed,
        ]
    );
    let change = owed.roster_change.as_ref().expect("reverse roster change");
    assert_eq!(change.subscription.as_deref(), Some("none"));
    assert_eq!(change.owner_authority, Some((peer_id, 7)));
    delete_users(&pool, &[actor_id, peer_id]).await;
}
