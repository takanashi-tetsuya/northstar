//! Permanent account removal with its roster and presence projection.

use super::*;
use northstar_roster_core::{
    DeletedAccountContact, DeletedAccountFanout, LocalRosterContact, PresenceAccount,
    SubscriptionCancellation,
};

pub type RemovedRosterItem = (String, Option<String>, String, Option<String>);

#[derive(Debug)]
pub struct RemovedAccount {
    pub roster: Vec<RemovedRosterItem>,
    /// What the deletion owes its local contacts: their exact incarnations,
    /// cancellations and committed reverse-roster changes.
    pub fanout: DeletedAccountFanout,
    /// Subscription cancellations committed to the durable S2S outbox.
    pub federated_cancellations: usize,
}

/// The final transaction of a leased XEP-0077 deletion.
#[derive(Debug)]
pub enum LeasedDeletion {
    Deleted(RemovedAccount),
    /// The account row is gone; another finalizer deleted it.
    Missing,
    /// The finalizer's lease on the deletion request expired or passed to
    /// another finalizer; the transaction rolled back without deleting.
    LeaseLost,
    /// Upload storage capacity was held by another transaction, reported by
    /// its NOWAIT lock as 55P03 before any account row was locked; the
    /// transaction rolled back without deleting (C9-18).
    CapacityBusy,
}

pub struct AdminDeletionFence<'a> {
    pub actor_id: Uuid,
    pub actor_username: &'a str,
    pub actor_generation: i64,
    pub claim_token: &'a str,
    pub node: &'a str,
    pub target_digest: &'a [u8],
    pub complete_command: bool,
    pub result_payload: &'a str,
}

/// Atomically snapshot every presence relationship and permanently remove an
/// account. All involved local user rows are locked in UUID order, while
/// serializable isolation prevents a concurrent roster/FK insertion from
/// slipping in after the XEP-0077 cancellation snapshot. Account-owned state
/// cascades; room ownership and audit actors deliberately become NULL.
#[cfg(any(test, feature = "test-support"))]
pub async fn delete_user_with_roster<E: RosterTransactionEffects>(
    effects: &E,
    pool: &PgPool,
    user_id: Uuid,
    domain: &str,
) -> Result<Option<RemovedAccount>> {
    Ok(
        match delete_user_with_roster_outcome(effects, pool, user_id, domain).await? {
            LeasedDeletion::Deleted(removed) => Some(removed),
            LeasedDeletion::Missing | LeasedDeletion::LeaseLost => None,
            LeasedDeletion::CapacityBusy => {
                anyhow::bail!("upload storage capacity busy; retry account deletion")
            }
        },
    )
}

/// [`delete_user_with_roster`] with the typed outcome of its transaction.
#[cfg(any(test, feature = "test-support"))]
pub async fn delete_user_with_roster_outcome<E: RosterTransactionEffects>(
    effects: &E,
    pool: &PgPool,
    user_id: Uuid,
    domain: &str,
) -> Result<LeasedDeletion> {
    delete_user_with_roster_inner(effects, pool, user_id, domain, None, None, None).await
}

/// XEP-0077 account cancellation with an audit record committed by the same
/// serializable transaction. If either the audit insert or deletion fails,
/// neither side is allowed to survive independently. The transaction locks
/// the deletion request and requires `claim_token`'s lease to be current, so
/// a finalizer whose lease expired or passed to another finalizer deletes
/// nothing. It also commits the remote subscription cancellations to the
/// durable outbox through `federation`.
pub async fn delete_user_with_roster_audited<E: RosterTransactionEffects>(
    effects: &E,
    pool: &PgPool,
    user_id: Uuid,
    claim_token: Uuid,
    domain: &str,
    details: serde_json::Value,
    federation: &AccountDeletionFederation,
) -> Result<LeasedDeletion> {
    delete_user_with_roster_inner(
        effects,
        pool,
        user_id,
        domain,
        Some(claim_token),
        Some((user_id, "user.account.remove", details)),
        Some(federation),
    )
    .await
}

async fn delete_user_with_roster_inner<E: RosterTransactionEffects>(
    effects: &E,
    pool: &PgPool,
    user_id: Uuid,
    domain: &str,
    claim_token: Option<Uuid>,
    audit: Option<(Uuid, &'static str, serde_json::Value)>,
    federation: Option<&AccountDeletionFederation>,
) -> Result<LeasedDeletion> {
    let mut transaction = pool.begin().await?;
    // The account deletion and every local reverse-roster transition must
    // commit as one unit. SERIALIZABLE also turns a roster mutation racing the
    // initial contact discovery into a retryable transaction failure instead
    // of leaving a stale reverse subscription.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
        .execute(&mut *transaction)
        .await?;
    // Global storage capacity always precedes every user/account row. Upload
    // cascade triggers update this ledger, so taking it after the user lock
    // would invert create-slot admission and permit a deadlock.
    // The capability is SQL-native NOWAIT as of migration 0131, so capacity
    // contention is an immediate 55P03 rather than an arbitrary short
    // timeout applied to every later account/roster mutation.
    if let Err(error) = sqlx::query("SELECT northstar_upload_capacity_lock()")
        .fetch_one(&mut *transaction)
        .await
    {
        transaction.rollback().await?;
        if matches!(&error, sqlx::Error::Database(db) if db.code().as_deref()==Some("55P03")) {
            return Ok(LeasedDeletion::CapacityBusy);
        }
        return Err(error.into());
    }
    // After this transaction owns the ledger, retain the normal bounded
    // mutation budget for its many roster/upload rows. That operational bound
    // no longer controls capacity admission itself.
    sqlx::query("SET LOCAL lock_timeout='2s'")
        .execute(&mut *transaction)
        .await?;
    let local_rows = sqlx::query(
        "SELECT r.contact_jid, u.id, u.username, u.auth_generation
           FROM roster_items r
           JOIN users u ON u.username = split_part(r.contact_jid, '@', 1)
          WHERE r.owner_id = $1
            AND split_part(r.contact_jid, '@', 2) = $2
            AND position('/' in r.contact_jid) = 0",
    )
    .bind(user_id)
    .bind(domain)
    .fetch_all(&mut *transaction)
    .await?;
    let mut local_contacts = HashMap::new();
    let mut lock_ids = vec![user_id];
    for row in local_rows {
        let contact = LocalRosterContact {
            id: row.get("id"),
            username: row.get("username"),
            auth_generation: row.get("auth_generation"),
        };
        if contact.id != user_id {
            lock_ids.push(contact.id);
            local_contacts.insert(row.get::<String, _>("contact_jid"), contact);
        }
    }
    lock_ids.sort_unstable();
    lock_ids.dedup();
    // The runtime role has no UPDATE on users; the reviewed row-lock
    // capability locks every affected account in id order.
    let locked =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM northstar_lock_user_rows_update($1)")
            .bind(&lock_ids)
            .fetch_all(&mut *transaction)
            .await?;
    if !locked.contains(&user_id) {
        transaction.rollback().await?;
        return Ok(LeasedDeletion::Missing);
    }
    if let Some(claim_token) = claim_token {
        // Lock the request after the account rows, the order every
        // quiesce uses; claims, renewals and releases lock only the request.
        // Holding it until commit keeps another finalizer from claiming the
        // request while this transaction deletes the account. Runtime cannot
        // lock the request directly (migration 0176).
        let leased = sqlx::query_scalar::<_, bool>("SELECT northstar_account_deletion_hold($1,$2)")
            .bind(user_id)
            .bind(claim_token)
            .fetch_one(&mut *transaction)
            .await?;
        if !leased {
            transaction.rollback().await?;
            return Ok(LeasedDeletion::LeaseLost);
        }
    }
    let removed = delete_user_with_roster_locked_in_transaction(
        effects,
        &mut transaction,
        user_id,
        domain,
        local_contacts,
        audit,
        None,
        federation,
    )
    .await?;
    transaction.commit().await?;
    if removed.federated_cancellations > 0 {
        if let Some(federation) = federation {
            federation.wake();
        }
    }
    Ok(LeasedDeletion::Deleted(removed))
}

/// Delete one account after the caller has locked the account and every local
/// reverse-roster peer. Keeping this unit transaction-agnostic lets an
/// administrative multi-account command use one SERIALIZABLE transaction for
/// the complete batch instead of committing a successful prefix. With
/// `federation`, the account's remote subscription cancellations commit to
/// the durable outbox in the same transaction; the caller wakes the outbox
/// after commit.
#[allow(clippy::too_many_arguments)]
pub async fn delete_user_with_roster_locked_in_transaction<E: RosterTransactionEffects>(
    effects: &E,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    domain: &str,
    local_contacts: HashMap<String, LocalRosterContact>,
    audit: Option<(Uuid, &'static str, serde_json::Value)>,
    admin_fence: Option<AdminDeletionFence<'_>>,
    federation: Option<&AccountDeletionFederation>,
) -> Result<RemovedAccount> {
    let (username, auth_generation): (String, i64) =
        sqlx::query_as("SELECT username,auth_generation FROM users WHERE id=$1")
            .bind(user_id)
            .fetch_one(&mut **transaction)
            .await?;
    let rows = sqlx::query(
        "SELECT contact_jid, display_name, subscription, ask
           FROM northstar_roster_owner_items_lock($1,TRUE)",
    )
    .bind(user_id)
    .fetch_all(&mut **transaction)
    .await?;
    let roster: Vec<RemovedRosterItem> = rows
        .iter()
        .map(|row| {
            (
                row.get("contact_jid"),
                row.get("display_name"),
                row.get("subscription"),
                row.get("ask"),
            )
        })
        .collect();
    let account = format!("{username}@{domain}");
    let account = northstar_xmpp_types::jid::canonicalize_bare(&account)?;
    // The caller locked every local contact row, so each captured
    // incarnation stays current until commit; delivery reaches only it.
    let mut contacts = Vec::new();
    for (contact, _, subscription, _) in &roster {
        let Some(local) = local_contacts.get(contact) else {
            continue;
        };
        let cancellations = SubscriptionCancellation::owed_for(subscription).collect::<Vec<_>>();
        let roster_change =
            cancel_reverse_subscription(effects, transaction, local, &account, subscription)
                .await?;
        if !cancellations.is_empty() || roster_change.is_some() {
            contacts.push(DeletedAccountContact {
                contact: local.clone(),
                cancellations,
                roster_change,
            });
        }
    }
    let fanout = DeletedAccountFanout {
        account: PresenceAccount {
            id: user_id,
            username: username.clone(),
            auth_generation,
        },
        contacts,
    };
    let federated_cancellations = match federation {
        Some(federation) => {
            federation
                .enqueue_cancellations(effects, transaction, &account, &roster)
                .await?
        }
        None => 0,
    };
    #[cfg(any(test, feature = "test-support"))]
    let unaudited_test_delete = audit.is_none();
    if let Some((actor_id, action, details)) = audit {
        sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_audit_log_append($1,$2,$3,$4,NULL,NULL)",
        )
        .bind(actor_id)
        .bind(action)
        .bind(&account)
        .bind(details)
        .fetch_one(&mut **transaction)
        .await
        .and_then(northstar_postgres::audit_log_appended)?;
    }
    // Generic PubSub stores JIDs because subscribers and co-owners may be
    // federated, so these rows cannot use a direct users(id) foreign key.
    // Account deletion is therefore the ownership boundary for local JIDs.
    // Delete creator-owned and otherwise-ownerless nodes first so all node
    // items, edges and node-scoped rows disappear through their FKs, and
    // drop the account from every association whitelist. The PubSub
    // capability does both after proving this deletion's authority, as the
    // personal-admission release below does.
    #[cfg(any(test, feature = "test-support"))]
    let release_by_capability = !unaudited_test_delete;
    #[cfg(not(any(test, feature = "test-support")))]
    let release_by_capability = true;
    if release_by_capability {
        let fence = admin_fence.as_ref();
        let released: Option<bool> = sqlx::query_scalar(
            "SELECT northstar_pubsub_account_nodes_release($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(user_id)
        .bind(&account)
        .bind(fence.map(|fence| fence.claim_token))
        .bind(fence.map(|fence| fence.actor_id))
        .bind(fence.map(|fence| fence.actor_username))
        .bind(fence.map(|fence| fence.actor_generation))
        .bind(fence.map(|fence| fence.target_digest))
        .fetch_one(&mut **transaction)
        .await?;
        anyhow::ensure!(
            released == Some(true),
            "account deletion authority refused the PubSub node release"
        );
    }
    #[cfg(any(test, feature = "test-support"))]
    if !release_by_capability {
        release_unaudited_test_pubsub_nodes(transaction, &account).await?;
    }
    // Digest rows deliberately are not coupled to a subscription FK because
    // they are a durable delivery queue. The capability removes them before
    // the subscription identity (resource subscriptions included), then the
    // affiliations, under the same deletion authority; a node that loses its
    // last owner there goes with the account.
    if release_by_capability {
        let fence = admin_fence.as_ref();
        let released: Option<bool> = sqlx::query_scalar(
            "SELECT northstar_pubsub_account_subscriptions_release($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(user_id)
        .bind(&account)
        .bind(fence.map(|fence| fence.claim_token))
        .bind(fence.map(|fence| fence.actor_id))
        .bind(fence.map(|fence| fence.actor_username))
        .bind(fence.map(|fence| fence.actor_generation))
        .bind(fence.map(|fence| fence.target_digest))
        .fetch_one(&mut **transaction)
        .await?;
        anyhow::ensure!(
            released == Some(true),
            "account deletion authority refused the PubSub subscription release"
        );
    }
    #[cfg(any(test, feature = "test-support"))]
    if !release_by_capability {
        release_unaudited_test_pubsub_subscriptions(transaction, &account).await?;
    }
    // Admission rows deliberately do not have a users FK: their canonical
    // actor/target scopes may name a remote principal, while their durable
    // archive, C2S, and S2S projections must survive ordinary retention.
    // That projection-preservation rule used to leave a replay tombstone
    // behind when an account's archive cascaded during deletion.  Account
    // deletion is a different authority boundary: remove every admission
    // whose canonical personal-message scope belongs to this account before
    // deleting its projections.  The user row is already exclusively locked,
    // so concurrent durable admissions either commit before this transaction
    // or observe the disabled/deleted account; the surrounding transaction
    // also restores these rows if a later teardown step fails.
    // Migration 0187's capability releases them in one total id order after
    // proving this deletion's authority: the account is quiesced for
    // self-service deletion, or the administrator's live delete-user claim
    // issued this exact account's cleanup earlier in this transaction.
    if release_by_capability {
        let fence = admin_fence.as_ref();
        let released: Option<bool> = sqlx::query_scalar(
            "SELECT northstar_personal_admissions_release_account($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(user_id)
        .bind(&account)
        .bind(fence.map(|fence| fence.claim_token))
        .bind(fence.map(|fence| fence.actor_id))
        .bind(fence.map(|fence| fence.actor_username))
        .bind(fence.map(|fence| fence.actor_generation))
        .bind(fence.map(|fence| fence.target_digest))
        .fetch_one(&mut **transaction)
        .await?;
        anyhow::ensure!(
            released == Some(true),
            "account deletion authority refused the personal admission release"
        );
    }
    #[cfg(any(test, feature = "test-support"))]
    if !release_by_capability {
        release_unaudited_test_admissions(transaction, &account).await?;
    }
    // Fences every live room incarnation the account owns before its user row is erased.
    northstar_room_postgres::cluster_muc::revoke_cluster_muc_account_in_tx(
        transaction,
        user_id,
        &account,
    )
    .await?;
    // The account's hosted MIX roles cascade with its row; a channel it alone
    // owned is frozen awaiting a server administrator's owner assignment.
    // Migration 0211's capability checks the same deletion authority as the
    // personal admission release above.
    if release_by_capability {
        northstar_room_postgres::mix::freeze_mix_channels_owned_by_account_in_tx(
            transaction,
            user_id,
            &account,
            admin_fence.as_ref().map(|fence| {
                northstar_room_postgres::mix::MixAccountDeletionClaim {
                    claim_token: fence.claim_token,
                    actor_id: fence.actor_id,
                    actor_username: fence.actor_username,
                    actor_generation: fence.actor_generation,
                    target_digest: fence.target_digest,
                }
            }),
        )
        .await?;
    }
    #[cfg(any(test, feature = "test-support"))]
    if !release_by_capability {
        northstar_room_postgres::mix::freeze_mix_channels_owned_by_account_unaudited_in_tx(
            transaction,
            user_id,
        )
        .await?;
    }
    let deletion: Result<()> = if let Some(fence) = admin_fence {
        let outcome: String = sqlx::query_scalar(
            "SELECT northstar_admin_command_delete_user(
              $1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(fence.claim_token)
        .bind(fence.actor_id)
        .bind(fence.actor_username)
        .bind(fence.actor_generation)
        .bind(fence.node)
        .bind(fence.target_digest)
        .bind(user_id)
        .bind(&username)
        .bind(fence.complete_command)
        .bind(fence.result_payload)
        .fetch_one(&mut **transaction)
        .await?;
        anyhow::ensure!(
            outcome == "applied",
            "administrative account-delete capability returned {outcome:?}"
        );
        Ok(())
    } else {
        #[cfg(any(test, feature = "test-support"))]
        if unaudited_test_delete {
            return sqlx::query("DELETE FROM users WHERE id=$1")
                .bind(user_id)
                .execute(&mut **transaction)
                .await
                .map(|_| RemovedAccount {
                    roster,
                    fanout,
                    federated_cancellations,
                })
                .map_err(Into::into);
        }
        let deleted: bool = sqlx::query_scalar("SELECT northstar_user_delete_quiesced($1,$2)")
            .bind(user_id)
            .bind(&username)
            .fetch_one(&mut **transaction)
            .await?;
        anyhow::ensure!(deleted, "account is not durably quiesced for deletion");
        Ok(())
    };
    deletion?;
    Ok(RemovedAccount {
        roster,
        fanout,
        federated_cancellations,
    })
}

/// An unaudited test deletion has no deletion authority for the capability
/// to prove; its privileged fixture role removes the admissions directly.
#[cfg(any(test, feature = "test-support"))]
async fn release_unaudited_test_admissions(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    account: &str,
) -> Result<()> {
    sqlx::query(
        "DELETE FROM personal_message_admissions
          WHERE actor_scope=$1 OR target_scope=$1",
    )
    .bind(account)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// An unaudited test deletion has no deletion authority for the PubSub
/// capability to prove; its privileged fixture role releases the nodes and
/// whitelist entries directly.
#[cfg(any(test, feature = "test-support"))]
async fn release_unaudited_test_pubsub_nodes(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    account: &str,
) -> Result<()> {
    sqlx::query(
        "DELETE FROM pubsub_nodes n
          WHERE n.creator_jid = $1
             OR (EXISTS (
                    SELECT 1 FROM pubsub_affiliations mine
                     WHERE mine.node_id = n.id AND mine.jid = $1
                       AND mine.affiliation = 'owner'
                 ) AND NOT EXISTS (
                    SELECT 1 FROM pubsub_affiliations other
                     WHERE other.node_id = n.id AND other.jid <> $1
                       AND other.affiliation = 'owner'
                 ))",
    )
    .bind(account)
    .execute(&mut **transaction)
    .await?;
    sqlx::query(
        "UPDATE pubsub_nodes
            SET children_association_whitelist = array_remove(children_association_whitelist, $1),
                updated_at = NOW()
          WHERE $1 = ANY(children_association_whitelist)",
    )
    .bind(account)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
async fn release_unaudited_test_pubsub_subscriptions(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    account: &str,
) -> Result<()> {
    sqlx::query("DELETE FROM pubsub_digest_queue WHERE split_part(subscriber_jid, '/', 1) = $1")
        .bind(account)
        .execute(&mut **transaction)
        .await?;
    sqlx::query("DELETE FROM pubsub_subscriptions WHERE split_part(jid, '/', 1) = $1")
        .bind(account)
        .execute(&mut **transaction)
        .await?;
    sqlx::query("DELETE FROM pubsub_affiliations WHERE jid = $1")
        .bind(account)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

/// Cancel, in the locked `contact`'s roster, the directions the deleted
/// `account` held with roster `subscription`. Returns the committed change,
/// or `None` when the contact's roster held none of them.
async fn cancel_reverse_subscription<E: RosterTransactionEffects>(
    effects: &E,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    contact: &LocalRosterContact,
    account: &str,
    subscription: &str,
) -> Result<Option<northstar_roster_core::RosterChange>> {
    let existing = sqlx::query_scalar::<_, String>(
        "SELECT subscription
           FROM northstar_roster_items_lock(ARRAY[$1::uuid],ARRAY[$2::text],TRUE)",
    )
    .bind(contact.id)
    .bind(account)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(existing) = existing else {
        return Ok(None);
    };
    let without_deleted_subscriber = if matches!(subscription, "to" | "both") {
        remove_subscription_direction(&existing, "from")
    } else {
        existing.clone()
    };
    let cancelled = if matches!(subscription, "from" | "both") {
        remove_subscription_direction(&without_deleted_subscriber, "to")
    } else {
        without_deleted_subscriber
    };
    if cancelled == existing {
        return Ok(None);
    }
    Ok(Some(
        northstar_roster_postgres::roster::update_subscription_in_transaction(
            effects,
            transaction,
            contact.id,
            account,
            &cancelled,
            None,
            None,
        )
        .await?,
    ))
}

fn remove_subscription_direction(current: &str, direction: &str) -> String {
    match (current, direction) {
        ("both", "to") => "from",
        ("both", "from") => "to",
        ("to", "to") | ("from", "from") => "none",
        _ => current,
    }
    .to_owned()
}
