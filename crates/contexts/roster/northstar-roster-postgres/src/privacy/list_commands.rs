use super::{
    PrivacyItem, PrivacyList, PrivacyMatchType, LOCK_OWNER_FOR_UPDATE_SQL, MAX_PRIVACY_ITEMS,
};
use anyhow::Result;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplacePrivacyListOutcome {
    Stored,
    TooManyLists,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemovePrivacyListOutcome {
    Removed,
    Missing,
    Conflict,
}

pub async fn replace_privacy_list(
    pool: &PgPool,
    owner_id: Uuid,
    list: &PrivacyList,
) -> Result<ReplacePrivacyListOutcome> {
    anyhow::ensure!(
        !list.name.is_empty() && list.name.len() <= 128,
        "privacy-list name is outside the storage bound"
    );
    validate_replacement(&list.items)?;
    let mut tx = pool.begin().await?;
    // Serialize list-count enforcement and replacement against account deletion.
    let owner_exists = sqlx::query_scalar::<_, Uuid>(LOCK_OWNER_FOR_UPDATE_SQL)
        .bind(owner_id)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if !owner_exists {
        anyhow::bail!("privacy-list owner no longer exists");
    }
    let outcome = replace_list_in_transaction(&mut tx, owner_id, &list.name, &list.items).await?;
    if outcome == ReplacePrivacyListOutcome::Stored {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok(outcome)
}

pub(super) fn validate_replacement(items: &[PrivacyItem]) -> Result<()> {
    anyhow::ensure!(
        !items.is_empty() && items.len() <= MAX_PRIVACY_ITEMS,
        "privacy-list item count is outside the storage bound"
    );
    let unique_orders = items
        .iter()
        .map(|item| item.order)
        .collect::<std::collections::HashSet<_>>();
    anyhow::ensure!(
        unique_orders.len() == items.len(),
        "privacy-list orders must be unique"
    );
    Ok(())
}

pub(super) async fn replace_list_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    name: &str,
    items: &[PrivacyItem],
) -> Result<ReplacePrivacyListOutcome> {
    // Migration 0219: the capability counts the stored lists under the
    // owner's users row lock, which the caller already holds FOR UPDATE.
    let orders = items
        .iter()
        .map(|item| i64::from(item.order))
        .collect::<Vec<_>>();
    let actions = items
        .iter()
        .map(|item| item.action.as_str())
        .collect::<Vec<_>>();
    let match_types = items
        .iter()
        .map(|item| item.match_type.map(PrivacyMatchType::as_str))
        .collect::<Vec<_>>();
    let match_values = items
        .iter()
        .map(|item| item.match_value.as_deref())
        .collect::<Vec<_>>();
    let messages = items.iter().map(|item| item.message).collect::<Vec<_>>();
    let iqs = items.iter().map(|item| item.iq).collect::<Vec<_>>();
    let presence_in = items
        .iter()
        .map(|item| item.presence_in)
        .collect::<Vec<_>>();
    let presence_out = items
        .iter()
        .map(|item| item.presence_out)
        .collect::<Vec<_>>();
    let stored: Option<bool> =
        sqlx::query_scalar("SELECT northstar_privacy_list_replace($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
            .bind(owner_id)
            .bind(name)
            .bind(&orders)
            .bind(&actions)
            .bind(&match_types)
            .bind(&match_values)
            .bind(&messages)
            .bind(&iqs)
            .bind(&presence_in)
            .bind(&presence_out)
            .fetch_one(&mut **tx)
            .await?;
    match stored {
        Some(true) => Ok(ReplacePrivacyListOutcome::Stored),
        Some(false) => Ok(ReplacePrivacyListOutcome::TooManyLists),
        None => anyhow::bail!("privacy-list replacement was rejected as invalid"),
    }
}

pub async fn remove_privacy_list(
    pool: &PgPool,
    owner_id: Uuid,
    name: &str,
) -> Result<RemovePrivacyListOutcome> {
    let mut tx = pool.begin().await?;
    // Exclude new selections until the in-use check and deletion commit.
    let owner = sqlx::query_scalar::<_, Uuid>(LOCK_OWNER_FOR_UPDATE_SQL)
        .bind(owner_id)
        .fetch_optional(&mut *tx)
        .await?;
    if owner.is_none() {
        tx.rollback().await?;
        return Ok(RemovePrivacyListOutcome::Missing);
    }
    let outcome = remove_list_in_transaction(&mut tx, owner_id, name).await?;
    if outcome == RemovePrivacyListOutcome::Conflict {
        tx.rollback().await?;
        return Ok(outcome);
    }
    Ok(if commit_list_removal(tx).await? {
        outcome
    } else {
        RemovePrivacyListOutcome::Conflict
    })
}

/// A suspended SM session can still name the list through the deferred
/// resume foreign key, which reports only at commit.
pub(super) async fn commit_list_removal(tx: Transaction<'_, Postgres>) -> Result<bool> {
    match tx.commit().await {
        Ok(()) => Ok(true),
        Err(error)
            if error.as_database_error().is_some_and(|database| {
                database.constraint() == Some("sm_resume_active_privacy_fk")
            }) =>
        {
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) async fn remove_list_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    name: &str,
) -> Result<RemovePrivacyListOutcome> {
    // Migration 0219: the capability drops expired selections and refuses a
    // list that is still the default or selected, under the owner lock.
    let removed: Option<bool> = sqlx::query_scalar("SELECT northstar_privacy_list_remove($1,$2)")
        .bind(owner_id)
        .bind(name)
        .fetch_one(&mut **tx)
        .await?;
    match removed {
        Some(true) => Ok(RemovePrivacyListOutcome::Removed),
        Some(false) => Ok(if privacy_list_exists_in_tx(tx, owner_id, name).await? {
            RemovePrivacyListOutcome::Conflict
        } else {
            RemovePrivacyListOutcome::Missing
        }),
        None => anyhow::bail!("privacy-list removal was rejected as invalid"),
    }
}

pub async fn set_default_privacy_list(
    pool: &PgPool,
    owner_id: Uuid,
    name: Option<&str>,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    let owner = sqlx::query_scalar::<_, Uuid>(LOCK_OWNER_FOR_UPDATE_SQL)
        .bind(owner_id)
        .fetch_optional(&mut *tx)
        .await?;
    if owner.is_none() {
        tx.rollback().await?;
        return Ok(false);
    }
    let updated = set_default_in_transaction(&mut tx, owner_id, name).await?;
    if updated {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok(updated)
}

pub(super) async fn set_default_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    name: Option<&str>,
) -> Result<bool> {
    let updated: Option<bool> = match name {
        Some(name) => {
            sqlx::query_scalar("SELECT northstar_privacy_default_select($1,$2)")
                .bind(owner_id)
                .bind(name)
                .fetch_one(&mut **tx)
                .await?
        }
        None => {
            sqlx::query_scalar("SELECT northstar_privacy_default_clear($1)")
                .bind(owner_id)
                .fetch_one(&mut **tx)
                .await?
        }
    };
    Ok(updated == Some(true))
}

pub(super) async fn privacy_list_exists_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    name: &str,
) -> Result<bool> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM privacy_lists WHERE owner_id=$1 AND name=$2)")
        .bind(owner_id)
        .bind(name)
        .fetch_one(&mut **tx)
        .await
        .map_err(Into::into)
}
