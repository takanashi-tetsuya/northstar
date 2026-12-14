//! Personal archive display writes under the legal-hold barriers.

use anyhow::{ensure, Result};
use northstar_xmpp_types::jid::CanonicalJid;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub struct PersonalArchiveDisplayChange<'a> {
    pub owner_id: Uuid,
    pub archive_id: Uuid,
    pub expected_stanza: &'a str,
    pub display_stanza: &'a str,
    pub actor_bare_jid: &'a str,
    pub action_id: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersonalDisplayWriteOutcome {
    Replaced,
    OverlayInserted,
    MissingOrChanged,
}

pub struct PersonalDisplayWrites<'tx, 'connection> {
    tx: &'tx mut Transaction<'connection, Postgres>,
}

pub async fn begin_personal_display_writes<'tx, 'connection>(
    tx: &'tx mut Transaction<'connection, Postgres>,
) -> Result<PersonalDisplayWrites<'tx, 'connection>> {
    let read_committed: bool =
        sqlx::query_scalar("SELECT current_setting('transaction_isolation') = 'read committed'")
            .fetch_one(&mut **tx)
            .await?;
    ensure!(
        read_committed,
        "personal display writes require READ COMMITTED"
    );
    // Migration 0200: runtime takes this barrier through its capability.
    sqlx::query("SELECT northstar_personal_archive_lock_table_row_exclusive()")
        .execute(&mut **tx)
        .await?;
    Ok(PersonalDisplayWrites { tx })
}

impl<'connection> PersonalDisplayWrites<'_, 'connection> {
    pub fn transaction(&mut self) -> &mut Transaction<'connection, Postgres> {
        self.tx
    }

    pub async fn apply(
        &mut self,
        change: PersonalArchiveDisplayChange<'_>,
    ) -> Result<PersonalDisplayWriteOutcome> {
        use PersonalDisplayWriteOutcome::{MissingOrChanged, OverlayInserted, Replaced};

        let actor = CanonicalJid::parse_bare(change.actor_bare_jid)?;
        ensure!(
            actor.to_string() == change.actor_bare_jid,
            "display change actor must be a canonical bare JID"
        );
        // Migration 0201: one capability locks the original, re-reads it in a
        // new snapshot, and writes the overlay for a held row or rewrites
        // the stanza of an unheld one.
        let outcome: Option<String> = sqlx::query_scalar(
            "SELECT northstar_personal_archive_apply_display($1,$2,$3,$4,$5,$6)",
        )
        .bind(change.owner_id)
        .bind(change.archive_id)
        .bind(change.expected_stanza)
        .bind(change.display_stanza)
        .bind(change.actor_bare_jid)
        .bind(change.action_id)
        .fetch_one(&mut **self.tx)
        .await?;
        match outcome.as_deref() {
            Some("replaced") => Ok(Replaced),
            Some("overlay") => Ok(OverlayInserted),
            Some("missing") => Ok(MissingOrChanged),
            other => anyhow::bail!("personal display change was rejected: {other:?}"),
        }
    }
}
