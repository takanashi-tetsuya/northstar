//! Which connected resources have a message in the offline queue.

use super::PostgresReplayRepository;
use anyhow::{Context, Result};
use northstar_session_application::replay::{
    WaitingCandidate, WaitingMessageRepository, WaitingMessages,
};
use northstar_time::{DateTime, Utc};

impl WaitingMessageRepository for PostgresReplayRepository {
    async fn waiting(&self, candidates: &[WaitingCandidate]) -> Result<Vec<WaitingMessages>> {
        let recipients: Vec<_> = candidates.iter().map(|item| item.recipient_id).collect();
        let resources: Vec<_> = candidates
            .iter()
            .map(|item| item.resource.as_str())
            .collect();
        let ages: Vec<_> = candidates
            .iter()
            .map(|item| item.stored_before.as_secs_f64())
            .collect();
        // The same rows that a replay for the resource could claim now
        // (`northstar_offline_message_claim_page`).
        let found: Vec<(i64, DateTime<Utc>)> = sqlx::query_as(
            "SELECT candidate.position,candidate.cutoff
               FROM (SELECT recipient_id,resource,position,
                            clock_timestamp()-make_interval(secs => age) AS cutoff
                       FROM unnest($1::uuid[],$2::text[],$3::float8[])
                            WITH ORDINALITY AS given(recipient_id,resource,age,position)
                    ) candidate
              WHERE EXISTS(
                    SELECT 1 FROM offline_messages message
                     WHERE message.recipient_id=candidate.recipient_id
                       AND message.created_at<=candidate.cutoff
                       AND (message.target_resource IS NULL
                            OR message.target_resource=candidate.resource)
                       AND (message.delivery_claim_id IS NULL
                            OR message.delivery_claim_expires_at<=clock_timestamp())
                       AND NOT EXISTS(
                           SELECT 1 FROM sm_resume_stanzas sm
                            WHERE sm.delivery_message_id=message.id
                       )
                       AND NOT EXISTS(
                           SELECT 1 FROM bosh_delivery_fences bosh
                            WHERE bosh.message_id=message.id
                              AND bosh.expires_at>clock_timestamp()
                       )
              )
              ORDER BY candidate.position",
        )
        .bind(&recipients)
        .bind(&resources)
        .bind(&ages)
        .fetch_all(&self.pool)
        .await
        .context("find messages that wait for a connected resource")?;
        found
            .into_iter()
            .map(|(position, cutoff)| {
                Ok(WaitingMessages {
                    candidate: usize::try_from(position - 1)?,
                    cutoff,
                })
            })
            .collect()
    }
}
