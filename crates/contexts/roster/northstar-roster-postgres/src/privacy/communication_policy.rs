use super::{privacy_denies_from_facts, PRIVACY_DECISION_FACTS};
use crate::roster::{blocked_jid_matches, blocking_match_candidates};
use anyhow::Result;
use northstar_roster_application::{
    CommunicationDecision, CommunicationPolicyQuery, PolicySubject,
};
use northstar_xmpp_types::jid::CanonicalJid;
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, Postgres, Row};

/// Read all communication policy facts at one PostgreSQL statement snapshot.
pub async fn read_communication_policies<'e>(
    executor: impl sqlx::Executor<'e, Database = Postgres>,
    queries: &[CommunicationPolicyQuery],
) -> Result<Vec<CommunicationDecision>> {
    read_policies(executor, queries, None, false).await
}

/// Whether the peer is the server of somebody who receives the owner's presence.
///
/// Such a server asks the owner's resource which PEP events it wants
/// (XEP-0163 section 4.3.2, XEP-0115). It has seen the presence, so an answer
/// reveals nothing new. Without one, contacts on other servers never send that
/// resource their events, such as a new OMEMO device.
const PEER_SERVES_A_SUBSCRIBER: &str = "EXISTS (
    SELECT 1 FROM roster_items contact
     WHERE requested.peer_is_server AND contact.owner_id = account.id
       AND contact.subscription IN ('from', 'both')
       AND split_part(contact.contact_jid, '@', 2) = requested.peer_domain)";

/// Fence recipient names and optionally require a roster grant in the same snapshot.
pub(super) async fn read_resource_policy<'e>(
    executor: impl sqlx::Executor<'e, Database = Postgres>,
    query: &CommunicationPolicyQuery,
    owner: (Option<&str>, &str),
    require_subscription: bool,
) -> Result<CommunicationDecision> {
    let decisions = read_policies(
        executor,
        std::slice::from_ref(query),
        Some(owner),
        require_subscription,
    )
    .await?;
    Ok(decisions[0])
}

async fn read_policies<'e>(
    executor: impl sqlx::Executor<'e, Database = Postgres>,
    queries: &[CommunicationPolicyQuery],
    resource_owner: Option<(Option<&str>, &str)>,
    require_subscription: bool,
) -> Result<Vec<CommunicationDecision>> {
    if queries.is_empty() {
        return Ok(Vec::new());
    }

    let peers = queries
        .iter()
        .map(|query| CanonicalJid::parse(&query.peer))
        .collect::<Result<Vec<_>>>()?;
    let requested = queries
        .iter()
        .zip(&peers)
        .enumerate()
        .map(|(position, (query, peer))| request_row(position, query, peer, resource_owner))
        .collect();

    let peer_serves_a_subscriber = if require_subscription {
        PEER_SERVES_A_SUBSCRIBER
    } else {
        "FALSE"
    };

    // For a local peer, the owner shares the peer's domain. The projection of
    // the peer's bare JID supplies the shared domain key and the exact-account
    // key, whose localpart is replaced using the owner row in this snapshot.
    // The leading comment keeps both relations inside the first 1 KiB of
    // pg_stat_activity.query, where the snapshot test looks for them.
    let statement = format!(
        "/* joint blocked_jids and privacy_list_items snapshot */
         WITH requested AS (
             SELECT * FROM jsonb_to_recordset($1::jsonb) AS input(
                 position bigint, owner_id uuid, expected_auth_generation bigint,
                 connection_id uuid, expects_active bool, peer_bare text, peer_domain text,
                 local_peer_name text, owner_block_keys jsonb, peer_block_keys jsonb,
                 expected_name text, owner_domain text, peer_is_server bool)
         ), account_policy AS MATERIALIZED (
             SELECT requested.position,
                    account.id IS NOT NULL AND NOT account.is_disabled
                      AND (requested.expected_name IS NULL OR account.username = requested.expected_name)
                      AND (requested.expected_auth_generation IS NULL
                           OR account.auth_generation = requested.expected_auth_generation)
                      AS current_account,
                    NOT COALESCE((account.username || '@' || requested.owner_domain)
                                 = requested.peer_bare, FALSE) AND EXISTS (
                        SELECT 1 FROM blocked_jids b
                         WHERE b.owner_id = account.id
                           AND b.blocked_jid = ANY(ARRAY(
                               SELECT jsonb_array_elements_text(requested.owner_block_keys)))
                    ) AS owner_blocks,
                    EXISTS (
                        SELECT 1 FROM blocked_jids b
                         WHERE b.owner_id = peer_account.id
                           AND b.blocked_jid = ANY(ARRAY(
                               SELECT CASE WHEN candidate.jid = requested.peer_bare
                                          THEN account.username || '@' || requested.peer_domain
                                          ELSE candidate.jid END
                                 FROM jsonb_array_elements_text(requested.peer_block_keys)
                                      AS candidate(jid)))
                    ) AS peer_blocks,
                    {peer_serves_a_subscriber} AS peer_serves_a_subscriber
               FROM requested
               LEFT JOIN users account ON account.id = requested.owner_id
               LEFT JOIN users peer_account ON peer_account.username = requested.local_peer_name
                   AND NOT peer_account.is_disabled
         ), privacy AS ({PRIVACY_DECISION_FACTS})
         SELECT privacy.*, account_policy.current_account, account_policy.owner_blocks,
                account_policy.peer_blocks, account_policy.peer_serves_a_subscriber
           FROM privacy JOIN account_policy ON account_policy.position = privacy.privacy_position
          ORDER BY privacy.privacy_position, privacy.item_order"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(statement))
        .bind(Value::Array(requested))
        .fetch_all(executor)
        .await?;

    let decisions = rows
        .chunk_by(|left, right| {
            left.get::<i64, _>("privacy_position") == right.get::<i64, _>("privacy_position")
        })
        .zip(queries.iter().zip(&peers))
        .map(|(rows, (query, peer))| read_decision(rows, query, peer, require_subscription))
        .collect::<Result<Vec<_>>>()?;
    anyhow::ensure!(
        decisions.len() == queries.len(),
        "incomplete communication policy facts"
    );
    Ok(decisions)
}

fn request_row(
    position: usize,
    query: &CommunicationPolicyQuery,
    peer: &CanonicalJid,
    resource_owner: Option<(Option<&str>, &str)>,
) -> Value {
    let (connection_id, expects_active) = match query.subject {
        PolicySubject::Connection {
            connection_id,
            expects_active,
        } => (Some(connection_id), expects_active),
        PolicySubject::AccountDefault => (None, false),
    };
    let local_peer_name = if query.check_peer_block {
        peer.localpart()
    } else {
        None
    };
    let owner_block_keys = if query.check_owner_block {
        // Keep the shared projection as the index key source. Its candidates
        // can be broader than the scalar XEP-0191 matcher for domain/resource.
        let full_peer = peer.to_string();
        blocking_match_candidates(peer)
            .into_iter()
            .filter(|pattern| blocked_jid_matches(pattern, &full_peer))
            .collect()
    } else {
        Vec::new()
    };
    let peer_block_keys = if local_peer_name.is_some() {
        blocking_match_candidates(&peer.to_bare())
    } else {
        Vec::new()
    };
    json!({
        "position": position,
        "owner_id": query.account_id,
        "expected_auth_generation": query.expected_auth_generation,
        "connection_id": connection_id,
        "expects_active": expects_active,
        "peer_bare": peer.bare(),
        "peer_domain": peer.domainpart(),
        "local_peer_name": local_peer_name,
        "owner_block_keys": owner_block_keys,
        "peer_block_keys": peer_block_keys,
        "expected_name": resource_owner.and_then(|(name, _)| name),
        "owner_domain": resource_owner.map(|(_, domain)| domain),
        "peer_is_server": peer.localpart().is_none() && peer.resourcepart().is_none(),
    })
}

fn read_decision(
    rows: &[PgRow],
    query: &CommunicationPolicyQuery,
    peer: &CanonicalJid,
    require_subscription: bool,
) -> Result<CommunicationDecision> {
    let first = &rows[0];
    CommunicationDecision::from_facts(
        first.try_get("current_account")?,
        first.try_get("owner_blocks")?,
        first.try_get("peer_blocks")?,
        || {
            Ok((require_subscription
                && !matches!(
                    first.try_get::<Option<&str>, _>("subscription")?,
                    Some("from" | "both")
                )
                && !first.try_get::<bool, _>("peer_serves_a_subscriber")?)
                || privacy_denies_from_facts(rows, &peer.to_string(), query.kind)?)
        },
    )
}
