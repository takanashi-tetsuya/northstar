use super::*;
use northstar_room_application::muc_service::GroupchatSequence;
use northstar_room_core::occupancy::MucOccupantRoute;

/// Allocate the room's next groupchat sequence (0250) and then capture the
/// audience, in that order: the counter row lock taken first makes every
/// join that commits before this admission visible to the capture and every
/// later join observe a sequence at or above this one. `archived` names the
/// archive row this transaction wrote for the groupchat, if any.
pub(super) async fn capture_sequenced(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    authority: &MucActorAuthority<'_>,
    archived: Option<Uuid>,
) -> Result<Option<LiveAudience>> {
    if authority.cluster_target.is_none() {
        return Ok(None);
    }
    let sequence: Option<i64> =
        sqlx::query_scalar("SELECT northstar_muc_groupchat_sequence_allocate($1,$2)")
            .bind(room_id)
            .bind(archived)
            .fetch_one(&mut **transaction)
            .await?;
    let sequence = sequence.context("MUC groupchat sequence allocation was refused")?;
    Ok(capture(transaction, room_id, authority)
        .await?
        .map(|audience| audience.with_groupchat(GroupchatSequence { room_id, sequence })))
}

pub(super) async fn capture(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    authority: &MucActorAuthority<'_>,
) -> Result<Option<LiveAudience>> {
    if authority.cluster_target.is_none() {
        return Ok(None);
    }
    let rows = sqlx::query_as::<_, (String, String, String, Uuid, Uuid)>(
        "SELECT owner_node_id,nick,full_jid,connection_uuid,occupant_incarnation
           FROM cluster_muc_occupancies
          WHERE room_id=$1 AND room_epoch=$2 AND state IN ('active','suspended')
          ORDER BY occupancy_epoch
          LIMIT $3",
    )
    .bind(room_id)
    .bind(authority.expected_room_epoch)
    .bind(LiveAudience::LIMIT as i64 + 1)
    .fetch_all(&mut **transaction)
    .await?;
    LiveAudience::new(
        rows.into_iter()
            .map(|(node, nick, full_jid, connection_id, cluster_epoch)| {
                (
                    node,
                    MucOccupantRoute {
                        nick,
                        full_jid,
                        connection_id,
                        cluster_epoch,
                    },
                )
            })
            .collect(),
    )
    .map(Some)
}
