//! Calls into the cluster MUC occupancy capabilities of migration 0204.
//!
//! Runtime may only read `cluster_muc_occupancies`; every row lock and write
//! goes through one of these pinned SECURITY DEFINER functions.

use super::*;
use sqlx::postgres::PgRow;
use sqlx::PgConnection;

/// Which exact occupancy states a lock accepts.
#[derive(Clone, Copy)]
pub(crate) struct ExactLock<'a> {
    /// Also match the target's room incarnation.
    pub(crate) match_room_epoch: bool,
    /// Only match an occupancy owned by this node.
    pub(crate) owner_node_id: Option<&'a str>,
    /// Accept a suspended occupancy as well as an active one.
    pub(crate) include_suspended: bool,
    /// Require an unexpired lease.
    pub(crate) require_live_lease: bool,
}

impl ExactLock<'_> {
    /// An active occupancy of the target's room incarnation with a live lease.
    pub(crate) const ACTIVE: Self = Self {
        match_room_epoch: true,
        owner_node_id: None,
        include_suspended: false,
        require_live_lease: true,
    };
    /// An active or suspended occupancy of the target's room incarnation with
    /// a live lease.
    pub(crate) const PRESENT: Self = Self {
        match_room_epoch: true,
        owner_node_id: None,
        include_suspended: true,
        require_live_lease: true,
    };
}

pub(crate) async fn lock_exact_occupancy(
    connection: &mut PgConnection,
    target: &ClusterMucOccupancyTarget,
    lock: ExactLock<'_>,
) -> Result<Option<PgRow>> {
    Ok(sqlx::query(
        "SELECT * FROM northstar_cluster_muc_occupancy_lock_exact(
             $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(target.room_id)
    .bind(lock.match_room_epoch.then_some(target.room_epoch))
    .bind(target.occupant_incarnation)
    .bind(target.occupancy_epoch)
    .bind(&target.full_jid)
    .bind(&target.nick)
    .bind(target.connection_uuid)
    .bind(target.connection_epoch)
    .bind(lock.owner_node_id)
    .bind(lock.include_suspended)
    .bind(lock.require_live_lease)
    .fetch_optional(connection)
    .await?)
}

/// Lock every live occupancy of one principal in a room, in incarnation
/// order. Exactly one of `local_user_id` and `federated_bare_jid` is set.
pub(crate) async fn lock_principal_occupancies(
    connection: &mut PgConnection,
    room_id: Uuid,
    local_user_id: Option<Uuid>,
    federated_bare_jid: Option<&str>,
    require_live_lease: bool,
) -> Result<Vec<PgRow>> {
    anyhow::ensure!(
        local_user_id.is_some() != federated_bare_jid.is_some(),
        "MUC principal lock needs exactly one identity"
    );
    Ok(
        sqlx::query("SELECT * FROM northstar_cluster_muc_occupancy_lock_principal($1,$2,$3,$4)")
            .bind(room_id)
            .bind(local_user_id)
            .bind(federated_bare_jid)
            .bind(require_live_lease)
            .fetch_all(connection)
            .await?,
    )
}

/// Lock the live occupancies of a room in incarnation order.
pub(crate) async fn lock_room_occupancies(
    connection: &mut PgConnection,
    room_id: Uuid,
    room_epoch: Option<Uuid>,
    require_live_lease: bool,
    limit: Option<i64>,
) -> Result<Vec<PgRow>> {
    Ok(
        sqlx::query("SELECT * FROM northstar_cluster_muc_occupancy_lock_room($1,$2,$3,$4)")
            .bind(room_id)
            .bind(room_epoch)
            .bind(require_live_lease)
            .bind(limit)
            .fetch_all(connection)
            .await?,
    )
}

/// Write an exact occupancy target as the first eight capability arguments.
macro_rules! bind_target {
    ($query:expr, $target:expr) => {
        $query
            .bind($target.room_id)
            .bind($target.room_epoch)
            .bind($target.occupant_incarnation)
            .bind($target.occupancy_epoch)
            .bind(&$target.full_jid)
            .bind(&$target.nick)
            .bind($target.connection_uuid)
            .bind($target.connection_epoch)
    };
}
pub(crate) use bind_target;

/// Copy the principal's durable affiliation onto every live occupancy it has
/// in the room.
pub(crate) async fn set_principal_affiliation(
    connection: &mut PgConnection,
    room_id: Uuid,
    local_user_id: Option<Uuid>,
    federated_bare_jid: Option<&str>,
    affiliation: &str,
) -> Result<()> {
    let applied: Option<bool> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_occupancy_set_affiliation($1,$2,$3,$4)")
            .bind(room_id)
            .bind(local_user_id)
            .bind(federated_bare_jid)
            .bind(affiliation)
            .fetch_one(connection)
            .await?;
    anyhow::ensure!(
        applied == Some(true),
        "MUC occupancy affiliation does not match the durable affiliation"
    );
    Ok(())
}

/// Change one exact occupancy's role; `none` ends the occupancy.
pub(crate) async fn set_occupancy_role(
    connection: &mut PgConnection,
    target: &ClusterMucOccupancyTarget,
    role: &str,
) -> Result<bool> {
    let changed: Option<bool> = bind_target!(
        sqlx::query_scalar(
            "SELECT northstar_cluster_muc_occupancy_set_role($1,$2,$3,$4,$5,$6,$7,$8,$9)"
        ),
        target
    )
    .bind(role)
    .fetch_one(connection)
    .await?;
    Ok(changed == Some(true))
}

/// Revoke one exact occupancy. Account deletion also clears its role.
pub(crate) async fn revoke_occupancy(
    connection: &mut PgConnection,
    occupancy: &ClusterMucOccupancyTarget,
    clear_role: bool,
) -> Result<bool> {
    let changed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_occupancy_revoke($1,$2,$3,$4,$5,$6)")
            .bind(occupancy.room_id)
            .bind(occupancy.occupant_incarnation)
            .bind(occupancy.occupancy_epoch)
            .bind(occupancy.connection_uuid)
            .bind(occupancy.connection_epoch)
            .bind(clear_role)
            .fetch_one(connection)
            .await?;
    Ok(changed == Some(true))
}

/// Revoke every live occupancy of a room under its journalled destroy or
/// locked-expiry operation.
pub(crate) async fn revoke_room_occupancies(
    connection: &mut PgConnection,
    room_id: Uuid,
    operation_id: Uuid,
) -> Result<Vec<PgRow>> {
    Ok(
        sqlx::query("SELECT * FROM northstar_cluster_muc_occupancy_revoke_room($1,$2)")
            .bind(room_id)
            .bind(operation_id)
            .fetch_all(connection)
            .await?,
    )
}
