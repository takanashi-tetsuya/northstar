//! Read-only credential authority for the cluster maintenance safety sweep.
//! Local route cancellation remains with the cluster worker; the account
//! states and device epochs it decides on come from one database snapshot
//! (C8-12).

use anyhow::Result;
use std::{collections::HashMap, future::Future};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub struct SessionAuthoritySnapshot {
    pub user_id: Uuid,
    pub auth_generation: crate::AuthGeneration,
    pub device_id: Option<Uuid>,
    pub device_epoch: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct AccountAuthState {
    pub auth_generation: crate::AuthGeneration,
    pub is_disabled: bool,
}

/// One coherent view of the credential authority of a batch of sessions.
/// Absent accounts and devices without a published epoch are left out.
#[derive(Clone, Default)]
pub struct SessionAuthorityProjection {
    pub accounts: HashMap<Uuid, AccountAuthState>,
    pub device_epochs: HashMap<(Uuid, Uuid), i64>,
}

pub trait SessionAuthoritySweepRepository: Send + Sync {
    /// Read the state of every account in `user_ids` and the published epoch
    /// of every device in `agents` from one snapshot.
    fn authority_projection(
        &self,
        user_ids: &[Uuid],
        agents: &[(Uuid, Uuid)],
    ) -> impl Future<Output = Result<SessionAuthorityProjection>> + Send;
}

/// Why a live session no longer holds its credential authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StaleAuthority {
    /// The account is missing or disabled, or its credential generation
    /// changed.
    Credential,
    /// The device has no published epoch, or a later login of the same device
    /// published a newer one.
    ReplacedDevice,
}

pub struct SessionAuthoritySweepService<R> {
    repository: R,
}

impl<R: SessionAuthoritySweepRepository> SessionAuthoritySweepService<R> {
    pub fn new(repository: R) -> Self {
        Self { repository }
    }

    /// Classify every session against one authority projection, preserving
    /// the input order so callers can fence exact routes. A credential change
    /// takes precedence over a replaced device. Only sessions carrying both a
    /// device ID and an epoch are checked for replacement; a newer local epoch
    /// is valid. A failed read decides nothing: the sweep is retried whole.
    pub async fn stale_sessions(
        &self,
        sessions: &[SessionAuthoritySnapshot],
    ) -> Result<Vec<Option<StaleAuthority>>> {
        if sessions.is_empty() {
            return Ok(Vec::new());
        }
        let mut user_ids = sessions
            .iter()
            .map(|session| session.user_id)
            .collect::<Vec<_>>();
        user_ids.sort_unstable();
        user_ids.dedup();
        let mut agents = sessions
            .iter()
            .filter_map(|session| {
                session
                    .device_id
                    .zip(session.device_epoch)
                    .map(|(device_id, _)| (session.user_id, device_id))
            })
            .collect::<Vec<_>>();
        agents.sort_unstable();
        agents.dedup();
        let projection = self
            .repository
            .authority_projection(&user_ids, &agents)
            .await?;
        Ok(sessions
            .iter()
            .map(|session| {
                let credential_stale =
                    projection
                        .accounts
                        .get(&session.user_id)
                        .is_none_or(|state| {
                            state.is_disabled || state.auth_generation != session.auth_generation
                        });
                let device_replaced = session.device_id.zip(session.device_epoch).is_some_and(
                    |(device_id, epoch)| {
                        projection
                            .device_epochs
                            .get(&(session.user_id, device_id))
                            .is_none_or(|current| epoch < *current)
                    },
                );
                if credential_stale {
                    Some(StaleAuthority::Credential)
                } else if device_replaced {
                    Some(StaleAuthority::ReplacedDevice)
                } else {
                    None
                }
            })
            .collect())
    }
}

#[cfg(test)]
mod tests;
