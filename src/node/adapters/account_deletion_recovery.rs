//! Root bindings for auth-owned account deletion and recovery.

use crate::node::{
    adapters::account_teardown_runtime::AccountTeardownRuntime,
    adapters::roster_removal_presence::RemovalPresenceRoutes,
    adapters::session_cleanup_sm_revoker::SessionCleanupSmRevoker, session_entries_for_in,
    OnlineSession, ServerNode,
};
use anyhow::Result;
use dashmap::DashMap;
use northstar_auth_xmpp::account_deletion::{
    AccountDeletionRecoveryContext, AccountDeletionRecoveryPorts,
};
use northstar_cluster::{ClusterManager, ClusterNodeDelivery};
use northstar_roster_core::{
    DeletedAccountFanoutPorts, LocalRosterContact, PresenceAccount, RosterChange, RosterVersion,
    SubscriptionCancellation,
};
use northstar_roster_xmpp::deleted_account::DeletedAccountDelivery;
use northstar_roster_xmpp::roster_push::{RosterPushDelivery, RosterPushDeliveryPorts};
use northstar_workflows::account_repository::WorkflowAccountRepository;
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

mod roster_routes;

pub(crate) struct RosterPushDeliveryAdapters {
    sessions: Arc<DashMap<String, OnlineSession>>,
    cluster: ClusterManager,
    sender: ClusterNodeDelivery,
}

impl RosterPushDeliveryPorts for RosterPushDeliveryAdapters {
    type LocalSession = OnlineSession;

    fn local_sessions(&self, jid: &str) -> Vec<(String, OnlineSession)> {
        session_entries_for_in(&self.sessions, jid)
    }

    async fn send_roster_push(
        &self,
        node_id: &str,
        account: &str,
        owner: (Uuid, i64),
        routes: &BTreeMap<String, Uuid>,
        version: RosterVersion,
        pushes: (&str, Option<&str>),
    ) -> Result<bool> {
        self.sender
            .send_roster_push(node_id, account, owner, routes, version, pushes)
            .await
    }
}

/// The node's delivery of a committed account deletion's local fanout.
pub(crate) type NodeDeletedAccountDelivery =
    DeletedAccountDelivery<RemovalPresenceRoutes, RosterPushDeliveryAdapters>;

pub(crate) struct AccountDeletionRecoveryAdapters {
    sm: SessionCleanupSmRevoker,
    fanout: NodeDeletedAccountDelivery,
    teardown: AccountTeardownRuntime,
}

impl ServerNode {
    pub(crate) fn roster_push_delivery(&self) -> RosterPushDelivery<RosterPushDeliveryAdapters> {
        RosterPushDelivery::new(
            RosterPushDeliveryAdapters {
                sessions: Arc::clone(self.session.live().sessions()),
                cluster: self.cluster.clone(),
                sender: self.cluster.node_delivery(),
            },
            Arc::clone(&self.metrics.post_accept_side_effect_failures_total),
            self.config.domain.clone(),
        )
    }

    pub(crate) fn deleted_account_delivery(&self) -> NodeDeletedAccountDelivery {
        DeletedAccountDelivery::new(self.removal_presence_routes(), self.roster_push_delivery())
    }

    pub(crate) fn account_deletion_recovery_context(
        &self,
    ) -> AccountDeletionRecoveryContext<WorkflowAccountRepository, AccountDeletionRecoveryAdapters>
    {
        AccountDeletionRecoveryContext::new(
            self.auth.account_service.clone(),
            AccountDeletionRecoveryAdapters {
                sm: self.session_cleanup_sm_revoker(),
                fanout: self.deleted_account_delivery(),
                teardown: self.account_teardown_runtime(),
            },
            Arc::clone(&self.metrics),
            self.config.domain.clone(),
        )
    }
}

impl DeletedAccountFanoutPorts for AccountDeletionRecoveryAdapters {
    async fn deliver_cancellation(
        &self,
        account: &PresenceAccount,
        contact: &LocalRosterContact,
        kind: SubscriptionCancellation,
    ) {
        self.fanout
            .deliver_cancellation(account, contact, kind)
            .await;
    }

    async fn push_roster_change(&self, contact: &LocalRosterContact, change: &RosterChange) {
        self.fanout.push_roster_change(contact, change).await;
    }
}

impl AccountDeletionRecoveryPorts for AccountDeletionRecoveryAdapters {
    async fn revoke_sm(&self, user_id: Uuid) -> Result<usize> {
        self.sm.revoke_user_with_teardown(user_id).await
    }

    async fn disconnect_account(&self, user_id: Uuid, bare_jid: &str) {
        self.teardown.disconnect_account(user_id, bare_jid).await;
    }
}
