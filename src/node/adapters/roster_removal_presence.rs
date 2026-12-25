//! Node-owned routes for roster-removal presence delivery.

use crate::node::adapters::local_session::privacy_allows_session_in;
use crate::node::adapters::suspended_streams::SuspendedStreams;
use crate::node::{session_entries_for_in, OnlineSession, ServerNode};
use anyhow::Result;
use dashmap::DashMap;
use northstar_cluster::ClusterManager;
use northstar_message_application::messaging::MessageService;
use northstar_roster_application::privacy::PrivacyStanzaKind;
use northstar_roster_core::ClusterPresenceAuthority;
use northstar_roster_xmpp::roster_push::RosterRemovalPresenceRoutes;
use northstar_workflows::message_repository::PostgresMessageRepository;
use std::sync::Arc;

/// This node's live sessions under each resource's privacy selection, then
/// the cluster's exact remote routes.
pub(crate) struct RemovalPresenceRoutes {
    sessions: Arc<DashMap<String, OnlineSession>>,
    message: MessageService<PostgresMessageRepository>,
    cluster: ClusterManager,
    suspended: SuspendedStreams,
}

impl ServerNode {
    pub(crate) fn removal_presence_routes(&self) -> RemovalPresenceRoutes {
        RemovalPresenceRoutes {
            sessions: Arc::clone(self.session.live().sessions()),
            message: self.message.message_service.clone(),
            cluster: self.cluster.clone(),
            suspended: self.suspended_streams(),
        }
    }
}

northstar_stream::delegate_away_streams!(RemovalPresenceRoutes, suspended);

impl RosterRemovalPresenceRoutes for RemovalPresenceRoutes {
    fn removal_presence_sessions(&self, target_bare: &str) -> Vec<(String, OnlineSession)> {
        session_entries_for_in(&self.sessions, target_bare)
    }

    async fn removal_presence_privacy_allows(
        &self,
        session: &OnlineSession,
        owner_bare: &str,
        kind: PrivacyStanzaKind,
    ) -> Result<bool> {
        privacy_allows_session_in(&self.message, session, owner_bare, kind).await
    }

    async fn route_remote_removal_presence(
        &self,
        target_bare: &str,
        stanza: &str,
        authority: ClusterPresenceAuthority,
    ) {
        self.cluster
            .route_remote_roster_removal_presence(target_bare, stanza, authority)
            .await;
    }
}
