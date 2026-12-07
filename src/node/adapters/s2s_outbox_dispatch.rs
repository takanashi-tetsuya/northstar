//! Builds the federation outbox drain's view of the node. Given-up stanzas bounce through
//! `S2sHost::route_outbox_bounce`, the node's ordinary inbound router.

use crate::node::ServerNode;
use northstar_federation_postgres::dispatch_repository::PostgresS2sOutboxDispatchRepository;
use northstar_s2s::outbox::{S2sOutboxDispatchContext, S2sOutboxFailureEffects};
use std::sync::Arc;

impl ServerNode {
    pub(crate) fn s2s_outbox_failure_effects(
        &self,
    ) -> S2sOutboxFailureEffects<PostgresS2sOutboxDispatchRepository> {
        S2sOutboxFailureEffects {
            service: self.federation.s2s_outbox_dispatch_service.clone(),
            connection_failure: Arc::clone(&self.metrics.federation_failures_total),
            lease_lost: Arc::clone(&self.metrics.s2s_outbox_lease_lost_total),
            delivered: Arc::clone(&self.metrics.federation_outbound_deliveries_total),
            permanent_failure: Arc::clone(&self.metrics.s2s_outbox_permanent_failures_total),
            expired: Arc::clone(&self.metrics.s2s_outbox_expired_total),
            retry: Arc::clone(&self.metrics.s2s_outbox_retries_total),
        }
    }

    pub(crate) fn s2s_outbox_dispatch_context(
        &self,
    ) -> S2sOutboxDispatchContext<PostgresS2sOutboxDispatchRepository> {
        S2sOutboxDispatchContext {
            failure: self.s2s_outbox_failure_effects(),
            registry: Arc::clone(&self.federation.s2s_connection_registry),
            island: Arc::clone(&self.federation.federation_write_policy),
            policy: self.federation.effective_policy.clone(),
            component_domains: self.configured_component_domains(),
            local_domain: self.config.domain.clone(),
        }
    }
}
