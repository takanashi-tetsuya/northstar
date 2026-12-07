//! The view of the node that drains the durable federation outbox: the dispatch service and its
//! failure telemetry, the routes and policies an envelope is checked against, and the domains the
//! node serves itself. The node builds one per drain or per failure, so a drain sees one
//! consistent policy. A given-up stanza's [`OutboxBounce`] goes back through
//! [`S2sHost::route_outbox_bounce`](crate::host::S2sHost::route_outbox_bounce).

use northstar_federation_application::dispatch::S2sOutboxDispatchService;
use northstar_federation_application::effective_policy::EffectiveFederationPolicy;
use northstar_federation_application::registry::{BidiRouteSnapshot, S2sConnectionRegistry};
use northstar_federation_application::telemetry::OutboundDispositionTelemetry;
use northstar_federation_application::write_policy::FederationWritePolicy;
use northstar_federation_application::FederationEnvelope;
use northstar_federation_core::wire::client_namespace;
use northstar_xml_builder::stanza::StanzaErrorCondition;
use northstar_xmpp_types::jid::prepare_domainpart;
use roxmltree::Document;
use std::sync::{atomic::AtomicU64, Arc};

/// The error for a stanza the outbox gave up on, addressed back to its local sender.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxBounce {
    /// The domain the stanza was for; the error comes from it.
    pub target_domain: String,
    /// The stanza error, in the client namespace.
    pub error: String,
}

impl OutboxBounce {
    /// The bounce for `envelope`, if its admission asked for one and it is not itself an error.
    pub fn for_envelope(
        envelope: &FederationEnvelope,
        condition: StanzaErrorCondition,
    ) -> Option<Self> {
        envelope.bounce_to.as_ref()?;
        Some(Self {
            target_domain: envelope.target_domain.clone(),
            error: delivery_failure_stanza(&envelope.stanza, condition)?,
        })
    }
}

/// What an envelope's delivery failure records: the dispatch service and the disposition
/// counters.
pub struct S2sOutboxFailureEffects<R> {
    pub service: S2sOutboxDispatchService<R>,
    pub connection_failure: Arc<AtomicU64>,
    pub lease_lost: Arc<AtomicU64>,
    pub delivered: Arc<AtomicU64>,
    pub permanent_failure: Arc<AtomicU64>,
    pub expired: Arc<AtomicU64>,
    pub retry: Arc<AtomicU64>,
}

impl<R> S2sOutboxFailureEffects<R> {
    pub fn service(&self) -> &S2sOutboxDispatchService<R> {
        &self.service
    }

    pub fn telemetry(&self) -> OutboundDispositionTelemetry<'_> {
        OutboundDispositionTelemetry::new(
            &self.connection_failure,
            &self.lease_lost,
            &self.delivered,
            &self.permanent_failure,
            &self.expired,
            &self.retry,
        )
    }
}

/// The routes and policies one outbox drain checks its envelopes against.
pub struct S2sOutboxDispatchContext<R> {
    pub failure: S2sOutboxFailureEffects<R>,
    pub registry: Arc<S2sConnectionRegistry>,
    pub island: Arc<FederationWritePolicy>,
    pub policy: EffectiveFederationPolicy,
    pub component_domains: Vec<String>,
    pub local_domain: String,
}

impl<R> S2sOutboxDispatchContext<R> {
    pub fn service(&self) -> &S2sOutboxDispatchService<R> {
        self.failure.service()
    }

    pub fn failure(&self) -> &S2sOutboxFailureEffects<R> {
        &self.failure
    }

    pub fn registry(&self) -> &S2sConnectionRegistry {
        &self.registry
    }

    pub fn component_domains(&self) -> &[String] {
        &self.component_domains
    }

    pub fn local_domain(&self) -> &str {
        &self.local_domain
    }

    pub fn island_mode_enabled(&self) -> bool {
        self.island.enabled()
    }

    pub fn federation_domain_allowed(&self, domain: &str) -> bool {
        self.policy.domain_allowed(domain)
    }

    pub fn federation_entity_allowed(&self, entity: &str) -> bool {
        self.policy.entity_allowed(entity)
    }

    pub fn component_domain_configured(&self, domain: &str) -> bool {
        prepare_domainpart(domain).is_ok_and(|domain| self.component_domains.contains(&domain))
    }

    pub fn bidirectional_route(&self, key: &str) -> Option<BidiRouteSnapshot> {
        self.registry.bidirectional_route(key)
    }
}

/// The stanza error a local sender receives when the outbox gives up on its stanza.
pub fn delivery_failure_stanza(stanza: &str, condition: StanzaErrorCondition) -> Option<String> {
    let client_stanza = client_namespace(stanza);
    let document = Document::parse(&client_stanza).ok()?;
    let root = document.root_element();
    if root.attribute("type") == Some("error") {
        // RFC 6120 section 8.3.1 forbids responding to a stanza error with
        // another stanza error.
        return None;
    }
    Some(northstar_xml_builder::stanza::stanza_error(
        root,
        condition.default_type().as_str(),
        condition.as_str(),
    ))
}
