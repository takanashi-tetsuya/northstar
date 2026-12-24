//! Bind the S2S inbound router to the node's application services and context adapters.

use crate::node::ServerNode;
use anyhow::Result;
use northstar_federation_core::wire::{s2s_stanza_error, StanzaErrorCondition, StanzaErrorType};
use northstar_federation_core::InboundMessageOrigin;
use northstar_message_core::processing_policy::{
    classify_message_effects, validation_refusal, MessageDirection, MessageEffects,
};
use northstar_message_core::DirectPostCommitMode;
use northstar_pubsub_application::profile::PublicVCard;
use northstar_roster_core::PresenceAccount;
use northstar_s2s::inbound_host::{InboundHost, InboundPepRequest, PubSubReply};
use northstar_stream::local_routes::session::OnlineSession;
use northstar_xmpp_types::jid::CanonicalJid;
use roxmltree::Node;
use std::{future::Future, sync::Arc};
use uuid::Uuid;

impl InboundHost for ServerNode {
    fn local_domain(&self) -> &str {
        &self.config.domain
    }

    fn island_mode_enabled(&self) -> bool {
        self.federation.federation_write_policy.enabled()
    }

    fn federation_entity_allowed(&self, entity: &str) -> bool {
        ServerNode::federation_entity_allowed(self, entity)
    }

    fn s2s_component_domain_configured(&self, domain: &str) -> bool {
        self.config.component_domain_configured(domain)
    }

    fn s2s_ping_route_enabled(&self) -> bool {
        self.config.s2s_ping_route_enabled()
    }

    fn s2s_ping_feature_enabled(&self) -> bool {
        self.config
            .xmpp_extension_enabled(northstar_xep_0199::XEP_ID)
    }

    async fn send_to_component(&self, domain: &str, stanza: String) -> bool {
        self.federation
            .federation_outbox
            .admit(northstar_federation_core::FederationAdmission::server_assigned(domain, stanza))
            .await
            .is_admitted()
    }

    async fn federated_mix_iq(
        self: Arc<Self>,
        authenticated_domain: &str,
        connection_id: Uuid,
        raw: String,
    ) -> Result<bool> {
        let credential = self.federated_mix_peer_credential(connection_id);
        northstar_mix_xmpp::federated_mix_iq(self, authenticated_domain, credential, raw).await
    }

    async fn federated_mix_message(
        self: Arc<Self>,
        authenticated_domain: &str,
        connection_id: Uuid,
        raw: String,
    ) -> Result<bool> {
        let credential = self.federated_mix_peer_credential(connection_id);
        northstar_mix_xmpp::federated_mix_message(self, authenticated_domain, credential, raw).await
    }

    async fn federated_mix_presence(
        self: Arc<Self>,
        authenticated_domain: &str,
        raw: String,
    ) -> Result<bool> {
        northstar_mix_xmpp::federated_mix_presence(self, authenticated_domain, raw).await
    }

    async fn federated_muc_presence(
        &self,
        authenticated_domain: &str,
        connection_id: Uuid,
        root: Node<'_, '_>,
        raw: &str,
    ) -> Result<Option<String>> {
        northstar_muc_xmpp::federated_muc::federated_muc_presence(
            self,
            authenticated_domain,
            connection_id,
            root,
            raw,
        )
        .await
    }

    async fn federated_muc_message(
        &self,
        authenticated_domain: &str,
        connection_id: Uuid,
        root: Node<'_, '_>,
        raw: &str,
    ) -> Result<Option<String>> {
        northstar_muc_xmpp::federated_muc::federated_muc_message(
            self,
            authenticated_domain,
            connection_id,
            root,
            raw,
        )
        .await
    }

    async fn federated_muc_iq(
        &self,
        authenticated_domain: &str,
        connection_id: Uuid,
        root: Node<'_, '_>,
        raw: &str,
    ) -> Result<Option<String>> {
        northstar_muc_xmpp::federated_muc::federated_muc_iq(
            self,
            authenticated_domain,
            connection_id,
            root,
            raw,
        )
        .await
    }

    async fn handle_pubsub_authorization_response(
        &self,
        from: &str,
        root: Node<'_, '_>,
    ) -> Result<()> {
        northstar_pubsub_xmpp::pubsub::handle_authorization_response(self, from, root, None).await
    }

    async fn route_inbound_message(
        &self,
        root: Node<'_, '_>,
        raw: &str,
        from: &str,
        to: &str,
        authenticated_domain: &str,
        origin: InboundMessageOrigin,
    ) -> Result<Option<String>> {
        if let Some(target) = CanonicalJid::parse(to)
            .ok()
            .filter(|jid| self.s2s_component_domain_configured(jid.domainpart()))
        {
            let domain = target.domainpart();
            return Ok(route_component_message(
                root,
                northstar_message_core::validation::validate_routed_message(
                    root,
                    &self.config.xmpp_extensions,
                ),
                self.message.message_service().direct_mode() == DirectPostCommitMode::Live,
                self.send_to_component(domain, raw.to_owned()),
                northstar_s2s::outbound::send_volatile_on_authenticated_route(
                    self,
                    authenticated_domain,
                    domain,
                    raw.to_owned(),
                ),
            )
            .await);
        }
        northstar_message_xmpp::federated_message::route_inbound_message(
            self,
            root,
            raw,
            from,
            to,
            authenticated_domain,
            origin,
        )
        .await
    }

    async fn route_inbound_presence(
        &self,
        root: Node<'_, '_>,
        raw: &str,
        from: &str,
        to: &str,
        connection_id: Uuid,
        verified_peer: &str,
    ) -> Result<Option<String>> {
        northstar_roster_xmpp::federated_presence::route_inbound_presence(
            self,
            root,
            raw,
            from,
            to,
            connection_id,
            verified_peer,
        )
        .await
    }

    async fn find_enabled_presence_user(&self, username: &str) -> Result<Option<PresenceAccount>> {
        self.roster
            .presence_service()
            .find_enabled_user(username)
            .await
    }

    async fn is_blocked_for_account(
        &self,
        account_id: Uuid,
        account_bare: &str,
        from: &str,
    ) -> Result<bool> {
        self.roster
            .presence_service()
            .is_blocked_for_account(account_id, account_bare, from)
            .await
    }

    async fn shares_presence(&self, account_id: Uuid, contact: &str) -> Result<bool> {
        self.roster
            .presence_service()
            .shares_presence(account_id, contact)
            .await
    }

    async fn handle_federated_caps_response(
        &self,
        id: &str,
        kind: &str,
        root: Node<'_, '_>,
        raw: &str,
    ) -> bool {
        northstar_stream::protocol::caps::handle_federated_caps_response(self, id, kind, root, raw)
            .await
    }

    async fn handle_push_delivery_response(
        &self,
        id: &str,
        kind: &str,
        from: &str,
    ) -> Result<bool> {
        northstar_stream::protocol::misc::handle_push_delivery_response(self, id, kind, from).await
    }

    fn cached_disco_result(&self, id: &str, to: &str, node: Option<&str>) -> Option<String> {
        northstar_stream::protocol::caps::cached_disco_result(self, id, to, node)
    }

    fn sessions_for(&self, jid: &str) -> Vec<OnlineSession> {
        self.session.live().sessions().sessions_for(jid)
    }

    fn session_entries_for(&self, jid: &str) -> Vec<(String, OnlineSession)> {
        self.session.live().sessions().session_entries_for(jid)
    }

    async fn s2s_remote_recipient_route_exists(&self, to: &str) -> bool {
        self.cluster.s2s_remote_recipient_route_exists(to).await
    }

    async fn route_s2s_iq_request_remote(&self, to: &str, raw: &str, bare_target: bool) -> bool {
        self.cluster
            .route_s2s_iq_request_remote(to, raw, bare_target)
            .await
    }

    async fn public_vcard(&self, username: &str) -> Result<PublicVCard> {
        self.pubsub.profile_service().public_vcard(username).await
    }

    async fn handle_pubsub_request(
        &self,
        from: &str,
        kind: &str,
        child: Node<'_, '_>,
        connection_id: Uuid,
    ) -> Result<PubSubReply> {
        // A remote actor presents its connection's peer-domain credential
        // (migration 0249).
        let credential = self.federated_pubsub_peer_credential(connection_id);
        northstar_pubsub_xmpp::pubsub::handle_request(self, from, kind, child, credential.as_ref())
            .await
            .map(inbound_pubsub_reply)
    }

    async fn pubsub_disco_info(&self, from: &str, node: Option<&str>) -> Result<PubSubReply> {
        northstar_pubsub_xmpp::pubsub::federated_disco_info(self, from, node)
            .await
            .map(inbound_pubsub_reply)
    }

    async fn pubsub_disco_items(&self, from: &str, child: Node<'_, '_>) -> Result<PubSubReply> {
        northstar_pubsub_xmpp::pubsub::federated_disco_items(self, from, child)
            .await
            .map(inbound_pubsub_reply)
    }

    async fn federated_pep_items(&self, request: InboundPepRequest<'_, '_>) -> Result<String> {
        northstar_pubsub_xmpp::federated_pep::federated_pep_items(
            self,
            request.owner_name,
            request.full_target,
            request.child,
            request.id,
            request.to,
            request.from,
        )
        .await
    }

    async fn federated_pep_subscription(
        &self,
        request: InboundPepRequest<'_, '_>,
    ) -> Result<String> {
        northstar_pubsub_xmpp::federated_pep::federated_pep_subscription(
            self,
            request.owner_name,
            request.full_target,
            request.child,
            request.id,
            request.to,
            request.from,
            self.federated_pubsub_peer_credential(request.connection_id),
        )
        .await
    }

    async fn pep_disco_info(
        &self,
        owner_username: &str,
        from: &str,
        node: Option<&str>,
    ) -> Result<Option<String>> {
        northstar_pubsub_xmpp::pep::federated_pep_disco_info(self, owner_username, from, node).await
    }

    async fn pep_disco_items(
        &self,
        owner_username: &str,
        from: &str,
        node: Option<&str>,
    ) -> Result<Option<String>> {
        northstar_pubsub_xmpp::pep::federated_pep_disco_items(self, owner_username, from, node)
            .await
    }
}

async fn route_component_message(
    root: Node<'_, '_>,
    validation: std::result::Result<(), &'static str>,
    healthy: bool,
    enqueue: impl Future<Output = bool>,
    send_volatile: impl Future<Output = bool>,
) -> Option<String> {
    if let Err(condition) = validation {
        return (root.attribute("type") != Some("error")).then(|| {
            let (kind, condition) = validation_refusal(condition);
            s2s_stanza_error(root, kind, condition)
        });
    }
    let effects = classify_message_effects(root, MessageDirection::Component { healthy });
    if matches!(effects, MessageEffects::Persist { .. }) {
        return (!enqueue.await).then(|| {
            s2s_stanza_error(
                root,
                StanzaErrorType::Cancel,
                StanzaErrorCondition::ServiceUnavailable,
            )
        });
    }
    if send_volatile.await {
        return None;
    }
    effects
        .volatile_route_refusal()
        .map(|(kind, condition)| s2s_stanza_error(root, kind, condition))
}

fn inbound_pubsub_reply(reply: northstar_pubsub_xmpp::pubsub::PubSubReply) -> PubSubReply {
    use northstar_pubsub_xmpp::pubsub::PubSubReply as Reply;

    match reply {
        Reply::Result(payload) => PubSubReply::Result(payload),
        Reply::Error(condition) => PubSubReply::Error(condition),
        Reply::ExtendedError(error) => PubSubReply::ExtendedError(error),
    }
}

#[cfg(test)]
#[path = "s2s_inbound_tests.rs"]
mod tests;

#[cfg(test)]
mod processing_policy_tests;

impl ServerNode {
    /// The peer-domain credential of an inbound S2S or component connection,
    /// presented for a remote PubSub or PEP actor (migration 0249).
    fn federated_pubsub_peer_credential(
        &self,
        connection_id: Uuid,
    ) -> Option<northstar_pubsub_core::PubSubActorCredential> {
        self.auth
            .peer_credentials
            .credential(connection_id)
            .map(northstar_pubsub_core::PubSubActorCredential::new)
    }

    /// As [`Self::federated_pubsub_peer_credential`], for a remote MIX actor.
    fn federated_mix_peer_credential(
        &self,
        connection_id: Uuid,
    ) -> Option<northstar_room_application::mix_service::MixActorCredential> {
        self.auth
            .peer_credentials
            .credential(connection_id)
            .map(northstar_room_application::mix_service::MixActorCredential::new)
    }
}
