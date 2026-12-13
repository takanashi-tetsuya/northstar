//! IQ requests addressed to the conference service itself rather than a room:
//! ping, service discovery, the public room list and unique room names.

use super::*;

pub(super) async fn service_iq(
    state: &impl MucHost,
    request: FederatedIqRequest,
    facts: &MucRequestFacts,
    conference_domain: &str,
    actor_full_jid: &str,
) -> Result<Option<String>> {
    let from = request.stanza.from.as_str();
    let payload = match request.payload {
        FederatedIqPayload::Ping => {
            return Ok(Some(federated_liveness_reply(
                &request.stanza,
                conference_domain,
                actor_full_jid,
            )))
        }
        FederatedIqPayload::DiscoInfo { node: None } => {
            let mut query =
                XmlElement::namespaced("query", "http://jabber.org/protocol/disco#info").child(
                    XmlElement::new("identity")
                        .attr("category", "conference")
                        .attr("type", "text")
                        .attr("name", format!("{} Group Chat", state.server_name())),
                );
            for feature in [
                "http://jabber.org/protocol/disco#info",
                "http://jabber.org/protocol/disco#items",
                "http://jabber.org/protocol/muc",
                "http://jabber.org/protocol/muc#unique",
                "http://jabber.org/protocol/rsm",
                "urn:xmpp:occupant-id:0",
                "urn:xmpp:message-moderate:1",
                "urn:xmpp:message-retract:1",
                "urn:xmpp:message-retract:1#tombstone",
                "urn:xmpp:sid:0",
            ] {
                query.push_child(XmlElement::new("feature").attr("var", feature));
            }
            if state.xmpp_extension_enabled(northstar_xep_0313::XEP_ID) {
                query.push_child(
                    XmlElement::new("feature").attr("var", northstar_xep_0313::DISCO_FEATURE_MAM),
                );
                query.push_child(
                    XmlElement::new("feature")
                        .attr("var", northstar_xep_0313::DISCO_FEATURE_MAM_EXTENDED),
                );
            }
            if state.xmpp_extension_enabled(northstar_xep_0199::XEP_ID) {
                query.push_child(
                    XmlElement::new("feature").attr("var", northstar_xep_0199::NAMESPACE),
                );
            }
            query.finish()
        }
        FederatedIqPayload::DiscoInfo { node: Some(_) } => {
            return Ok(federated_error(
                &request.stanza,
                from,
                "cancel",
                "item-not-found",
            ));
        }
        FederatedIqPayload::DiscoInfoError => {
            return Ok(federated_error(
                &request.stanza,
                from,
                "modify",
                "bad-request",
            ));
        }
        FederatedIqPayload::DiscoItems(disco) if disco.node.is_none() => {
            let page = match state
                .muc_service()
                .federated_public_room_page(
                    disco.after.as_deref(),
                    disco.before.as_ref().map(|value| value.as_deref()),
                    disco.max,
                )
                .await?
            {
                Some(page) => page,
                None => {
                    return Ok(federated_error(
                        &request.stanza,
                        from,
                        "cancel",
                        "item-not-found",
                    ));
                }
            };
            let mut query =
                XmlElement::namespaced("query", "http://jabber.org/protocol/disco#items");
            for room in &page.rooms {
                query.push_child(
                    XmlElement::new("item")
                        .attr("jid", format!("{}@{}", room.localpart, conference_domain))
                        .attr("name", room.title.as_deref().unwrap_or(&room.localpart)),
                );
            }
            query.push_validated_fragment(&northstar_xml_builder::disco::disco_rsm_result(
                page.rooms.first().map(|room| room.localpart.as_str()),
                page.rooms.last().map(|room| room.localpart.as_str()),
                page.first_index,
                page.total,
            ))?;
            query.finish()
        }
        FederatedIqPayload::DiscoItemsError(condition) => {
            return Ok(federated_error(&request.stanza, from, "modify", condition));
        }
        FederatedIqPayload::Unique => {
            XmlElement::namespaced("unique", "http://jabber.org/protocol/muc#unique")
                .text(facts.id.simple().to_string())
                .finish()
        }
        _ => {
            return Ok(federated_error(
                &request.stanza,
                from,
                "cancel",
                "feature-not-implemented",
            ));
        }
    };
    Ok(Some(federated_iq_result(
        &request.stanza,
        conference_domain,
        actor_full_jid,
        &payload,
    )))
}
