use crate::away_presence::{away_owners, away_recipients, away_route};
use crate::exact_presence::PresenceEffect;
use crate::PresenceDeliveryHost;
use anyhow::Result;
use northstar_roster_application::PolicyDirection;
use northstar_roster_core::{PresenceAccount, RosterActor};
use northstar_xml_builder::XmlElement;

/// Shows `recipient` that the resources of `owner` went offline, after it lost its
/// subscription to them (RFC 6121 sections 3.2.1 and 3.3.3).
pub async fn withdraw_presence<H: PresenceDeliveryHost>(
    host: &H,
    owner: &PresenceAccount,
    owner_bare: &str,
    recipient: &PresenceAccount,
    recipient_bare: &str,
) -> Result<()> {
    if owner.id == recipient.id {
        return Ok(());
    }
    let mut sources = host
        .capture_presence_routes(owner_bare, owner, true)
        .await?;
    let connections: Vec<_> = sources
        .iter()
        .map(|route| route.exact.connection_id)
        .collect();
    let away = away_owners(host, owner_bare, &connections).await;
    sources.extend(away.iter().map(away_route));
    if sources.is_empty() {
        return Ok(());
    }
    let mut recipients = host
        .capture_presence_routes(recipient_bare, recipient, true)
        .await?;
    let away = away_recipients(host, &[recipient_bare], recipients.iter(), owner_bare, true).await;
    recipients.extend(away);
    for source in sources {
        let source = RosterActor {
            account_id: source.exact.account_id,
            auth_generation: source.exact.auth_generation,
            connection_id: source.exact.connection_id,
            full_jid: source.exact.full_jid,
        };
        let stanza = XmlElement::namespaced("presence", "jabber:client")
            .attr("from", &source.full_jid)
            .attr("to", recipient_bare)
            .attr("type", "unavailable")
            .finish();
        for route in &recipients {
            // Another node screens its own resources; a contact that blocks the account
            // already saw it go offline.
            if route.exact.node_id.is_none()
                && !host
                    .presence_service()
                    .read_communication_policy(
                        &route.policy(&source.full_jid, PolicyDirection::Inbound),
                    )
                    .await?
                    .allows()
            {
                continue;
            }
            host.send_presence_route(&source, route, &stanza, PresenceEffect::Withdrawal, true)
                .await?;
        }
    }
    Ok(())
}
