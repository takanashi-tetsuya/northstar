use super::current::cluster_authority;
use crate::away_presence::offer_presence;
use crate::PresenceDeliveryHost;
use anyhow::Result;
use northstar_roster_application::privacy::PrivacyStanzaKind;
use northstar_roster_core::PresenceAccount;
use northstar_stream::away_streams::open_connections;
use northstar_stream::local_routes::pending_subscription::{
    deliver_pending_subscription, LiveSubscription, PendingSubscriptionKey,
};
use northstar_xml_builder::rewrite::set_to;
use std::sync::atomic::Ordering;

/// The node side of `RosterSessionHost::deliver_subscription_presence`.
pub async fn deliver_subscription_presence<H: PresenceDeliveryHost>(
    host: &H,
    owner: &PresenceAccount,
    recipient: &PresenceAccount,
    owner_bare: &str,
    recipient_bare: &str,
    stanza: &str,
    pending: Option<PendingSubscriptionKey>,
) -> Result<()> {
    let sessions = host.session_entries_for(recipient_bare);
    // RFC 6121 subscription-related presence is delivered to
    // available resources independently of roster interest.
    // `roster_requested` gates roster pushes only; using it here
    // can drop the approval on the exact resource that just sent
    // the subscription request after reconnecting.
    let targets = sessions.iter().filter(|(_, session)| {
        session.user_id == recipient.id
            && session.auth_generation == recipient.auth_generation
            && session.available.load(Ordering::Acquire)
    });
    let live = LiveSubscription::record(stanza);
    for (target_full, session) in targets {
        let epoch = session.availability_generation.load(Ordering::Acquire);
        if host
            .privacy_allows_session(session, owner_bare, PrivacyStanzaKind::PresenceIn)
            .await?
        {
            let delivery = set_to(stanza, target_full);
            if let Some(key) = &pending {
                deliver_pending_subscription(session, epoch, key.clone(), live.clone(), || {
                    host.send_presence_if_owner_current(
                        target_full,
                        session,
                        recipient.id,
                        recipient.auth_generation,
                        &session.sender,
                        &delivery,
                    )
                });
            } else {
                let _ = session.sender.try_send(delivery);
            }
        }
    }
    host.route_presence_subscription_remote(
        recipient_bare,
        stanza,
        cluster_authority(owner, recipient),
    )
    .await;
    let connections = open_connections(&sessions);
    offer_presence(host, recipient_bare, &connections, owner_bare, stanza).await;
    Ok(())
}

/// The node side of `RosterSessionHost::deliver_subscription_approval`.
pub async fn deliver_subscription_approval<H: PresenceDeliveryHost>(
    host: &H,
    owner: &PresenceAccount,
    recipient: &PresenceAccount,
    owner_bare: &str,
    recipient_bare: &str,
    approved: &str,
    skip_full: Option<&str>,
) -> Result<()> {
    let current = skip_full;
    let sessions = host.session_entries_for(recipient_bare);
    for (jid, session) in sessions.iter().filter(|(_, session)| {
        session.user_id == recipient.id
            && session.auth_generation == recipient.auth_generation
            && session.available.load(Ordering::Acquire)
    }) {
        if current != Some(jid.as_str())
            && host
                .privacy_allows_session(session, owner_bare, PrivacyStanzaKind::PresenceIn)
                .await?
        {
            let _ = session.sender.try_send(approved.to_owned());
        }
    }
    host.route_presence_subscription_remote(
        recipient_bare,
        approved,
        cluster_authority(owner, recipient),
    )
    .await;
    let connections = open_connections(&sessions);
    offer_presence(host, recipient_bare, &connections, owner_bare, approved).await;
    Ok(())
}
