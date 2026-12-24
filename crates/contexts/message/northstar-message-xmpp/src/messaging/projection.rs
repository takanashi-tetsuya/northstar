//! The projections one validated original yields for its archives and its live delivery.

use super::*;

/// One validated original. Every message of a client needs an admission; there
/// is no payload that a sender could use to go around the budget.
pub struct OriginalDirectMessage<'a> {
    pub actor_id: uuid::Uuid,
    pub sender: &'a str,
    pub target: &'a str,
    pub message_type: &'a str,
    pub routed_raw: &'a str,
    pub origin_id: Option<String>,
    pub stanza_id: Option<&'a str>,
    /// A receipt that the client sent by itself, see [`is_delivery_receipt`].
    pub is_receipt: bool,
    /// The stanza that the admission of this message covers.
    pub admission_payload: String,
}

impl<'a> OriginalDirectMessage<'a> {
    pub fn capture(
        root: Node<'a, '_>,
        actor_id: uuid::Uuid,
        sender: &'a str,
        target: &'a str,
        routed_raw: &'a str,
    ) -> Self {
        Self {
            actor_id,
            sender,
            target,
            message_type: root.attribute("type").unwrap_or("normal"),
            routed_raw,
            origin_id: direct_origin_id(root),
            stanza_id: root.attribute("id"),
            is_receipt: is_delivery_receipt(root),
            admission_payload: set_root_attribute(
                &set_from(routed_raw, bare_jid(sender)),
                "to",
                target,
            ),
        }
    }
    /// The identity under which the admission remembers this message for
    /// hours, to suppress a repetition. An account has a limited number of
    /// these records. Receipts take none: others decide how many a client
    /// sends, and could use up all records of the account.
    pub fn admission_origin_id(&self) -> Option<&str> {
        self.origin_id.as_deref().filter(|_| !self.is_receipt)
    }
    pub fn project_local<'b>(
        &'b self,
        authority: LocalProjectionAuthority<'b>,
        encrypted: bool,
        retraction: Option<&str>,
    ) -> LocalOriginalProjection<'a, 'b> {
        // These transformations stay at their original local preparation point,
        // after generated stanza IDs and before the route is prepared.
        let rewritten = set_from(self.routed_raw, self.sender);
        let routed = strip_stanza_ids_by_domain(&rewritten, authority.domain);
        let sender_archive = add_stanza_id(
            &rewritten,
            bare_jid(self.sender),
            authority.sender_stable_id,
        );
        let recipient_delivery = if authority.recipient_id == self.actor_id {
            sender_archive.clone()
        } else {
            add_stanza_id(
                &routed,
                authority.recipient_bare,
                authority.recipient_stable_id,
            )
        };
        let archive = |stanza: &str| {
            if encrypted {
                if let Some(target) = retraction {
                    encrypted_retraction_archive_stanza(stanza, target)
                } else {
                    encrypted_archive_stanza(stanza)
                }
            } else {
                stanza.to_owned()
            }
        };
        let sender_archive_stanza = archive(&sender_archive);
        let recipient_archive_stanza = archive(&recipient_delivery);
        LocalOriginalProjection {
            source: self,
            authority,
            encrypted,
            rewritten,
            sender_archive,
            recipient_delivery,
            sender_archive_stanza,
            recipient_archive_stanza,
        }
    }
}

pub struct LocalProjectionAuthority<'a> {
    pub recipient_id: uuid::Uuid,
    pub recipient_bare: &'a str,
    pub sender_stable_id: uuid::Uuid,
    pub recipient_stable_id: uuid::Uuid,
    pub domain: &'a str,
}

pub struct LocalOriginalProjection<'source, 'a> {
    pub source: &'a OriginalDirectMessage<'source>,
    pub authority: LocalProjectionAuthority<'a>,
    pub encrypted: bool,
    pub rewritten: String,
    pub sender_archive: String,
    pub recipient_delivery: String,
    pub sender_archive_stanza: String,
    pub recipient_archive_stanza: String,
}

pub struct DelayedLocalProjection<'source, 'local, 'a> {
    pub local: &'a LocalOriginalProjection<'source, 'local>,
    pub stanza: String,
    pub archive_eligibility: LocalArchiveEligibility,
}

#[derive(Clone, Copy, Default)]
pub struct LocalArchiveEligibility {
    pub sender_eligible: bool,
    pub recipient_eligible: bool,
}

impl<'source, 'local> LocalOriginalProjection<'source, 'local> {
    pub(super) fn archive_projections(
        &self,
    ) -> impl Iterator<Item = (ArchiveDirection, ArchiveWrite<'_>)> + '_ {
        let source = self.source;
        let authority = &self.authority;
        let sender = ArchiveWrite {
            id: authority.sender_stable_id,
            owner_id: source.actor_id,
            peer_jid: source.target,
            stanza: &self.sender_archive_stanza,
            encrypted: self.encrypted,
            stanza_id: source.stanza_id,
        };
        let recipient = ArchiveWrite {
            id: authority.recipient_stable_id,
            owner_id: authority.recipient_id,
            peer_jid: source.sender,
            stanza: &self.recipient_archive_stanza,
            encrypted: self.encrypted,
            stanza_id: source.stanza_id,
        };
        std::iter::once((ArchiveDirection::Outbound, sender)).chain(
            (authority.recipient_id != source.actor_id)
                .then_some((ArchiveDirection::Inbound, recipient)),
        )
    }

    pub(super) fn archive_candidates(
        &self,
        eligibility: LocalArchiveEligibility,
    ) -> Vec<ArchiveCandidate<'_>> {
        self.archive_projections()
            .filter_map(|(direction, projection)| {
                let eligible = match direction {
                    ArchiveDirection::Outbound => eligibility.sender_eligible,
                    ArchiveDirection::Inbound => eligibility.recipient_eligible,
                };
                super::archive_admission::archive_candidate(projection, direction, eligible)
            })
            .collect()
    }

    pub fn delayed(
        &self,
        at: northstar_time::DateTime<northstar_time::Utc>,
        archive_eligibility: LocalArchiveEligibility,
    ) -> DelayedLocalProjection<'source, 'local, '_> {
        DelayedLocalProjection {
            local: self,
            stanza: add_delay_from(&self.recipient_delivery, at, Some(self.authority.domain)),
            archive_eligibility,
        }
    }
}

impl<'source, 'local, 'live> DelayedLocalProjection<'source, 'local, 'live> {
    pub fn bind<'a>(
        &self,
        owner: DirectOperationHandle,
        command: ValidatedPersonalMessage<'a>,
        eligibility: DirectSpoolEligibility,
    ) -> Result<PreparedLocalDirect<'a, 'live>> {
        let source = self.local.source;
        let authority = &self.local.authority;
        let PersonalMessageDestination::Local(destination) = command.destination else {
            anyhow::bail!("prepared direct is not local");
        };
        anyhow::ensure!(
            destination.recipient_id == authority.recipient_id
                && destination.delivery_id == authority.recipient_stable_id
                && destination.encrypted == self.local.encrypted,
            "prepared direct destination mismatch"
        );
        anyhow::ensure!(
            command.archives
                == self
                    .local
                    .archive_candidates(self.archive_eligibility)
                    .as_slice(),
            "prepared direct archive candidates mismatch"
        );
        let admission = PreparationAdmission::Rated(OriginalAdmission {
            actor_id: source.actor_id,
            account_bare: bare_jid(source.sender),
            normalized_target: source.target,
            origin_id: source.admission_origin_id(),
            normalized_payload: &source.admission_payload,
        });
        PreparedLocalDirect::bind(
            owner,
            LocalPreparation {
                actor_id: source.actor_id,
                sender_bare: bare_jid(source.sender),
                sender_full: source.sender,
                target_bare: bare_jid(source.target),
                target_full: source.target,
                message_type: source.message_type,
                live_stanza: &self.local.recipient_delivery,
                origin_id: source.origin_id.as_deref(),
                identity_payload: &self.local.rewritten,
                stored_stanza: &self.stanza,
                admission,
            },
            command,
            eligibility,
            LiveDirectBinding {
                sender: source.sender,
                target: source.target,
                target_bare: bare_jid(source.target),
                message_type: source.message_type,
                stanza: &self.local.recipient_delivery,
                recipient_id: authority.recipient_id,
            },
        )
    }
}

pub fn direct_spool_eligibility(
    stanza_eligible: bool,
    account_default_privacy_permits: bool,
) -> DirectSpoolEligibility {
    if stanza_eligible && account_default_privacy_permits {
        DirectSpoolEligibility::Eligible
    } else {
        DirectSpoolEligibility::LiveOnly
    }
}
