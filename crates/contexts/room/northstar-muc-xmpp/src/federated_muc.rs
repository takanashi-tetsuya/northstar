//! Federated XEP-0045 room actors.
//!
//! An authenticated S2S domain is an authorization boundary, not a local
//! account. Remote occupants therefore live in the room map with a federated
//! endpoint and use a separate persistent-affiliation table.

use crate::locked_room_expiry::remove_retired_muc_memberships;
use crate::muc::MalformedMucStanza;
use crate::ports::*;
use anyhow::{Context, Result};
use northstar_archive_core::{FederatedMamMetadataCommand, MamMetadataResult};
use northstar_room_application::muc_service::{
    ClusterMucAffiliationSubject, ClusterMucConfigurationOutcome, ClusterMucInviteAuthority,
    ClusterMucJoin, ClusterMucJoinOutcome, ClusterMucPrincipal, ClusterMucRegistrationOutcome,
    ClusterMucTransitionOutcome, DurableMucInviteOutcome, MucActorAuthority, MucActorPrincipal,
    MucConfigUpdate, MucConfigurationOutcome, MucDiscussion, MucDiscussionAdmission,
    MucRetractionKind, MucRetractionMutation, MucRetractionOutcome, MucRoom, MucRoomIncarnation,
    MucSubjectMutation, OfflineStoreOutcome, SerializableMucOccupant,
};
use northstar_room_core::muc_authority::MucOccupancyTransition;
use northstar_room_core::occupancy::{MucOccupant, MucOccupantEndpoint};
use northstar_room_core::stanza::*;
use northstar_xep_0280::should_copy as should_carbon;
use northstar_xep_0313::build_extended_form as mam_extended_form;
use northstar_xep_0359::add_stanza_id;
use northstar_xml_builder::message_policy::{
    add_delay_from, message_storage_policy, processing_hints_fragment, MessageStoragePolicy,
};
use northstar_xml_builder::rewrite::{set_from, set_to};
use northstar_xml_builder::stanza::{child_text, iq_result_to, is_encrypted, stanza_error_type};
use northstar_xml_builder::xdata::{xdata_bool, xdata_field, xdata_value_field};
use northstar_xml_builder::XmlElement;
use northstar_xmpp_types::jid_text::{bare_jid, localpart};
use roxmltree::Node;

pub mod admin;
pub mod iq;
mod mam;
pub mod message;
pub mod moderate;
pub mod owner;
pub mod presence;

pub use self::iq::federated_muc_iq;
#[cfg(feature = "test-support")]
pub use self::mam::render_federated_mam_stream;
pub use self::message::federated_muc_message;
pub use self::presence::federated_muc_presence;

fn record_federated_muc_post_commit_failure(
    state: &impl MucHost,
    room: &str,
    recipient: &str,
    stage: &str,
) {
    state
        .federated_muc_telemetry()
        .post_commit_delivery_failed();
    state.federated_muc_telemetry().post_accept_failed();
    tracing::warn!(
        room,
        recipient,
        stage,
        "post-commit federated MUC delivery was not admitted"
    );
}

pub trait FederatedJoinProjectionPort: Sync {
    fn join_room(&self, room_jid: &str) -> impl std::future::Future<Output = Result<()>> + Send;
    fn register_occupant(
        &self,
        room_jid: &str,
        nick: &str,
        exact_occupant_json: &str,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;
    fn publish_presence(
        &self,
        room_jid: &str,
        occupant: &SerializableMucOccupant,
        created: bool,
        id: Option<&str>,
    ) -> impl std::future::Future<Output = Result<()>> + Send;
}

impl<H: MucHost> FederatedJoinProjectionPort for H {
    fn join_room(&self, room_jid: &str) -> impl std::future::Future<Output = Result<()>> + Send {
        self.federated_muc_join_room(room_jid)
    }

    fn register_occupant(
        &self,
        room_jid: &str,
        nick: &str,
        exact_occupant_json: &str,
    ) -> impl std::future::Future<Output = Result<bool>> + Send {
        self.federated_muc_register_occupant(room_jid, nick, exact_occupant_json)
    }

    fn publish_presence(
        &self,
        room_jid: &str,
        occupant: &SerializableMucOccupant,
        created: bool,
        id: Option<&str>,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        self.federated_muc_publish_presence(room_jid, occupant, false, created, id)
    }
}

pub enum FederatedJoinProjectionResult {
    Committed {
        room_join: Result<()>,
        registration: Result<bool>,
    },
    Legacy,
}

pub struct FederatedJoinProjectionRequest<'a> {
    pub committed: bool,
    pub room_jid: &'a str,
    pub nick: &'a str,
    pub exact_occupant_json: &'a str,
    pub occupant: &'a SerializableMucOccupant,
    pub created: bool,
    pub id: Option<&'a str>,
}

/// PostgreSQL has already committed its join and outbox. Redis is a repairable
/// projection in that mode, so neither attempted write can suppress the
/// joiner's initial presence. Legacy mode still requires each Redis effect.
pub async fn project_federated_join<P: FederatedJoinProjectionPort>(
    port: &P,
    request: FederatedJoinProjectionRequest<'_>,
) -> Result<FederatedJoinProjectionResult> {
    let room_join = port.join_room(request.room_jid).await;
    if request.committed {
        // Exact registration may repair stale Redis capacity state even when
        // publishing the room index failed; attempt both in this order.
        let registration = port
            .register_occupant(request.room_jid, request.nick, request.exact_occupant_json)
            .await;
        return Ok(FederatedJoinProjectionResult::Committed {
            room_join,
            registration,
        });
    }
    room_join?;
    port.register_occupant(request.room_jid, request.nick, request.exact_occupant_json)
        .await?;
    port.publish_presence(
        request.room_jid,
        request.occupant,
        request.created,
        request.id,
    )
    .await?;
    Ok(FederatedJoinProjectionResult::Legacy)
}

pub fn authenticated_remote_actor(authenticated_domain: &str, from: &str) -> bool {
    let Ok(actor) = northstar_xmpp_types::jid::CanonicalJid::parse(from) else {
        return false;
    };
    let Ok(domain) = northstar_xmpp_types::jid::prepare_domainpart(authenticated_domain) else {
        return false;
    };
    actor.localpart().is_some() && actor.resourcepart().is_some() && actor.domainpart() == domain
}

fn same_remote_actor(left: &str, right: &str) -> bool {
    matches!(
        (
            northstar_xmpp_types::jid::canonicalize(left),
            northstar_xmpp_types::jid::canonicalize(right)
        ),
        (Ok(left), Ok(right)) if left == right
    )
}

fn same_authenticated_domain(left: &str, right: &str) -> bool {
    matches!(
        (
            northstar_xmpp_types::jid::prepare_domainpart(left),
            northstar_xmpp_types::jid::prepare_domainpart(right)
        ),
        (Ok(left), Ok(right)) if left == right
    )
}

fn canonical_authenticated_domain(domain: &str) -> String {
    northstar_xmpp_types::jid::prepare_domainpart(domain)
        .expect("authenticated S2S domain must already satisfy RFC 7622")
}

fn muc_domain(state: &impl MucHost) -> String {
    crate::muc::muc_service_domain(state.local_domain())
}

fn federated_endpoint_matches<L, E>(
    occupant: &MucOccupant<L, E>,
    authenticated_domain: &str,
) -> bool {
    matches!(
        &occupant.endpoint,
        MucOccupantEndpoint::Federated { authenticated_domain: domain, .. }
            if same_authenticated_domain(domain, authenticated_domain)
    )
}

pub fn is_idempotent_remote_join<L, E>(
    occupant: &MucOccupant<L, E>,
    authenticated_domain: &str,
    actor_full_jid: &str,
    requested_nick: &str,
) -> bool {
    same_remote_actor(&occupant.full_jid, actor_full_jid)
        && occupant.nick == requested_nick
        && federated_endpoint_matches(occupant, authenticated_domain)
}

pub fn federated_history_stanza(room: &MucRoom, archived_stanza: &str, sender_jid: &str) -> String {
    federated_history_stanza_with_access(room, archived_stanza, sender_jid, room.non_anonymous)
}

pub fn federated_history_stanza_with_access(
    room: &MucRoom,
    archived_stanza: &str,
    sender_jid: &str,
    reveal_real_jid: bool,
) -> String {
    let occupant_id = muc_occupant_id(&room.occupant_id_secret, sender_jid);
    let authoritative = set_muc_occupant_id(archived_stanza, &occupant_id);
    if reveal_real_jid {
        add_muc_sender(&authoritative, sender_jid)
    } else {
        authoritative
    }
}

#[derive(Clone)]
pub struct FederatedStanza {
    pub element: String,
    pub from: String,
    pub to: String,
    pub id: Option<String>,
    pub kind: Option<String>,
    pub raw: String,
}

impl FederatedStanza {
    pub fn from_node(root: Node<'_, '_>, raw: &str) -> Self {
        Self {
            element: root.tag_name().name().to_owned(),
            from: root.attribute("from").unwrap_or_default().to_owned(),
            to: root.attribute("to").unwrap_or_default().to_owned(),
            id: root.attribute("id").map(str::to_owned),
            kind: root.attribute("type").map(str::to_owned),
            raw: raw.to_owned(),
        }
    }
}

struct FederatedPresenceRequest {
    stanza: FederatedStanza,
    password: String,
    payload: String,
    history_request: std::result::Result<super::muc::MucHistoryRequest, MalformedMucStanza>,
    muc_join: bool,
    facts: northstar_room_core::MucRequestFacts,
}

impl FederatedPresenceRequest {
    pub fn from_node(
        root: Node<'_, '_>,
        raw: &str,
        facts: northstar_room_core::MucRequestFacts,
    ) -> Self {
        let password = root
            .children()
            .find(|node| {
                node.is_element()
                    && node.tag_name().name() == "x"
                    && node.tag_name().namespace() == Some("http://jabber.org/protocol/muc")
            })
            .and_then(|x| child_text(x, "password"))
            .unwrap_or_default()
            .to_owned();
        let mut payload = String::new();
        for child in root.children().filter(|node| node.is_element()) {
            let namespace = child.tag_name().namespace().unwrap_or_default();
            if super::muc::is_allowed_muc_presence_payload_namespace(namespace) {
                let range = child.range();
                payload.push_str(&raw[range.start..range.end]);
            }
        }
        Self {
            stanza: FederatedStanza::from_node(root, raw),
            password,
            payload,
            history_request: super::muc::parse_muc_history_request(root, facts.at),
            facts,
            muc_join: root.children().any(|node| {
                node.is_element()
                    && node.tag_name().name() == "x"
                    && node.tag_name().namespace() == Some("http://jabber.org/protocol/muc")
            }),
        }
    }
}

pub struct FederatedInvite {
    pub invitee: Option<String>,
    pub reason: Option<String>,
}

pub struct FederatedMessageRequest {
    pub stanza: FederatedStanza,
    pub validation_error: Option<(&'static str, &'static str)>,
    pub invites: Vec<FederatedInvite>,
    pub decline: std::result::Result<Option<(String, Option<String>)>, MalformedMucStanza>,
    pub subject: std::result::Result<Option<String>, MalformedMucStanza>,
    pub origin_id: std::result::Result<Option<String>, MalformedMucStanza>,
    /// Names this message when its server sends it again and its client gave
    /// it no origin-id.
    pub resend_id: Option<String>,
    pub author_retraction: std::result::Result<Option<uuid::Uuid>, MalformedMucStanza>,
    pub encrypted: bool,
    pub temporary_storage: bool,
    pub permanent_storage: bool,
    pub carbon_eligible: bool,
    pub hints: String,
    pub voice_form: std::result::Result<Option<super::muc::MucVoiceForm>, MalformedMucStanza>,
    /// The stanza is an error that says its sender cannot be reached.
    pub recipient_is_gone: bool,
}

impl FederatedMessageRequest {
    pub fn from_node(
        root: Node<'_, '_>,
        raw: &str,
        authenticated_domain: &str,
        validation: std::result::Result<(), &'static str>,
    ) -> Self {
        let validation_error = validation
            .err()
            .map(|condition| (stanza_error_type(condition), condition));
        let invites = super::muc::message::mediated_invitations(root)
            .map(|invite| FederatedInvite {
                invitee: invite.attribute("to").map(str::to_owned),
                reason: child_text(invite, "reason").map(str::to_owned),
            })
            .collect();
        let subject = super::muc::parse_muc_subject_command(root);
        let decline = super::muc::parse_muc_invitation_decline(root);
        let origin_id = super::muc::parse_muc_origin_id(root);
        let author_retraction = super::muc::parse_muc_author_retraction(root);
        let voice_form = super::muc::parse_muc_voice_form(root);
        let storage = message_storage_policy(root).unwrap_or(MessageStoragePolicy {
            temporary: false,
            permanent: false,
        });
        Self {
            stanza: FederatedStanza::from_node(root, raw),
            validation_error,
            invites,
            decline,
            subject,
            origin_id,
            resend_id: peer_resend_id(root, authenticated_domain),
            author_retraction,
            encrypted: is_encrypted(root),
            temporary_storage: storage.temporary,
            permanent_storage: storage.permanent,
            carbon_eligible: should_carbon(root),
            hints: processing_hints_fragment(root, raw),
            voice_form,
            recipient_is_gone: reports_missing_recipient(root),
        }
    }
}

/// A server keeps the stanza-id of a message when it sends it again because an
/// acknowledgement was lost. The room admits this name like an origin-id, in
/// the scope of the same sender. The digest keeps it within the size of one.
fn peer_resend_id(root: Node<'_, '_>, authenticated_domain: &str) -> Option<String> {
    let (_, by, id) =
        northstar_xep_0359::stanza_id_of_authenticated_domain(root, authenticated_domain)?;
    northstar_room_application::muc_service::operation_id(
        &serde_json::json!({"kind":"peer-stanza-id","by":by,"id":id}),
    )
    .ok()
    .map(|digest| format!("peer-stanza-id:{digest}"))
}

/// Whether `root` is an error with a condition that other room services, too,
/// take as the end of an occupancy.
fn reports_missing_recipient(root: Node<'_, '_>) -> bool {
    root.attribute("type") == Some("error")
        && root
            .children()
            .filter(|node| node.is_element() && node.tag_name().name() == "error")
            .flat_map(|error| error.children())
            .any(|condition| {
                condition.tag_name().namespace() == Some("urn:ietf:params:xml:ns:xmpp-stanzas")
                    && matches!(
                        condition.tag_name().name(),
                        "gone"
                            | "item-not-found"
                            | "recipient-unavailable"
                            | "redirect"
                            | "remote-server-not-found"
                            | "remote-server-timeout"
                            | "service-unavailable"
                    )
            })
}

pub struct FederatedAdminItem {
    pub jid: Option<String>,
    pub nick: Option<String>,
    pub affiliation: Option<String>,
    pub role: Option<String>,
    pub reason: Option<String>,
}

fn parse_federated_admin_set(
    query: Node<'_, '_>,
) -> std::result::Result<Vec<FederatedAdminItem>, &'static str> {
    if query.attributes().len() != 0 {
        return Err("bad-request");
    }
    let elements = query
        .children()
        .filter(|node| node.is_element())
        .collect::<Vec<_>>();
    if elements.is_empty() || elements.len() > 100 {
        return Err("bad-request");
    }
    let mut items = Vec::with_capacity(elements.len());
    for item in elements {
        if item.tag_name().name() != "item"
            || item.tag_name().namespace() != Some("http://jabber.org/protocol/muc#admin")
            || item.attributes().any(|attribute| {
                !matches!(attribute.name(), "jid" | "nick" | "affiliation" | "role")
            })
        {
            return Err("bad-request");
        }
        let children = item
            .children()
            .filter(|node| node.is_element())
            .collect::<Vec<_>>();
        if children.len() > 1 {
            return Err("bad-request");
        }
        let reason = match children.first() {
            Some(reason)
                if reason.tag_name().name() == "reason"
                    && reason.tag_name().namespace()
                        == Some("http://jabber.org/protocol/muc#admin")
                    && reason.attributes().len() == 0
                    && !reason.children().any(|node| node.is_element()) =>
            {
                let value = reason.text().unwrap_or_default();
                if value.len() > 4096 {
                    return Err("not-acceptable");
                }
                Some(value.to_owned())
            }
            Some(_) => return Err("bad-request"),
            None => None,
        };
        items.push(FederatedAdminItem {
            jid: item.attribute("jid").map(str::to_owned),
            nick: item.attribute("nick").map(str::to_owned),
            affiliation: item.attribute("affiliation").map(str::to_owned),
            role: item.attribute("role").map(str::to_owned),
            reason,
        });
    }
    Ok(items)
}

type FederatedMamQuery = northstar_archive_core::mam_parse::ParsedMamQuery;

pub enum FederatedIqPayload {
    Ping,
    PingError,
    DiscoInfo {
        node: Option<String>,
    },
    DiscoInfoError,
    DiscoItems(northstar_xml_builder::disco::DiscoItemsRequest),
    DiscoItemsError(&'static str),
    Unique,
    OwnerGet,
    OwnerSet,
    RegisterGet,
    RegisterSet,
    AdminGet {
        affiliation: Option<String>,
        role: Option<String>,
    },
    AdminSet {
        items: Vec<FederatedAdminItem>,
    },
    AdminError(&'static str),
    Moderate {
        target: Option<String>,
        reason: Option<String>,
        has_retract: bool,
    },
    MamForm,
    MamQuery(FederatedMamQuery),
    MamMetadata,
    MamError(&'static str),
    Unsupported,
}

pub struct FederatedIqRequest {
    pub stanza: FederatedStanza,
    pub payload: FederatedIqPayload,
}

impl FederatedIqRequest {
    pub fn from_node(root: Node<'_, '_>, raw: &str) -> Self {
        let kind = root.attribute("type").unwrap_or("get");
        let payload = root
            .children()
            .find(|node| node.is_element())
            .map(|child| {
                let name = child.tag_name().name();
                let namespace = child.tag_name().namespace().unwrap_or_default();
                match (name, namespace, kind) {
                    ("ping", northstar_xep_0199::NAMESPACE, "get") => {
                        if northstar_xep_0199::parse_ping_element(child).is_ok() {
                            FederatedIqPayload::Ping
                        } else {
                            FederatedIqPayload::PingError
                        }
                    }
                    ("query", "http://jabber.org/protocol/disco#info", "get") => {
                        if child
                            .attributes()
                            .any(|attribute| attribute.name() != "node")
                            || child.children().any(|node| node.is_element())
                            || child.text().is_some_and(|text| !text.trim().is_empty())
                        {
                            FederatedIqPayload::DiscoInfoError
                        } else {
                            FederatedIqPayload::DiscoInfo {
                                node: child.attribute("node").map(str::to_owned),
                            }
                        }
                    }
                    ("query", "http://jabber.org/protocol/disco#items", "get") => {
                        match northstar_xml_builder::disco::parse_disco_items_query(child) {
                            Ok(request) => FederatedIqPayload::DiscoItems(request),
                            Err(condition) => FederatedIqPayload::DiscoItemsError(condition),
                        }
                    }
                    ("unique", "http://jabber.org/protocol/muc#unique", "get")
                        if child.attributes().len() == 0
                            && !child.children().any(|node| node.is_element())
                            && child.text().is_none_or(|text| text.trim().is_empty()) =>
                    {
                        FederatedIqPayload::Unique
                    }
                    ("query", "http://jabber.org/protocol/muc#owner", "get") => {
                        FederatedIqPayload::OwnerGet
                    }
                    ("query", "http://jabber.org/protocol/muc#owner", "set") => {
                        FederatedIqPayload::OwnerSet
                    }
                    ("query", "jabber:iq:register", "get") => FederatedIqPayload::RegisterGet,
                    ("query", "jabber:iq:register", "set") => FederatedIqPayload::RegisterSet,
                    ("query", "http://jabber.org/protocol/muc#admin", "get") => {
                        let affiliation = child
                            .children()
                            .find(|node| node.is_element() && node.tag_name().name() == "item")
                            .and_then(|item| item.attribute("affiliation"))
                            .map(str::to_owned);
                        let role = child
                            .children()
                            .find(|node| node.is_element() && node.tag_name().name() == "item")
                            .and_then(|item| item.attribute("role"))
                            .map(str::to_owned);
                        FederatedIqPayload::AdminGet { affiliation, role }
                    }
                    ("query", "http://jabber.org/protocol/muc#admin", "set") => {
                        match parse_federated_admin_set(child) {
                            Ok(items) => FederatedIqPayload::AdminSet { items },
                            Err(condition) => FederatedIqPayload::AdminError(condition),
                        }
                    }
                    ("moderate", "urn:xmpp:message-moderate:1", "set") => {
                        FederatedIqPayload::Moderate {
                            target: child.attribute("id").map(str::to_owned),
                            reason: child_text(child, "reason").map(str::to_owned),
                            has_retract: child.children().any(|node| {
                                node.is_element()
                                    && node.tag_name().name() == "retract"
                                    && node.tag_name().namespace()
                                        == Some("urn:xmpp:message-retract:1")
                            }),
                        }
                    }
                    ("query", "urn:xmpp:mam:2", "get")
                        if child.attributes().len() == 0
                            && !child.children().any(|node| node.is_element())
                            && child.text().is_none_or(|text| text.trim().is_empty()) =>
                    {
                        FederatedIqPayload::MamForm
                    }
                    ("query", "urn:xmpp:mam:2", "set") => {
                        match northstar_archive_core::mam_parse::parse_mam_query(child) {
                            Ok(query) => FederatedIqPayload::MamQuery(query),
                            Err(condition) => FederatedIqPayload::MamError(condition),
                        }
                    }
                    ("metadata", "urn:xmpp:mam:2", "get")
                        if child.attributes().len() == 0
                            && !child.children().any(|node| node.is_element())
                            && child.text().is_none_or(|text| text.trim().is_empty()) =>
                    {
                        FederatedIqPayload::MamMetadata
                    }
                    _ => FederatedIqPayload::Unsupported,
                }
            })
            .unwrap_or(FederatedIqPayload::Unsupported);
        Self {
            stanza: FederatedStanza::from_node(root, raw),
            payload,
        }
    }
}
fn federated_error(
    stanza: &FederatedStanza,
    recipient: &str,
    error_type: &str,
    condition: &str,
) -> Option<String> {
    let condition = XmlElement::dynamic(condition)
        .ok()?
        .attr("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas");
    let mut reply = XmlElement::dynamic(&stanza.element)
        .ok()?
        .attr("xmlns", "jabber:client")
        .attr("from", &stanza.to)
        .attr("to", recipient)
        .attr("type", "error")
        .attr("id", stanza.id.as_deref().unwrap_or_default());
    if stanza.element == "presence" {
        reply.push_child(XmlElement::namespaced(
            "x",
            "http://jabber.org/protocol/muc",
        ));
    }
    reply.push_child(
        XmlElement::new("error")
            .attr("by", bare_jid(&stanza.to))
            .attr("type", error_type)
            .child(condition),
    );
    Some(reply.finish())
}

fn federated_iq_result(stanza: &FederatedStanza, from: &str, to: &str, payload: &str) -> String {
    iq_result_to(stanza.id.as_deref().unwrap_or_default(), from, to, payload)
}

pub fn can_retrieve_affiliations(
    requester: &str,
    requested: &str,
    members_only: bool,
    non_anonymous: bool,
) -> bool {
    use northstar_xep_0045::{Affiliation, PermissionDecision};

    if !matches!(requested, "owner" | "admin" | "member" | "outcast") {
        return false;
    }
    let (Some(requester), Some(requested)) = (
        Affiliation::from_str_name(requester),
        Affiliation::from_str_name(requested),
    ) else {
        return false;
    };
    northstar_xep_0045::evaluate_affiliation_list_access(
        requester,
        requested,
        members_only,
        non_anonymous,
    ) == PermissionDecision::Allowed
}

async fn unregister_remote_occupant<H: MucHost>(
    state: &H,
    mut departed: Occupant<H>,
    removal_status: Option<u16>,
) -> Result<()> {
    let room_jid = departed.room_jid.clone();
    departed.role = "none".to_owned();

    state.federated_muc_admit_mutation()?;
    let room = state
        .muc_service()
        .federated_room_snapshot(localpart(&room_jid))
        .await?
        .context("federated MUC leave references a missing room")?;
    let target = state
        .muc_service()
        .local_cluster_occupancy_target(room.id, departed.cluster_epoch, departed.connection_id)
        .await?
        .context("federated MUC leave lost its exact PG occupancy")?;
    let operation_id = state.muc_time_sources().new_uuid();
    let outcome = if removal_status == Some(333) {
        state
            .muc_service()
            .disconnect_local_cluster_occupancy(
                operation_id,
                &target,
                state.federated_muc_owner_node_id(),
            )
            .await?
    } else {
        state
            .muc_service()
            .transition_local_cluster_occupancy(
                operation_id,
                &target,
                MucOccupancyTransition::Leave,
                state.federated_muc_owner_node_id(),
                None,
                None,
                departed.sm_session_id,
                std::time::Duration::from_secs(90),
            )
            .await?
    };
    match outcome {
        ClusterMucTransitionOutcome::Applied | ClusterMucTransitionOutcome::Replay => {}
        other => anyhow::bail!("federated MUC leave was rejected by PG authority: {other:?}"),
    }
    let clustered_departure_room = Some(MucRoomIncarnation {
        room_id: target.room_id,
        room_epoch: target.room_epoch,
    });
    if let Err(error) = state.wake_committed_muc_operation(operation_id).await {
        tracing::warn!(?error, %operation_id, room=%room_jid,
            "federated MUC leave committed; signed wake will be recovered by polling");
    }
    let removed_locally = state.remove_local_muc_occupant_exact((&departed).into());
    if let Some(mut removed) = removed_locally {
        removed.role = "none".to_owned();
        departed = removed;
    }
    let serializable = SerializableMucOccupant::from(&departed);
    if removal_status == Some(333) {
        // The committed removal addresses the occupants that remain. The one
        // removed did not ask for it, and its application would go on showing
        // the room; the federation outbox keeps this until its server returns.
        let notice = muc_presence_stanza_with_status(
            &serializable,
            &departed.full_jid,
            true,
            true,
            false,
            None,
            true,
            removal_status,
            None,
            None,
        );
        if !state
            .deliver_to_muc_occupant_for_peer(&departed, notice)
            .await
        {
            tracing::debug!(room=%room_jid, nick=%departed.nick,
                "a removed federated MUC occupant could not be told");
        }
    }
    let locally_empty = state.muc_occupants_for(&room_jid).is_empty();

    let removed_globally = if clustered_departure_room.is_some() {
        state
            .remove_exact_muc_soft_state(&departed)
            .await
            .unwrap_or(false)
    } else {
        state
            .federated_muc_evict_occupant(&serializable, removal_status.unwrap_or(307), None, None)
            .await?
    };
    let globally_empty = removed_globally
        && state
            .federated_muc_global_occupants(&room_jid)
            .await?
            .is_empty();
    if locally_empty && globally_empty {
        state.federated_muc_leave_room(&room_jid).await?;
    }
    if clustered_departure_room.is_none() {
        state
            .federated_muc_publish_removal_presence(
                &room_jid,
                &serializable,
                removal_status,
                None,
                None,
            )
            .await?;
    }
    if let Some(room) = clustered_departure_room {
        if state
            .muc_service()
            .cluster_room_is_empty(room.room_id)
            .await?
        {
            let retirement = state
                .muc_service()
                .retire_empty_temporary_room(room)
                .await?;
            remove_retired_muc_memberships(state, &room_jid, retirement);
        }
        return Ok(());
    }
    for (_, recipient) in state.muc_occupants_for(&room_jid) {
        let presence = muc_presence_stanza_with_status(
            &serializable,
            &recipient.full_jid,
            true,
            false,
            false,
            None,
            departed.room_non_anonymous || recipient.role == "moderator",
            removal_status,
            None,
            None,
        );
        let _ = state
            .deliver_to_muc_occupant_for_peer(&recipient, presence)
            .await;
    }
    Ok(())
}

/// Remove every remote actor bound to a revoked S2S connection or to the
/// connection of a component. An ordinary S2S stream leaves its actors behind:
/// they belong to the remote server, which opens another stream when it needs
/// one, and room traffic for them waits in the federation outbox meanwhile.
pub async fn federated_muc_connection_closed(
    state: &impl MucHost,
    authenticated_domain: &str,
    connection_id: uuid::Uuid,
) -> Result<()> {
    let departed = state.federated_muc_occupants_of(authenticated_domain, Some(connection_id));
    for occupant in departed {
        unregister_remote_occupant(state, occupant, Some(333)).await?;
    }
    Ok(())
}

/// Remove every remote actor of a server that stanzas have not reached for a
/// while. They learn it (status 333) when their server can be reached again.
pub async fn federated_muc_peer_unreachable(
    state: &impl MucHost,
    authenticated_domain: &str,
) -> Result<()> {
    let departed = state.federated_muc_occupants_of(authenticated_domain, None);
    if departed.is_empty() {
        return Ok(());
    }
    tracing::info!(
        peer_domain = authenticated_domain,
        occupants = departed.len(),
        "removing the room occupants of a server that cannot be reached"
    );
    for occupant in departed {
        unregister_remote_occupant(state, occupant, Some(333)).await?;
    }
    Ok(())
}
