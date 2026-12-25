//! XEP-0049 private XML storage, with the legacy bookmarks view of the PEP bookmarks node.

use anyhow::Result;
use northstar_pubsub_application::private_storage::{
    LegacyBookmarkSnapshot, PrivateStorageRepository, PrivateStorageService, PrivateXmlEntry,
    PrivateXmlReadEntry, PrivateXmlWriteOutcome, BOOKMARKS2, LEGACY_BOOKMARKS, MAX_BOOKMARK_ITEMS,
};
use northstar_pubsub_application::{
    plan_pep_bookmark_event, PepBookmarkEventPlan, PepCommitLegacyBookmarksCommand, PubSubService,
};
use northstar_pubsub_core::{
    PepAudienceSnapshot, PepBookmarkMutationOutcome, PepOutboxFactory, PepQuotas, PubSubAccount,
    PubSubTimeSources,
};
use northstar_xml_builder::stanza::{iq_error, iq_result};
use northstar_xml_builder::XmlElement;
use northstar_xmpp_types::jid::CanonicalJid;
use roxmltree::Node;
use std::collections::{HashMap, HashSet};

const PRIVATE_XML: &str = "jabber:iq:private";
const PRIVATE_XML_MAX_ITEM_BYTES: usize = 512 * 1024;
const PRIVATE_XML_MAX_REQUEST_BYTES: usize = 1024 * 1024;

/// What a client session provides to the XEP-0049 handlers.
pub trait PrivateXmlSession: Sync {
    /// The authenticated account, or `None` before authentication.
    fn private_account(&self) -> Option<PubSubAccount>;
    /// The credential of this stream (migration 0240), which PEP and PubSub
    /// changes present so PostgreSQL can prove the actor (migration 0244);
    /// `None` when the stream has none yet.
    fn private_actor_credential(
        &self,
    ) -> impl std::future::Future<Output = Option<northstar_pubsub_core::PubSubActorCredential>> + Send;
    /// The session's bound full JID, or `None` before resource binding.
    fn private_full_jid(&self) -> Option<&str>;
    /// The id of the session's connection.
    fn private_connection_id(&self) -> uuid::Uuid;
    /// The server's local domain.
    fn private_local_domain(&self) -> &str;
    /// The private XML storage service, over the repository the composition root binds.
    fn private_storage_service(&self) -> &PrivateStorageService<impl PrivateStorageRepository>;
    /// The PubSub service, which commits legacy bookmarks to the PEP bookmarks node.
    fn private_pubsub_service(&self) -> &PubSubService<impl crate::PubSubRepositories>;
    /// The PEP notifications of `event` on `node` for the audience, as (recipient, stanza) pairs;
    /// `publisher_full_jid` is the resource that published.
    fn private_pep_audience_messages(
        &self,
        ids: &PubSubTimeSources,
        publisher_full_jid: Option<&str>,
        node: &str,
        event: &str,
        audience: &PepAudienceSnapshot,
        suspended: &[String],
    ) -> anyhow::Result<Vec<(String, String)>>;
    /// The suspended resources of `owner` that want `node`.
    fn private_pep_suspended_resources(
        &self,
        owner: &PubSubAccount,
        node: &str,
    ) -> impl std::future::Future<Output = Vec<String>> + Send;
}

struct LegacyBookmarkOutboxFactory<'a, S> {
    session: &'a S,
    ids: &'a PubSubTimeSources,
    publisher_full_jid: Option<&'a str>,
    suspended: Vec<String>,
}

impl<S: PrivateXmlSession> PepOutboxFactory for LegacyBookmarkOutboxFactory<'_, S> {
    fn build(&self, _audience: &PepAudienceSnapshot) -> Result<Vec<(String, String)>> {
        anyhow::bail!("legacy bookmark replacement requires a locked item diff")
    }

    fn build_replaced(
        &self,
        audience: &PepAudienceSnapshot,
        current_items: &[(&str, &str)],
        previous_items: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>> {
        let plan = plan_pep_bookmark_event(current_items, previous_items);
        if plan.is_empty() {
            return Ok(Vec::new());
        }
        let event = bookmark_event_fragment(&plan)?;
        self.session.private_pep_audience_messages(
            self.ids,
            self.publisher_full_jid,
            BOOKMARKS2,
            &event,
            audience,
            &self.suspended,
        )
    }
}

/// Answers a XEP-0049 private XML get request.
pub async fn private_get<S: PrivateXmlSession>(
    session: &S,
    id: &str,
    to: Option<&str>,
    query: Node<'_, '_>,
) -> Result<String> {
    let Some(mut user) = session.private_account() else {
        return Ok(iq_error(id, "not-authorized"));
    };
    user.stream_credential = session.private_actor_credential().await;

    if !private_target_is_self(to, &user.username, session.private_local_domain()) {
        return Ok(iq_error(id, "forbidden"));
    }

    if query.attributes().len() != 0
        || query.children().any(|child| {
            child.is_text() && child.text().is_some_and(|text| !text.trim().is_empty())
        })
    {
        return Ok(iq_error(id, "bad-request"));
    }
    let children = query
        .children()
        .filter(|child| child.is_element())
        .collect::<Vec<_>>();
    if children.is_empty() {
        return Ok(private_bad_format(id));
    }
    let Some(namespace) = children[0]
        .tag_name()
        .namespace()
        .filter(|namespace| !namespace.is_empty() && *namespace != PRIVATE_XML)
    else {
        return Ok(iq_error(id, "not-acceptable"));
    };
    if children.iter().any(|child| {
        child.tag_name().namespace() != Some(namespace)
            || child.tag_name().name().len() > 255
            || namespace.len() > 1024
    }) {
        // A get may name multiple elements, but XEP-0049 forbids querying
        // more than one namespace in the same IQ.
        return Ok(iq_error(id, "bad-request"));
    }

    let element_names = children
        .iter()
        .map(|child| child.tag_name().name())
        .collect::<Vec<_>>();
    let entries = session
        .private_storage_service()
        .read_batch(user.id, namespace, &element_names)
        .await?;
    private_get_result(id, namespace, &element_names, entries)
}

fn private_get_result(
    id: &str,
    namespace: &str,
    element_names: &[&str],
    entries: Vec<PrivateXmlReadEntry>,
) -> Result<String> {
    let mut response = XmlElement::namespaced("query", PRIVATE_XML);
    for (name, entry) in element_names.iter().copied().zip(entries) {
        let xml_data = match entry {
            PrivateXmlReadEntry::Stored(xml) => Some(xml),
            PrivateXmlReadEntry::Absent => None,
            PrivateXmlReadEntry::LegacyBookmarks(snapshot) => modern_bookmarks_as_legacy(snapshot)?,
        };
        if let Some(data) = xml_data {
            response.push_validated_fragment(&data)?;
        } else {
            response.push_child(XmlElement::dynamic(name)?.attr("xmlns", namespace));
        }
    }

    Ok(iq_result(id, &response.finish()))
}

/// Answers a XEP-0049 private XML set request.
pub async fn private_set<S: PrivateXmlSession>(
    session: &S,
    id: &str,
    to: Option<&str>,
    query: Node<'_, '_>,
    raw: &str,
) -> Result<String> {
    let Some(mut user) = session.private_account() else {
        return Ok(iq_error(id, "not-authorized"));
    };
    user.stream_credential = session.private_actor_credential().await;

    if !private_target_is_self(to, &user.username, session.private_local_domain()) {
        return Ok(iq_error(id, "forbidden"));
    }

    // XEP-0049 permits an IQ-set to contain multiple elements as long as
    // they are all qualified by the same namespace.  The previous
    // exactly-one check made the batch path below unreachable.
    let children = match private_children(query) {
        Ok(children) => children,
        Err(()) => return Ok(iq_error(id, "not-acceptable")),
    };
    let Some(namespace) = children[0]
        .tag_name()
        .namespace()
        .filter(|namespace| !namespace.is_empty() && *namespace != PRIVATE_XML)
    else {
        return Ok(iq_error(id, "not-acceptable"));
    };
    let mut seen_names = HashSet::new();
    let mut request_bytes = 0_usize;
    for child in &children {
        let name = child.tag_name().name();
        let ns = child.tag_name().namespace();
        let xml_data = &raw[child.range()];
        request_bytes = request_bytes.saturating_add(xml_data.len());
        if ns != Some(namespace)
            || name.len() > 255
            || namespace.len() > 1024
            || xml_data.len() > PRIVATE_XML_MAX_ITEM_BYTES
            || !seen_names.insert(name)
        {
            return Ok(iq_error(id, "not-acceptable"));
        }
    }
    if request_bytes > PRIVATE_XML_MAX_REQUEST_BYTES {
        return Ok(iq_error(id, "resource-constraint"));
    }

    if children.len() == 1
        && children[0].tag_name().name() == "storage"
        && namespace == LEGACY_BOOKMARKS
    {
        let mut items = match legacy_bookmarks_as_modern(children[0]) {
            Ok(items) => items,
            Err(condition) => return Ok(iq_error(id, condition)),
        };
        let private_xml = &raw[children[0].range()];
        let previous_items = session
            .private_storage_service()
            .prepare_legacy_bookmark_write(user.id, &mut items)
            .await?;
        let (max_private_bytes, max_nodes, max_storage_bytes) =
            session.private_storage_service().legacy_bookmark_limits();
        let service = session.private_pubsub_service();
        let factory = LegacyBookmarkOutboxFactory {
            session,
            ids: service.time_sources(),
            publisher_full_jid: session.private_full_jid(),
            suspended: session
                .private_pep_suspended_resources(&user, BOOKMARKS2)
                .await,
        };
        match service
            .commit_legacy_bookmarks(
                PepCommitLegacyBookmarksCommand {
                    owner: &user,
                    connection_id: session.private_connection_id(),
                    private_xml,
                    items: &mut items,
                    expected_previous_items: &previous_items,
                    max_private_bytes,
                    quotas: PepQuotas {
                        max_nodes,
                        max_storage_bytes,
                    },
                },
                &factory,
            )
            .await?
            .outcome
        {
            PepBookmarkMutationOutcome::Stored => {}
            PepBookmarkMutationOutcome::ConcurrentChange => {
                return Ok(iq_error(id, "conflict"));
            }
            PepBookmarkMutationOutcome::ResourceConstraint => {
                return Ok(iq_error(id, "resource-constraint"));
            }
            PepBookmarkMutationOutcome::Forbidden => {
                return Ok(iq_error(id, "forbidden"));
            }
        }
        return Ok(iq_result(id, ""));
    }

    let entries = children
        .iter()
        .map(|child| PrivateXmlEntry {
            element_name: child.tag_name().name(),
            element_ns: namespace,
            xml_data: &raw[child.range()],
        })
        .collect::<Vec<_>>();
    let outcome = session
        .private_storage_service()
        .set_batch(&user, &entries)
        .await?;
    Ok(private_set_result(id, outcome))
}

fn private_set_result(id: &str, outcome: PrivateXmlWriteOutcome) -> String {
    match outcome {
        PrivateXmlWriteOutcome::Stored => iq_result(id, ""),
        PrivateXmlWriteOutcome::QuotaExceeded => iq_error(id, "resource-constraint"),
        PrivateXmlWriteOutcome::StaleAuthority => iq_error(id, "not-authorized"),
    }
}

fn bookmark_event_fragment(plan: &PepBookmarkEventPlan<'_>) -> Result<String> {
    let mut event = XmlElement::new("northstar-event-fragment");
    for (_, payload) in &plan.changed_items {
        event.push_validated_fragment(payload)?;
    }
    for item_id in &plan.retracted_item_ids {
        event.push_child(XmlElement::new("retract").attr("id", item_id));
    }
    Ok(event.finish_children())
}

fn private_bad_format(id: &str) -> String {
    XmlElement::namespaced("iq", "jabber:client")
        .attr("type", "error")
        .attr("id", id)
        .child(
            XmlElement::new("error")
                .attr("type", "modify")
                .child(XmlElement::namespaced(
                    "bad-format",
                    "urn:ietf:params:xml:ns:xmpp-stanzas",
                )),
        )
        .finish()
}

fn private_children<'a, 'input>(
    query: Node<'a, 'input>,
) -> std::result::Result<Vec<Node<'a, 'input>>, ()> {
    if query.attributes().len() != 0
        || query.children().any(|child| {
            child.is_text() && child.text().is_some_and(|text| !text.trim().is_empty())
        })
        || query
            .children()
            .filter(|child| child.is_element())
            .any(|child| {
                child
                    .tag_name()
                    .namespace()
                    .is_none_or(|namespace| namespace.is_empty() || namespace == PRIVATE_XML)
            })
    {
        return Err(());
    }
    let children = query
        .children()
        .filter(|child| child.is_element())
        .collect::<Vec<_>>();
    (!children.is_empty()).then_some(children).ok_or(())
}

fn private_target_is_self(to: Option<&str>, username: &str, domain: &str) -> bool {
    let Some(to) = to else {
        return true;
    };
    let Ok(target) = CanonicalJid::parse_bare(to) else {
        return false;
    };
    target
        .localpart()
        .is_some_and(|localpart| localpart == username)
        && target.domainpart() == domain
}

fn legacy_bookmarks_as_modern(
    storage: Node<'_, '_>,
) -> std::result::Result<Vec<(String, String)>, &'static str> {
    if storage.attributes().len() != 0
        || storage.children().any(|child| {
            child.is_text() && child.text().is_some_and(|text| !text.trim().is_empty())
        })
    {
        return Err("bad-request");
    }
    let mut seen = HashSet::new();
    let mut items = Vec::new();
    for conference in storage.children().filter(|node| node.is_element()) {
        if conference.tag_name().namespace() != Some(LEGACY_BOOKMARKS) {
            return Err("bad-request");
        }
        if conference.tag_name().name() != "conference" {
            // XEP-0048 also permits URL bookmarks. XEP-0402 intentionally
            // does not, so retain them only in Private XML storage.
            if conference.tag_name().name() == "url" {
                validate_legacy_url_bookmark(conference)?;
                continue;
            }
            return Err("bad-request");
        }
        if conference
            .attributes()
            .any(|attribute| !matches!(attribute.name(), "autojoin" | "jid" | "name"))
            || conference.children().any(|child| {
                child.is_text() && child.text().is_some_and(|text| !text.trim().is_empty())
            })
        {
            return Err("bad-request");
        }
        let jid = conference.attribute("jid").unwrap_or_default();
        let canonical_jid = CanonicalJid::parse_bare(jid).map_err(|_| "jid-malformed")?;
        if canonical_jid.localpart().is_none() || !seen.insert(canonical_jid.to_string()) {
            return Err("jid-malformed");
        }
        let jid = canonical_jid.to_string();
        let autojoin = match conference.attribute("autojoin") {
            None => None,
            Some(value @ ("0" | "1" | "false" | "true")) => Some(value),
            Some(_) => return Err("bad-request"),
        };
        let mut modern_conference = XmlElement::namespaced("conference", BOOKMARKS2)
            .optional_attr("name", conference.attribute("name"))
            .optional_attr("autojoin", autojoin);
        let mut previous_child = 0_u8;
        let mut values = HashMap::new();
        for child in conference.children().filter(|child| child.is_element()) {
            if child.tag_name().namespace() != Some(LEGACY_BOOKMARKS)
                || child.attributes().len() != 0
                || child.children().any(|nested| nested.is_element())
            {
                return Err("bad-request");
            }
            let order = match child.tag_name().name() {
                "nick" => 1,
                "password" => 2,
                _ => return Err("bad-request"),
            };
            if order <= previous_child {
                return Err("bad-request");
            }
            previous_child = order;
            values.insert(child.tag_name().name(), child.text().unwrap_or_default());
        }
        for child_name in ["nick", "password"] {
            if let Some(value) = values.get(child_name) {
                let child = match child_name {
                    "nick" => XmlElement::new("nick"),
                    "password" => XmlElement::new("password"),
                    _ => unreachable!("fixed bookmark child name"),
                };
                modern_conference.push_child(child.text(*value));
            }
        }
        let modern = XmlElement::new("item")
            .attr("id", &jid)
            .child(modern_conference)
            .finish();
        items.push((jid, modern));
        if items.len() > MAX_BOOKMARK_ITEMS {
            return Err("resource-constraint");
        }
    }
    Ok(items)
}

fn modern_bookmarks_as_legacy(snapshot: LegacyBookmarkSnapshot) -> Result<Option<String>> {
    if !snapshot.modern_node_exists {
        return Ok(snapshot.private_xml);
    }
    let mut legacy = XmlElement::namespaced("storage", LEGACY_BOOKMARKS);
    for (item_id, item_xml) in snapshot.modern_items {
        let wrapped = match XmlElement::namespaced("pubsub", "http://jabber.org/protocol/pubsub")
            .validated_fragment(&item_xml)
        {
            Ok(wrapper) => wrapper.finish(),
            Err(error) => {
                tracing::warn!(item_id, ?error, "ignored malformed stored bookmark item");
                continue;
            }
        };
        let Ok(document) = roxmltree::Document::parse(&wrapped) else {
            tracing::warn!(item_id, "ignored malformed stored bookmark item");
            continue;
        };
        let Some(conference) = document.descendants().find(|node| {
            node.is_element()
                && node.tag_name().namespace() == Some(BOOKMARKS2)
                && node.tag_name().name() == "conference"
        }) else {
            continue;
        };
        let mut legacy_conference = XmlElement::new("conference")
            .attr("jid", &item_id)
            .optional_attr("name", conference.attribute("name"))
            .optional_attr("autojoin", conference.attribute("autojoin"));
        for child_name in ["nick", "password"] {
            if let Some(value) = conference
                .children()
                .find(|child| {
                    child.is_element()
                        && child.tag_name().namespace() == Some(BOOKMARKS2)
                        && child.tag_name().name() == child_name
                })
                .and_then(|child| child.text())
            {
                let child = match child_name {
                    "nick" => XmlElement::new("nick"),
                    "password" => XmlElement::new("password"),
                    _ => unreachable!("fixed bookmark child name"),
                };
                legacy_conference.push_child(child.text(value));
            }
        }
        legacy.push_child(legacy_conference);
    }
    // XEP-0402 intentionally has no URL-bookmark representation.  Preserve
    // those entries from the legacy Private XML document while projecting
    // conference bookmarks from the authoritative Bookmarks 2 node.
    if let Some(storage) = snapshot.private_xml.as_deref() {
        legacy.push_validated_fragment(&legacy_url_bookmarks(storage))?;
    }
    Ok(Some(legacy.finish()))
}

fn validate_legacy_url_bookmark(url: Node<'_, '_>) -> std::result::Result<(), &'static str> {
    if url
        .attributes()
        .any(|attribute| !matches!(attribute.name(), "name" | "url"))
        || url.children().any(|child| child.is_element())
        || url.text().is_some_and(|text| !text.trim().is_empty())
    {
        return Err("bad-request");
    }
    let value = url.attribute("url").ok_or("bad-request")?;
    let lower = value.to_ascii_lowercase();
    let remainder = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .ok_or("bad-request")?;
    if remainder.is_empty()
        || value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err("bad-request");
    }
    Ok(())
}

fn legacy_url_bookmarks(storage: &str) -> String {
    let Ok(document) = roxmltree::Document::parse(storage) else {
        return String::new();
    };
    let root = document.root_element();
    if root.tag_name().name() != "storage" || root.tag_name().namespace() != Some(LEGACY_BOOKMARKS)
    {
        return String::new();
    }
    root.children()
        .filter(|child| {
            child.is_element()
                && child.tag_name().name() == "url"
                && child.tag_name().namespace() == Some(LEGACY_BOOKMARKS)
                && validate_legacy_url_bookmark(*child).is_ok()
        })
        .map(|child| {
            XmlElement::new("url")
                .optional_attr("name", child.attribute("name"))
                .attr(
                    "url",
                    child
                        .attribute("url")
                        .expect("validated URL has url attribute"),
                )
                .finish()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use roxmltree::Document;

    #[test]
    fn private_xml_get_preserves_order_duplicates_and_absent_elements() {
        let second = "<second xmlns='urn:example:prefs'>two</second>";
        let first = "<first xmlns='urn:example:prefs'>one</first>";
        let reply = private_get_result(
            "batch",
            "urn:example:prefs",
            &["second", "missing", "first", "second"],
            vec![
                PrivateXmlReadEntry::Stored(second.to_owned()),
                PrivateXmlReadEntry::Absent,
                PrivateXmlReadEntry::Stored(first.to_owned()),
                PrivateXmlReadEntry::Stored(second.to_owned()),
            ],
        )
        .unwrap();
        assert_eq!(
            reply,
            iq_result(
                "batch",
                &format!(
                    "<query xmlns='jabber:iq:private'>{second}<missing xmlns='urn:example:prefs'/>{first}{second}</query>"
                ),
            ),
        );
    }

    #[test]
    fn private_xml_get_falls_back_to_stored_legacy_bookmarks() {
        let stored =
            "<storage xmlns='storage:bookmarks'><conference jid='room@conference.test'/></storage>";
        let reply = private_get_result(
            "bookmarks",
            LEGACY_BOOKMARKS,
            &["storage"],
            vec![PrivateXmlReadEntry::LegacyBookmarks(
                LegacyBookmarkSnapshot {
                    private_xml: Some(stored.to_owned()),
                    modern_node_exists: false,
                    modern_items: Vec::new(),
                },
            )],
        )
        .unwrap();
        assert_eq!(
            reply,
            iq_result(
                "bookmarks",
                &format!("<query xmlns='jabber:iq:private'>{stored}</query>"),
            ),
        );
    }

    #[test]
    fn private_xml_set_stale_authority_uses_the_unauthenticated_error() {
        let reply = private_set_result("set", PrivateXmlWriteOutcome::StaleAuthority);
        assert_eq!(reply, iq_error("set", "not-authorized"));
        assert!(reply.contains("<error type='auth'>"));
    }

    #[test]
    fn legacy_bookmarks_convert_without_leaking_url_entries() {
        let document = Document::parse("<storage xmlns='storage:bookmarks'><conference jid='room@conference.example' name='Room' autojoin='true'><nick>Alice &amp; Bob</nick><password>&lt;secret&gt;</password></conference><url name='Home' url='https://example.test'/></storage>").unwrap();
        let converted = legacy_bookmarks_as_modern(document.root_element()).unwrap();
        assert_eq!(converted.len(), 1);
        assert_eq!(converted[0].0, "room@conference.example");
        assert!(converted[0].1.contains("Alice &amp; Bob"));
        assert!(converted[0].1.contains("&lt;secret&gt;"));
        assert!(!converted[0].1.contains("https://example.test"));
    }

    #[test]
    fn legacy_bookmarks_reject_duplicates_and_bad_autojoin() {
        for xml in [
            "<storage xmlns='storage:bookmarks'><conference jid='room@conference.example'/><conference jid='ROOM@conference.example'/></storage>",
            "<storage xmlns='storage:bookmarks'><conference jid='room@conference.example' autojoin='yes'/></storage>",
            "<storage xmlns='storage:bookmarks'><conference jid='not-a-jid'/></storage>",
            "<storage xmlns='storage:bookmarks'><conference jid='room@conference.example'><nick>a</nick><nick>b</nick></conference></storage>",
            "<storage xmlns='storage:bookmarks'><conference jid='room@conference.example'><password>secret</password><nick>late</nick></conference></storage>",
            "<storage xmlns='storage:bookmarks'><conference jid='room@conference.example' unexpected='1'/></storage>",
            "<storage xmlns='storage:bookmarks'><url url='ftp://example.test/file'/></storage>",
            "<storage xmlns='storage:bookmarks'><url/></storage>",
        ] {
            let document = Document::parse(xml).unwrap();
            assert!(legacy_bookmarks_as_modern(document.root_element()).is_err());
        }
    }

    #[test]
    fn private_xml_requires_exact_namespaced_children() {
        let document = Document::parse(
            "<query xmlns='jabber:iq:private'><prefs xmlns='urn:example:prefs'/></query>",
        )
        .unwrap();
        assert!(private_children(document.root_element()).is_ok());
        let batch = Document::parse(
            "<query xmlns='jabber:iq:private'><one xmlns='urn:example:prefs'/><two xmlns='urn:example:prefs'/></query>",
        )
        .unwrap();
        assert_eq!(private_children(batch.root_element()).unwrap().len(), 2);
        for xml in [
            "<query xmlns='jabber:iq:private'/>",
            "<query xmlns='jabber:iq:private'><prefs/></query>",
            "<query xmlns='jabber:iq:private'>non-whitespace<prefs xmlns='urn:example:prefs'/></query>",
            "<query xmlns='jabber:iq:private' unexpected='true'><prefs xmlns='urn:example:prefs'/></query>",
        ] {
            let document = Document::parse(xml).unwrap();
            assert!(private_children(document.root_element()).is_err());
        }
    }

    #[test]
    fn private_bad_format_uses_the_historical_stanza_condition_namespace() {
        let error = private_bad_format("get-empty");
        assert!(error.contains("<bad-format xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"));
        assert!(!error.contains("<not-acceptable"));
        assert!(!error.contains("<bad-format xmlns='jabber:iq:private'"));
    }

    #[test]
    fn legacy_url_projection_preserves_only_valid_http_bookmarks() {
        let projected = legacy_url_bookmarks(
            "<storage xmlns='storage:bookmarks'><conference jid='room@conference.example'/><url name='Docs &amp; Help' url='HTTPS://example.test/docs'/><url url='ftp://example.test/file'/></storage>",
        );
        assert_eq!(
            projected,
            "<url name='Docs &amp; Help' url='HTTPS://example.test/docs'/>"
        );
    }

    #[test]
    fn bookmark_compatibility_suppresses_unchanged_events() {
        let current = [(
            "room@conference.example".to_owned(),
            "<item id='room@conference.example'><conference xmlns='urn:xmpp:bookmarks:1' autojoin='true'></conference></item>".to_owned(),
        )];
        let current_refs = current
            .iter()
            .map(|(id, payload)| (id.as_str(), payload.as_str()))
            .collect::<Vec<_>>();
        let identical = [(current[0].0.as_str(), current[0].1.as_str())];
        assert!(
            bookmark_event_fragment(&plan_pep_bookmark_event(&current_refs, &identical))
                .unwrap()
                .is_empty()
        );

        let removed = bookmark_event_fragment(&plan_pep_bookmark_event(&[], &identical)).unwrap();
        assert_eq!(removed, "<retract id='room@conference.example'/>");
    }

    #[test]
    fn private_xml_target_is_strictly_the_authenticated_bare_jid() {
        assert!(private_target_is_self(None, "alice", "example.test"));
        assert!(private_target_is_self(
            Some("alice@EXAMPLE.test"),
            "alice",
            "example.test"
        ));
        assert!(!private_target_is_self(
            Some("alice@example.test/Phone"),
            "alice",
            "example.test"
        ));
        assert!(!private_target_is_self(
            Some("bob@example.test"),
            "alice",
            "example.test"
        ));
        assert!(!private_target_is_self(
            Some("alice@remote.test"),
            "alice",
            "example.test"
        ));
    }
}
