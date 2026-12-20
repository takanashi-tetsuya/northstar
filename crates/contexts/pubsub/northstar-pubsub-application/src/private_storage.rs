//! Application boundary for XEP-0049 private XML and bookmark compatibility.
//!
//! Applies storage quotas and preserves modern bookmark extensions when a
//! legacy client writes bookmarks. The repository supplies a coherent snapshot;
//! publication commits private XML, PEP and its outbox together.

use anyhow::Result;
use northstar_pubsub_core::PubSubAccount;
use northstar_xml_builder::rewrite::{append_validated_child_to_range, element_for_context};
use uuid::Uuid;

pub const LEGACY_BOOKMARKS: &str = "storage:bookmarks";
pub const BOOKMARKS2: &str = "urn:xmpp:bookmarks:1";
const PRIVATE_XML_MAX_ACCOUNT_BYTES: i64 = 8 * 1024 * 1024;
pub const MAX_BOOKMARK_ITEMS: usize = northstar_pubsub_core::PEP_MAX_ITEMS as usize;

#[derive(Clone, Copy, Debug)]
pub struct PrivateXmlEntry<'a> {
    pub element_name: &'a str,
    pub element_ns: &'a str,
    pub xml_data: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyBookmarkSnapshot {
    pub private_xml: Option<String>,
    pub modern_node_exists: bool,
    pub modern_items: Vec<(String, String)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrivateXmlReadEntry {
    Stored(String),
    Absent,
    LegacyBookmarks(LegacyBookmarkSnapshot),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivateXmlWriteOutcome {
    Stored,
    QuotaExceeded,
    StaleAuthority,
}

pub trait PrivateStorageRepository: Send + Sync {
    /// Read one entry per element name from the same snapshot, preserving order and duplicates.
    /// The `storage` element in `storage:bookmarks` uses the legacy bookmark projection.
    fn read_batch(
        &self,
        owner_id: Uuid,
        namespace: &str,
        element_names: &[&str],
    ) -> impl std::future::Future<Output = Result<Vec<PrivateXmlReadEntry>>> + Send;
    fn legacy_bookmark_snapshot(
        &self,
        owner_id: Uuid,
    ) -> impl std::future::Future<Output = Result<LegacyBookmarkSnapshot>> + Send;
    fn set_batch(
        &self,
        owner: &PubSubAccount,
        entries: &[PrivateXmlEntry<'_>],
        max_bytes: i64,
    ) -> impl std::future::Future<Output = Result<PrivateXmlWriteOutcome>> + Send;
}
#[derive(Clone)]
pub struct PrivateStorageService<R> {
    repository: R,
    pep_max_nodes: i64,
    pep_max_storage_bytes: i64,
}
impl<R: PrivateStorageRepository> PrivateStorageService<R> {
    pub fn new(repository: R, pep_max_nodes: i64, pep_max_storage_bytes: i64) -> Self {
        Self {
            repository,
            pep_max_nodes,
            pep_max_storage_bytes,
        }
    }
    pub async fn read_batch(
        &self,
        owner_id: Uuid,
        namespace: &str,
        element_names: &[&str],
    ) -> Result<Vec<PrivateXmlReadEntry>> {
        self.repository
            .read_batch(owner_id, namespace, element_names)
            .await
    }
    pub async fn legacy_bookmark_snapshot(&self, owner_id: Uuid) -> Result<LegacyBookmarkSnapshot> {
        self.repository.legacy_bookmark_snapshot(owner_id).await
    }
    /// Capture one optimistic revision before the protocol renders event bytes.
    pub async fn prepare_legacy_bookmark_write(
        &self,
        owner_id: Uuid,
        items: &mut [(String, String)],
    ) -> Result<Vec<(String, String)>> {
        let snapshot = self.legacy_bookmark_snapshot(owner_id).await?;
        preserve_bookmark_extensions(items, &snapshot.modern_items);
        Ok(snapshot.modern_items)
    }
    pub async fn set_batch(
        &self,
        owner: &PubSubAccount,
        entries: &[PrivateXmlEntry<'_>],
    ) -> Result<PrivateXmlWriteOutcome> {
        self.repository
            .set_batch(owner, entries, PRIVATE_XML_MAX_ACCOUNT_BYTES)
            .await
    }
    pub fn legacy_bookmark_limits(&self) -> (i64, i64, i64) {
        (
            PRIVATE_XML_MAX_ACCOUNT_BYTES,
            self.pep_max_nodes,
            self.pep_max_storage_bytes,
        )
    }
}
/// Carries each previous bookmark's `<extensions/>` over to the rewritten
/// item with the same id.
///
/// Both payloads are parsed. The extensions element is the previous
/// conference's direct child; it is copied with the namespace bindings it
/// inherited (`element_for_context`) and appended inside the new conference
/// element's own parsed range (`append_validated_child_to_range`), which also
/// covers a self-closing `<conference/>`. A new item that already has
/// extensions, has no bookmarks conference, or would not parse after the
/// insertion is left unchanged.
pub fn preserve_bookmark_extensions(items: &mut [(String, String)], previous: &[(String, String)]) {
    let previous = previous
        .iter()
        .map(|(item_id, payload)| (item_id.as_str(), payload.as_str()))
        .collect::<std::collections::HashMap<_, _>>();
    for (item_id, item_xml) in items {
        let Some(previous_xml) = previous.get(item_id.as_str()) else {
            continue;
        };
        if let Some(preserved) = with_previous_extensions(item_xml, previous_xml) {
            *item_xml = preserved;
        }
    }
}

fn bookmarks_element(node: roxmltree::Node<'_, '_>, name: &str) -> bool {
    node.is_element()
        && node.tag_name().name() == name
        && node.tag_name().namespace() == Some(BOOKMARKS2)
}

/// The stored item's conference: the root itself, or a direct child of the
/// `<item/>` root.
fn bookmark_conference<'a, 'input>(
    document: &'a roxmltree::Document<'input>,
) -> Option<roxmltree::Node<'a, 'input>> {
    let root = document.root_element();
    if bookmarks_element(root, "conference") {
        return Some(root);
    }
    root.children()
        .find(|child| bookmarks_element(*child, "conference"))
}

fn with_previous_extensions(item_xml: &str, previous_xml: &str) -> Option<String> {
    let previous = roxmltree::Document::parse(previous_xml).ok()?;
    let extensions = bookmark_conference(&previous)?
        .children()
        .find(|child| bookmarks_element(*child, "extensions"))?;
    let current = roxmltree::Document::parse(item_xml).ok()?;
    let conference = bookmark_conference(&current)?;
    if conference
        .children()
        .any(|child| bookmarks_element(child, "extensions"))
    {
        return None;
    }
    let fragment = element_for_context(previous_xml, extensions, conference)?;
    let preserved = append_validated_child_to_range(item_xml, conference.range(), &fragment)?;
    roxmltree::Document::parse(&preserved).ok()?;
    Some(preserved)
}

#[cfg(test)]
mod bookmark_extension_hostile_tests;

#[cfg(test)]
mod tests {
    use super::*;

    struct UnavailableSnapshot;
    impl PrivateStorageRepository for UnavailableSnapshot {
        async fn read_batch(
            &self,
            _: Uuid,
            _: &str,
            _: &[&str],
        ) -> Result<Vec<PrivateXmlReadEntry>> {
            unreachable!()
        }
        async fn legacy_bookmark_snapshot(&self, _: Uuid) -> Result<LegacyBookmarkSnapshot> {
            anyhow::bail!("snapshot unavailable")
        }
        async fn set_batch(
            &self,
            _: &PubSubAccount,
            _: &[PrivateXmlEntry<'_>],
            _: i64,
        ) -> Result<PrivateXmlWriteOutcome> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn failed_snapshot_leaves_the_callers_bookmark_payload_intact() {
        let service = PrivateStorageService::new(UnavailableSnapshot, 100, 8_000_000);
        let mut items = vec![(
            "room@conference.test".to_owned(),
            "<conference xmlns='urn:xmpp:bookmarks:1'></conference>".to_owned(),
        )];
        let original = items.clone();
        assert!(service
            .prepare_legacy_bookmark_write(Uuid::new_v4(), &mut items)
            .await
            .unwrap_err()
            .to_string()
            .contains("snapshot unavailable"));
        assert_eq!(items, original);
    }
}
