//! Capability-free XEP-0313 MAM archive domain models, visibility projections,
//! and RSM paging boundaries.

#![forbid(unsafe_code)]

mod authority;
pub mod mam_parse;

pub use authority::*;

use northstar_time::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArchiveBoundary {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MamMucRowMetadata {
    pub nick: String,
    pub message_kind: String,
    pub retracted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArchiveRow {
    pub id: Uuid,
    pub peer_jid: String,
    pub stanza: String,
    pub encrypted: bool,
    /// The client-provided stanza id, when one was present at admission.
    /// This is distinct from `id`, which is the immutable MAM archive UID.
    pub stanza_id: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub muc: Option<MamMucRowMetadata>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArchivePage {
    pub rows: Vec<ArchiveRow>,
    /// The number of results the form selects, or `None` when it exceeds
    /// [`MAM_COUNT_LIMIT`]. RSM lets a responder omit `<count/>`.
    pub total: Option<i64>,
    /// The first returned row's index, or `None` when it exceeds
    /// [`MAM_COUNT_LIMIT`]. RSM lets a responder omit the index.
    pub first_index: Option<i64>,
    pub complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MamPreferences {
    pub default_policy: String,
    pub always: Vec<String>,
    pub never: Vec<String>,
}

impl Default for MamPreferences {
    fn default() -> Self {
        Self {
            default_policy: "always".to_owned(),
            always: Vec::new(),
            never: Vec::new(),
        }
    }
}

/// Facts read from one database statement for personal-message archiving.
/// A full-JID preference overrides its bare-JID and account defaults.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MamArchiveAdmissionFacts<'a> {
    pub full_jid_policy: Option<&'a str>,
    pub bare_jid_policy: Option<&'a str>,
    pub default_policy: Option<&'a str>,
    pub roster_member: bool,
}

pub fn decide_mam_archive_admission(facts: MamArchiveAdmissionFacts<'_>) -> bool {
    match facts
        .full_jid_policy
        .or(facts.bare_jid_policy)
        .or(facts.default_policy)
        .unwrap_or("always")
    {
        "always" => true,
        "roster" => facts.roster_member,
        _ => false,
    }
}

/// A MIX MAM peer filter reveals publisher JIDs, so only channels that expose
/// those JIDs may accept one. Ordinary archive reads use the node's own policy.
pub fn mix_mam_peer_filter_allowed(jid_visibility: &str, has_peer_filter: bool) -> bool {
    !has_peer_filter || jid_visibility == "visible"
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MamBlockedIdentitySource {
    /// Personal and MUC rows retain the sender's resource for exact blocks.
    ResourceAware,
    /// MIX messages store a bare publisher JID, so a resource block cannot match.
    BarePublisher,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MamBlockedPattern {
    Full(String),
    Bare(String),
    Domain(String),
}

/// Classify stored XEP-0191 JIDs before building an authorized MAM query.
/// Invalid legacy entries keep their existing non-matching behavior.
pub fn classify_mam_blocked_jids(
    values: impl IntoIterator<Item = String>,
    source: MamBlockedIdentitySource,
) -> Vec<MamBlockedPattern> {
    values
        .into_iter()
        .filter_map(|value| {
            let jid = northstar_xmpp_types::CanonicalJid::parse(&value).ok()?;
            if jid.resourcepart().is_some() {
                (source == MamBlockedIdentitySource::ResourceAware)
                    .then(|| MamBlockedPattern::Full(jid.to_string()))
            } else if jid.localpart().is_some() {
                Some(MamBlockedPattern::Bare(jid.bare()))
            } else {
                Some(MamBlockedPattern::Domain(jid.domainpart().to_owned()))
            }
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MamRsmPage {
    First,
    Last,
    Before(Uuid),
    After(Uuid),
    Index(i64),
}

pub type ArchivePoint = (DateTime<Utc>, Uuid);

/// Cursor timestamps have already been resolved in the authorized database
/// snapshot before the pure paging policy runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolvedMamRsmPage {
    First,
    Last,
    Before(ArchivePoint),
    After(ArchivePoint),
    Index(i64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MamQueryBounds {
    pub after: Option<ArchivePoint>,
    pub before: Option<ArchivePoint>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MamPageWindow {
    pub after: Option<ArchivePoint>,
    pub before: Option<ArchivePoint>,
    pub descending: bool,
    pub offset: Option<i64>,
    pub fetch_limit: i64,
}

impl MamPageWindow {
    pub fn bounds(self) -> MamQueryBounds {
        MamQueryBounds {
            after: self.after,
            before: self.before,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MamQueryPlan {
    /// The form filters define the total and the first result's index. RSM
    /// cursors narrow only the selected page.
    pub count_bounds: MamQueryBounds,
}

impl MamQueryPlan {
    pub fn from_form_points(
        form_after: Option<ArchivePoint>,
        form_before: Option<ArchivePoint>,
    ) -> Self {
        Self {
            count_bounds: MamQueryBounds {
                after: form_after,
                before: form_before,
            },
        }
    }

    pub fn page_window(self, page: ResolvedMamRsmPage, max: i64) -> MamPageWindow {
        plan_mam_page(self.count_bounds.after, self.count_bounds.before, page, max)
    }
}

/// Intersect form and RSM bounds without changing the authorized SQL snapshot.
pub fn plan_mam_page(
    form_after: Option<ArchivePoint>,
    form_before: Option<ArchivePoint>,
    page: ResolvedMamRsmPage,
    max: i64,
) -> MamPageWindow {
    let (rsm_after, rsm_before, descending, offset) = match page {
        ResolvedMamRsmPage::First => (None, None, false, None),
        ResolvedMamRsmPage::Last => (None, None, true, None),
        ResolvedMamRsmPage::Before(point) => (None, Some(point), true, None),
        ResolvedMamRsmPage::After(point) => (Some(point), None, false, None),
        ResolvedMamRsmPage::Index(index) => (None, None, false, Some(index)),
    };
    MamPageWindow {
        after: form_after.into_iter().chain(rsm_after).max(),
        before: form_before.into_iter().chain(rsm_before).min(),
        descending,
        offset,
        fetch_limit: max.max(0).saturating_add(1),
    }
}

/// Archive counts stop after this many rows, so a page of a large archive
/// costs a bounded count rather than a scan of every matching row. A count
/// that reaches past the limit is reported as unknown.
pub const MAM_COUNT_LIMIT: i64 = 10_000;

/// Interpret a count taken with `LIMIT MAM_COUNT_LIMIT + 1`: exact below the
/// cap, unknown above it.
pub fn exact_mam_count(capped: i64) -> Option<i64> {
    (capped <= MAM_COUNT_LIMIT).then_some(capped)
}

/// How the index of a page's first row is found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MamFirstIndex {
    /// Follows from the page position and the total without another query.
    Known(i64),
    /// Needs a count of the form's rows before the first returned row.
    Count,
}

/// A page that starts at the form's start, at an RSM index, or (with an exact
/// total) at its end needs no second count for its first index. Only pages
/// that start at a cursor do. `returned` is the row count after trimming.
pub fn mam_first_index(
    page: ResolvedMamRsmPage,
    total: Option<i64>,
    returned: usize,
) -> MamFirstIndex {
    match page {
        ResolvedMamRsmPage::First => MamFirstIndex::Known(0),
        ResolvedMamRsmPage::Index(index) => MamFirstIndex::Known(index),
        ResolvedMamRsmPage::Last => match total {
            Some(total) => MamFirstIndex::Known(
                total.saturating_sub(i64::try_from(returned).unwrap_or(i64::MAX)),
            ),
            None => MamFirstIndex::Count,
        },
        ResolvedMamRsmPage::Before(_) | ResolvedMamRsmPage::After(_) => MamFirstIndex::Count,
    }
}

/// A page ends before the row that would take its stored stanzas past this
/// many bytes, but has one row at least. The client asks for the rest with the
/// next page. The rows of a page do not wait for the acknowledgements of the
/// client (XEP-0198), so they must fit beside what it already owes.
pub const MAM_PAGE_BYTES: i64 = 1024 * 1024;

/// Turn the extra row into the RSM completion flag and restore wire order for
/// backward pages. `selected` counts the rows the query found, up to one more
/// than `max`; `rows` lacks those that [`MAM_PAGE_BYTES`] cut off. The SQL
/// adapters still choose rows in one snapshot.
pub fn finish_mam_page<T>(
    mut rows: Vec<T>,
    selected: i64,
    max: i64,
    descending: bool,
) -> (Vec<T>, bool) {
    let limit = usize::try_from(max.max(0)).unwrap_or(usize::MAX);
    rows.truncate(limit);
    let complete = i64::try_from(rows.len()).is_ok_and(|returned| returned >= selected);
    if descending {
        rows.reverse();
    }
    (rows, complete)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MamRoomReadDecision {
    Forbidden,
    Allowed { reveal_real_jid: bool },
}

/// Decide archive visibility from facts read in the authorized room snapshot.
/// Local and federated readers use the same policy before projecting rows.
/// A peer filter is allowed only when the reader may see real sender JIDs.
pub fn decide_mam_room_read(
    members_only: bool,
    non_anonymous: bool,
    password_protected: bool,
    affiliation: Option<&str>,
    currently_joined: bool,
    has_peer_filter: bool,
) -> MamRoomReadDecision {
    if affiliation == Some("outcast")
        || (members_only && !matches!(affiliation, Some("owner" | "admin" | "member")))
        || (password_protected && !currently_joined)
    {
        return MamRoomReadDecision::Forbidden;
    }
    let reveal_real_jid = non_anonymous || matches!(affiliation, Some("owner" | "admin"));
    if has_peer_filter && !reveal_real_jid {
        return MamRoomReadDecision::Forbidden;
    }
    MamRoomReadDecision::Allowed { reveal_real_jid }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MamArchiveQuery {
    pub with_jid: Option<String>,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    pub before_id: Option<Uuid>,
    pub after_id: Option<Uuid>,
    pub ids: Vec<Uuid>,
    pub page: MamRsmPage,
    pub max: i64,
}

/// IDs whose existence and visibility must be checked before a MAM page is
/// selected. A cursor is valid independently of the query's other filters.
pub fn mam_referenced_ids(query: &MamArchiveQuery) -> Vec<Uuid> {
    let mut ids = query.ids.clone();
    ids.extend(query.before_id);
    ids.extend(query.after_id);
    match query.page {
        MamRsmPage::Before(id) | MamRsmPage::After(id) => ids.push(id),
        MamRsmPage::First | MamRsmPage::Last | MamRsmPage::Index(_) => {}
    }
    ids.into_iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedMamQuery {
    pub plan: MamQueryPlan,
    pub page: ResolvedMamRsmPage,
}

/// Resolve every referenced UID from points visible in the same archive
/// snapshot. Cursors need not match the form filters, but each must be visible
/// to the reader before it can bound the page.
pub fn resolve_mam_query(
    query: &MamArchiveQuery,
    visible_points: &HashMap<Uuid, DateTime<Utc>>,
) -> Option<ResolvedMamQuery> {
    if !mam_referenced_ids(query)
        .iter()
        .all(|id| visible_points.contains_key(id))
    {
        return None;
    }

    let point = |id: Uuid| Some((*visible_points.get(&id)?, id));
    let form_after = query.after_id.and_then(point);
    let form_before = query.before_id.and_then(point);
    let page = match query.page {
        MamRsmPage::First => ResolvedMamRsmPage::First,
        MamRsmPage::Last => ResolvedMamRsmPage::Last,
        MamRsmPage::Index(index) => ResolvedMamRsmPage::Index(index),
        MamRsmPage::After(id) => ResolvedMamRsmPage::After(point(id)?),
        MamRsmPage::Before(id) => ResolvedMamRsmPage::Before(point(id)?),
    };
    Some(ResolvedMamQuery {
        plan: MamQueryPlan::from_form_points(form_after, form_before),
        page,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MamRoomArchiveAccess {
    pub room_id: Uuid,
    pub localpart: String,
    pub occupant_id_secret: Vec<u8>,
    pub reveal_real_jid: bool,
}

impl MamRoomArchiveAccess {
    pub fn new(
        room_id: Uuid,
        localpart: String,
        occupant_id_secret: Vec<u8>,
        reveal_real_jid: bool,
    ) -> Self {
        Self {
            room_id,
            localpart,
            occupant_id_secret,
            reveal_real_jid,
        }
    }

    pub fn room_id(&self) -> Uuid {
        self.room_id
    }

    pub fn localpart(&self) -> &str {
        &self.localpart
    }

    pub fn occupant_id_secret(&self) -> &[u8] {
        &self.occupant_id_secret
    }

    pub fn reveal_real_jid(&self) -> bool {
        self.reveal_real_jid
    }
}

/// Repository-level read outcome containing full archive access including room ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MamDbRoomReadOutcome<T> {
    Allowed {
        access: MamRoomArchiveAccess,
        value: T,
    },
    Missing,
    Forbidden,
    StaleAccount,
}

/// Service-level read outcome exposing authorized room access (without room UUID).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MamRoomReadOutcome<T> {
    Allowed { access: MamRoomAccess, value: T },
    Missing,
    Forbidden,
    StaleAccount,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MamRoomAccess {
    pub localpart: String,
    pub occupant_id_secret: Vec<u8>,
    pub reveal_real_jid: bool,
}

impl MamRoomAccess {
    pub fn new(localpart: String, occupant_id_secret: Vec<u8>, reveal_real_jid: bool) -> Self {
        Self {
            localpart,
            occupant_id_secret,
            reveal_real_jid,
        }
    }

    pub fn localpart(&self) -> &str {
        &self.localpart
    }

    pub fn occupant_id_secret(&self) -> &[u8] {
        &self.occupant_id_secret
    }

    pub fn reveal_real_jid(&self) -> bool {
        self.reveal_real_jid
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MamRoomAccessOutcome {
    Allowed(MamRoomAccess),
    Missing,
    Forbidden,
    StaleAccount,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FederatedMamStreamRow {
    pub id: Uuid,
    pub peer_jid: String,
    pub stanza: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub muc: Option<MamMucRowMetadata>,
}

impl FederatedMamStreamRow {
    pub fn new(id: Uuid, peer_jid: String, stanza: String, created_at: DateTime<Utc>) -> Self {
        Self {
            id,
            peer_jid,
            stanza,
            created_at,
            encrypted: false,
            muc: None,
        }
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn peer_jid(&self) -> &str {
        &self.peer_jid
    }

    pub fn stanza(&self) -> &str {
        &self.stanza
    }

    pub fn created_at(&self) -> &DateTime<Utc> {
        &self.created_at
    }

    pub fn encrypted(&self) -> bool {
        self.encrypted
    }

    pub fn muc(&self) -> Option<&MamMucRowMetadata> {
        self.muc.as_ref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederatedMamStreamPage {
    pub access: MamRoomAccess,
    pub rows: Vec<FederatedMamStreamRow>,
    pub total: Option<i64>,
    pub first_index: Option<i64>,
    pub complete: bool,
}

impl FederatedMamStreamPage {
    pub fn new(
        access: MamRoomAccess,
        rows: Vec<FederatedMamStreamRow>,
        total: Option<i64>,
        first_index: Option<i64>,
        complete: bool,
    ) -> Self {
        Self {
            access,
            rows,
            total,
            first_index,
            complete,
        }
    }

    pub fn access(&self) -> &MamRoomAccess {
        &self.access
    }

    pub fn rows(&self) -> &[FederatedMamStreamRow] {
        &self.rows
    }

    pub fn total(&self) -> Option<i64> {
        self.total
    }

    pub fn first_index(&self) -> Option<i64> {
        self.first_index
    }

    pub fn complete(&self) -> bool {
        self.complete
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FederatedMamAdmissionOutcome {
    Queued,
    Missing,
    Forbidden,
    PageMissing,
    OutboxRejected,
}

/// Pure helper to check if a query's time range is logically valid (`start <= end`).
pub fn validate_query_time_range(start: Option<DateTime<Utc>>, end: Option<DateTime<Utc>>) -> bool {
    match (start, end) {
        (Some(start), Some(end)) => start <= end,
        _ => true,
    }
}

/// A federated metadata request carries the canonical actor derived from an
/// authenticated S2S connection. Page reads still use atomic stream admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederatedMamMetadataCommand {
    localpart: String,
    authority: MamRoomReadAuthority,
}

impl FederatedMamMetadataCommand {
    /// `authenticated_domain` must come from the authenticated S2S connection;
    /// this constructor checks the binding but cannot authenticate the caller.
    pub fn from_authenticated_actor(
        localpart: String,
        authenticated_domain: &str,
        actor_full_jid: &str,
        occupancy: Option<MamOccupancyProof>,
    ) -> Option<Self> {
        let domain = northstar_xmpp_types::CanonicalJid::parse(authenticated_domain).ok()?;
        let actor = northstar_xmpp_types::CanonicalJid::parse(actor_full_jid).ok()?;
        if domain.localpart().is_some()
            || domain.resourcepart().is_some()
            || actor.localpart().is_none()
            || actor.resourcepart().is_none()
            || actor.domainpart() != domain.domainpart()
        {
            return None;
        }
        Some(Self {
            localpart,
            authority: MamRoomReadAuthority {
                full_jid: actor.to_string(),
                occupancy,
            },
        })
    }

    pub fn localpart(&self) -> &str {
        &self.localpart
    }

    pub fn authority(&self) -> &MamRoomReadAuthority {
        &self.authority
    }
}

/// Outcome of executing a MAM metadata command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MamMetadataResult {
    Boundaries {
        room: Option<MamRoomAccess>,
        start: Option<ArchiveBoundary>,
        end: Option<ArchiveBoundary>,
    },
    ItemNotFound,
    Forbidden,
    StaleAccount,
}

impl MamMetadataResult {
    pub fn from_room_read(
        outcome: MamRoomReadOutcome<(Option<ArchiveBoundary>, Option<ArchiveBoundary>)>,
    ) -> Self {
        match outcome {
            MamRoomReadOutcome::Allowed {
                access,
                value: (start, end),
            } => Self::Boundaries {
                room: Some(access),
                start,
                end,
            },
            MamRoomReadOutcome::Missing => Self::ItemNotFound,
            MamRoomReadOutcome::Forbidden => Self::Forbidden,
            MamRoomReadOutcome::StaleAccount => Self::StaleAccount,
        }
    }
}

/// Authorization and paging context for one atomic federated room archive response.
#[derive(Clone, Copy, Debug)]
pub struct FederatedMamStreamRequest<'a> {
    pub target_domain: &'a str,
    pub localpart: &'a str,
    pub authority: &'a MamRoomReadAuthority,
    pub query: &'a MamArchiveQuery,
}

impl<'a> FederatedMamStreamRequest<'a> {
    pub fn new(
        target_domain: &'a str,
        localpart: &'a str,
        authority: &'a MamRoomReadAuthority,
        query: &'a MamArchiveQuery,
    ) -> Self {
        Self {
            target_domain,
            localpart,
            authority,
            query,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_range_validation() {
        let t1 = Utc::now();
        let t2 = t1 + northstar_time::Duration::seconds(60);
        assert!(validate_query_time_range(Some(t1), Some(t2)));
        assert!(validate_query_time_range(Some(t1), Some(t1)));
        assert!(!validate_query_time_range(Some(t2), Some(t1)));
        assert!(validate_query_time_range(Some(t1), None));
        assert!(validate_query_time_range(None, Some(t2)));
        assert!(validate_query_time_range(None, None));
    }

    #[test]
    fn preferences_default() {
        let prefs = MamPreferences::default();
        assert_eq!(prefs.default_policy, "always");
        assert!(prefs.always.is_empty());
        assert!(prefs.never.is_empty());
    }

    #[test]
    fn archive_admission_respects_preference_precedence_and_roster() {
        let mut facts = MamArchiveAdmissionFacts {
            full_jid_policy: Some("never"),
            bare_jid_policy: Some("always"),
            default_policy: Some("always"),
            roster_member: true,
        };
        assert!(!decide_mam_archive_admission(facts));
        facts.full_jid_policy = Some("always");
        facts.bare_jid_policy = Some("never");
        assert!(decide_mam_archive_admission(facts));
        facts.full_jid_policy = None;
        assert!(!decide_mam_archive_admission(facts));
        facts.bare_jid_policy = None;
        facts.default_policy = Some("roster");
        facts.roster_member = false;
        assert!(!decide_mam_archive_admission(facts));
        facts.roster_member = true;
        assert!(decide_mam_archive_admission(facts));
        facts.default_policy = Some("unknown");
        assert!(!decide_mam_archive_admission(facts));
        facts.default_policy = None;
        assert!(decide_mam_archive_admission(facts));
    }

    #[test]
    fn mix_mam_peer_filter_requires_visible_jids() {
        assert!(mix_mam_peer_filter_allowed("visible", true));
        assert!(mix_mam_peer_filter_allowed("visible", false));
        for visibility in ["hidden", "maybe", "unexpected"] {
            assert!(!mix_mam_peer_filter_allowed(visibility, true));
            assert!(mix_mam_peer_filter_allowed(visibility, false));
        }
    }

    #[test]
    fn blocked_jids_use_the_source_identity_scope() {
        let values = [
            "alice@example.test/Phone",
            "bob@example.test",
            "example.test",
            "a@@example.test",
        ]
        .map(str::to_owned);
        assert_eq!(
            classify_mam_blocked_jids(values.clone(), MamBlockedIdentitySource::ResourceAware),
            vec![
                MamBlockedPattern::Full("alice@example.test/Phone".to_owned()),
                MamBlockedPattern::Bare("bob@example.test".to_owned()),
                MamBlockedPattern::Domain("example.test".to_owned()),
            ]
        );
        assert_eq!(
            classify_mam_blocked_jids(values, MamBlockedIdentitySource::BarePublisher),
            vec![
                MamBlockedPattern::Bare("bob@example.test".to_owned()),
                MamBlockedPattern::Domain("example.test".to_owned()),
            ]
        );
    }

    #[test]
    fn capped_counts_are_exact_only_below_the_limit() {
        assert_eq!(exact_mam_count(0), Some(0));
        assert_eq!(exact_mam_count(MAM_COUNT_LIMIT), Some(MAM_COUNT_LIMIT));
        assert_eq!(exact_mam_count(MAM_COUNT_LIMIT + 1), None);
    }

    #[test]
    fn first_index_needs_a_count_only_at_a_cursor() {
        let point = (Utc::now(), Uuid::new_v4());
        assert_eq!(
            mam_first_index(ResolvedMamRsmPage::First, None, 3),
            MamFirstIndex::Known(0)
        );
        assert_eq!(
            mam_first_index(ResolvedMamRsmPage::Index(7), None, 3),
            MamFirstIndex::Known(7)
        );
        assert_eq!(
            mam_first_index(ResolvedMamRsmPage::Last, Some(12), 3),
            MamFirstIndex::Known(9)
        );
        assert_eq!(
            mam_first_index(ResolvedMamRsmPage::Last, None, 3),
            MamFirstIndex::Count
        );
        for page in [
            ResolvedMamRsmPage::After(point),
            ResolvedMamRsmPage::Before(point),
        ] {
            assert_eq!(mam_first_index(page, Some(12), 3), MamFirstIndex::Count);
        }
    }

    #[test]
    fn room_access_and_stream_rows() {
        let access = MamRoomAccess::new("general".to_string(), vec![1, 2, 3], false);
        assert_eq!(access.localpart(), "general");
        assert_eq!(access.occupant_id_secret(), &[1, 2, 3]);
        assert!(!access.reveal_real_jid());

        let id = Uuid::new_v4();
        let now = Utc::now();
        let row = FederatedMamStreamRow::new(
            id,
            "peer@example.test".to_string(),
            "<message/>".to_string(),
            now,
        );
        assert_eq!(row.id(), id);
        assert_eq!(row.peer_jid(), "peer@example.test");
        assert_eq!(row.stanza(), "<message/>");
        assert_eq!(row.created_at(), &now);
    }

    #[test]
    fn page_window_uses_the_tighter_form_and_rsm_bounds() {
        let point = |seconds| (DateTime::from_timestamp(seconds, 0).unwrap(), Uuid::nil());
        let after = plan_mam_page(
            Some(point(10)),
            Some(point(50)),
            ResolvedMamRsmPage::After(point(20)),
            100,
        );
        assert_eq!(after.after, Some(point(20)));
        assert_eq!(after.before, Some(point(50)));
        assert_eq!(after.fetch_limit, 101);
        assert!(!after.descending);

        let before = plan_mam_page(
            Some(point(10)),
            Some(point(50)),
            ResolvedMamRsmPage::Before(point(40)),
            0,
        );
        assert_eq!(before.after, Some(point(10)));
        assert_eq!(before.before, Some(point(40)));
        assert_eq!(before.fetch_limit, 1);
        assert!(before.descending);

        let indexed = plan_mam_page(None, None, ResolvedMamRsmPage::Index(7), 20);
        assert_eq!(indexed.offset, Some(7));
        assert_eq!(indexed.fetch_limit, 21);
    }

    #[test]
    fn query_plan_keeps_total_and_index_outside_rsm_cursor() {
        let timestamp = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let point = |id| (timestamp, Uuid::from_u128(id));
        let form_after = Some(point(10));
        let form_before = Some(point(50));

        let plan = MamQueryPlan::from_form_points(form_after, form_before);
        assert_eq!(plan.count_bounds.after, form_after);
        assert_eq!(plan.count_bounds.before, form_before);

        let after = plan.page_window(ResolvedMamRsmPage::After(point(20)), 3);
        assert_eq!(after.bounds().after, Some(point(20)));
        assert_eq!(after.bounds().before, form_before);
        assert_eq!(after.fetch_limit, 4);

        let before = plan.page_window(ResolvedMamRsmPage::Before(point(40)), 3);
        assert_eq!(before.bounds().after, form_after);
        assert_eq!(before.bounds().before, Some(point(40)));
        assert!(before.descending);

        for page in [
            ResolvedMamRsmPage::First,
            ResolvedMamRsmPage::Last,
            ResolvedMamRsmPage::Index(7),
        ] {
            assert_eq!(plan.page_window(page, 3).bounds(), plan.count_bounds);
        }
    }

    #[test]
    fn page_completion_and_wire_order_share_one_policy() {
        assert_eq!(
            finish_mam_page(vec![3, 2, 1], 3, 2, true),
            (vec![2, 3], false)
        );
        assert_eq!(finish_mam_page(vec![1, 2], 2, 2, false), (vec![1, 2], true));
        assert_eq!(
            finish_mam_page(vec![1], 1, 0, false),
            (Vec::<i32>::new(), false)
        );
        assert_eq!(
            finish_mam_page(Vec::<i32>::new(), 0, 2, false),
            (Vec::new(), true)
        );
        assert_eq!(
            finish_mam_page(vec![3, 2], 3, 5, true),
            (vec![2, 3], false),
            "the byte limit cut one row off"
        );
    }

    #[test]
    fn page_references_include_each_distinct_form_and_rsm_id() {
        let filter_id = Uuid::from_u128(1);
        let form_id = Uuid::from_u128(2);
        let rsm_id = Uuid::from_u128(3);
        let mut query = MamArchiveQuery {
            with_jid: None,
            start: None,
            end: None,
            before_id: Some(form_id),
            after_id: Some(filter_id),
            ids: vec![filter_id, form_id],
            page: MamRsmPage::After(rsm_id),
            max: 20,
        };
        let references = mam_referenced_ids(&query);
        assert_eq!(references.len(), 3);
        for id in [filter_id, form_id, rsm_id] {
            assert!(references.contains(&id));
        }

        query.ids.clear();
        query.before_id = None;
        query.after_id = None;
        for page in [MamRsmPage::First, MamRsmPage::Last, MamRsmPage::Index(5)] {
            query.page = page;
            assert!(mam_referenced_ids(&query).is_empty());
        }
        query.page = MamRsmPage::Before(rsm_id);
        assert_eq!(mam_referenced_ids(&query), vec![rsm_id]);
    }

    #[test]
    fn query_resolution_requires_every_visible_reference_before_paging() {
        let earlier = Uuid::from_u128(1);
        let cursor = Uuid::from_u128(2);
        let later = Uuid::from_u128(3);
        let timestamp = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let query = MamArchiveQuery {
            with_jid: Some("alice@example.test".to_owned()),
            start: Some(timestamp + northstar_time::Duration::days(1)),
            end: None,
            before_id: Some(later),
            after_id: Some(earlier),
            ids: vec![earlier, later],
            page: MamRsmPage::After(cursor),
            max: 20,
        };
        // The cursor is outside the form's time filter. Its authorized
        // archive point is still valid, and equal timestamps use the ID to
        // choose the page boundary.
        let mut visible = HashMap::from([
            (earlier, timestamp),
            (cursor, timestamp),
            (later, timestamp),
        ]);
        let resolved = resolve_mam_query(&query, &visible).unwrap();
        assert_eq!(resolved.plan.count_bounds.after, Some((timestamp, earlier)));
        assert_eq!(resolved.plan.count_bounds.before, Some((timestamp, later)));
        assert_eq!(
            resolved
                .plan
                .page_window(resolved.page, query.max)
                .bounds()
                .after,
            Some((timestamp, cursor))
        );

        visible.remove(&cursor);
        assert!(resolve_mam_query(&query, &visible).is_none());
        visible.insert(cursor, timestamp);
        visible.remove(&later);
        assert!(resolve_mam_query(&query, &visible).is_none());
    }

    #[test]
    fn room_read_policy_keeps_membership_and_anonymity_boundaries() {
        use MamRoomReadDecision::{Allowed, Forbidden};
        assert_eq!(
            decide_mam_room_read(false, false, false, Some("outcast"), true, false),
            Forbidden
        );
        assert_eq!(
            decide_mam_room_read(true, false, false, None, true, false),
            Forbidden
        );
        assert_eq!(
            decide_mam_room_read(false, false, true, Some("member"), false, false),
            Forbidden
        );
        assert_eq!(
            decide_mam_room_read(true, false, false, Some("member"), true, false),
            Allowed {
                reveal_real_jid: false
            }
        );
        assert_eq!(
            decide_mam_room_read(true, false, false, Some("admin"), true, false),
            Allowed {
                reveal_real_jid: true
            }
        );
        assert_eq!(
            decide_mam_room_read(false, true, false, None, false, false),
            Allowed {
                reveal_real_jid: true
            }
        );
        assert_eq!(
            decide_mam_room_read(true, false, false, Some("member"), true, true),
            Forbidden,
            "an anonymous room cannot expose its sender through a peer filter"
        );
        assert_eq!(
            decide_mam_room_read(true, false, false, Some("admin"), true, true),
            Allowed {
                reveal_real_jid: true
            }
        );
        assert_eq!(
            decide_mam_room_read(true, true, false, Some("member"), true, true),
            Allowed {
                reveal_real_jid: true
            }
        );
    }
}
