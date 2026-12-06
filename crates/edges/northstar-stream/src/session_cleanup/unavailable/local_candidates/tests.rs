use super::*;
use crate::local_routes::session::test_online_session;
use uuid::Uuid;

struct Table {
    sessions: DashMap<String, OnlineSession>,
    accounts: Vec<Uuid>,
}

/// alice/a1 (available), alice/a2 (unavailable), bob/b1 (available),
/// carol/c1 (available) and dave/d1 (available but not routable).
fn table() -> Table {
    let sessions = DashMap::new();
    let accounts: Vec<_> = (0..4).map(|_| Uuid::new_v4()).collect();
    for (account, jid, available, routable) in [
        (accounts[0], "alice@example.test/a1", true, true),
        (accounts[0], "alice@example.test/a2", false, true),
        (accounts[1], "bob@example.test/b1", true, true),
        (accounts[2], "carol@example.test/c1", true, true),
        (accounts[3], "dave@example.test/d1", true, false),
    ] {
        let resource = jid.rsplit_once('/').unwrap().1;
        let (session, _receiver) = test_online_session(account, 1, Uuid::new_v4(), resource, 4);
        session.available.store(available, Ordering::Release);
        session.routable.store(routable, Ordering::Release);
        sessions.insert(jid.to_owned(), session);
    }
    Table { sessions, accounts }
}

fn jids(candidates: &[TerminalRouteCandidate]) -> Vec<&str> {
    let mut jids: Vec<_> = candidates
        .iter()
        .map(|candidate| candidate.route.full_jid.as_str())
        .collect();
    jids.sort_unstable();
    jids
}

fn grant(table: &Table, jid: &str, account: Uuid) -> DirectedGrant {
    let session = table.sessions.get(jid).unwrap();
    DirectedGrant {
        scope: jid.to_owned(),
        route: TerminalRoute {
            full_jid: jid.to_owned(),
            account_id: account,
            auth_generation: session.auth_generation.into(),
            connection_id: session.connection_id,
            node_id: None,
        },
    }
}

#[test]
fn only_available_peer_routes_are_captured() {
    let table = table();
    let peers = [
        "alice@example.test".to_owned(),
        "bob@example.test".to_owned(),
    ];
    let candidates = local_candidates(&table.sessions, AvailableAudience::Peers(&peers), &[]);
    assert_eq!(
        jids(&candidates),
        ["alice@example.test/a1", "bob@example.test/b1"]
    );
    assert!(candidates.iter().all(|candidate| candidate.available));
}

#[test]
fn an_unavailable_source_captures_nothing_without_grants() {
    let table = table();
    assert!(local_candidates(&table.sessions, AvailableAudience::DirectedOnly, &[]).is_empty());
}

#[test]
fn a_failed_roster_hint_keeps_every_available_route() {
    let table = table();
    let candidates = local_candidates(&table.sessions, AvailableAudience::Any, &[]);
    assert_eq!(
        jids(&candidates),
        [
            "alice@example.test/a1",
            "bob@example.test/b1",
            "carol@example.test/c1"
        ]
    );
}

#[test]
fn a_directed_grant_keeps_its_exact_transport_even_when_unavailable() {
    let table = table();
    let exact = grant(&table, "alice@example.test/a2", table.accounts[0]);
    let mut replaced = grant(&table, "carol@example.test/c1", table.accounts[2]);
    replaced.route.connection_id = Uuid::new_v4();
    let candidates = local_candidates(
        &table.sessions,
        AvailableAudience::DirectedOnly,
        &[exact, replaced],
    );
    assert_eq!(jids(&candidates), ["alice@example.test/a2"]);
    assert!(!candidates[0].available);
}
