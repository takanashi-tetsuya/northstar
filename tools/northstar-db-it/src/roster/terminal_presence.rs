use super::presence_service::IsolatedDatabase;
use northstar_auth_postgres::users::{create_user, User};
use northstar_roster_postgres::privacy::{replace_privacy_list, set_active_privacy_list};
use northstar_roster_postgres::roster::block_jids;
use northstar_session_application::sm_teardown::ReplacedResource;
use northstar_session_application::sm_teardown_presence::{
    DirectedGrant, ExactPresenceAcceptance, SmTeardownPresenceService, TerminalOwner,
    TerminalPresenceRepository, TerminalPresenceRequest, TerminalPresenceTarget, TerminalRoute,
    TerminalRouteCandidate,
};
use northstar_session_postgres::capacity::{
    publish_binding_live_session_in_transaction, reserve_live_session_in_transaction,
    LiveSessionReservation,
};
use northstar_stream::{
    away_streams::{AwayStream, TestAwayStreams},
    local_routes::session::test_online_session,
    session_cleanup::unavailable::{SessionCleanupUnavailable, SessionCleanupUnavailablePorts},
};
use northstar_workflows::{
    sm, sm_teardown_presence_repository::PostgresSmTeardownPresenceRepository,
};
use northstar_xep_0016::{PrivacyAction, PrivacyItem, PrivacyList};
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

const SOURCE: &str = "alice@example.test/phone";
const PEER: &str = "bob@example.test/phone";
const BARE_PEER: &str = "bob@example.test";

async fn user(pool: &PgPool, username: &str) -> User {
    create_user(
        pool,
        username,
        "Initial password for test!42",
        false,
        true,
        4096,
        false,
    )
    .await
    .unwrap()
}

fn candidate(peer: &User) -> TerminalRouteCandidate {
    TerminalRouteCandidate {
        route: TerminalRoute {
            full_jid: PEER.to_owned(),
            account_id: peer.id,
            auth_generation: peer.auth_generation.into(),
            connection_id: Uuid::new_v4(),
            node_id: None,
        },
        available: true,
        expects_active: false,
    }
}

fn grant(route: &TerminalRoute) -> String {
    DirectedGrant {
        scope: BARE_PEER.to_owned(),
        route: route.clone(),
    }
    .encode()
}

fn live<'a>(
    owner: &User,
    connection_id: Uuid,
    directed: &'a [String],
) -> TerminalPresenceRequest<'a> {
    TerminalPresenceRequest {
        owner_id: owner.id,
        owner: TerminalOwner::Live {
            auth_generation: owner.auth_generation.into(),
            connection_id,
        },
        full_jid: SOURCE,
        active_privacy_list: None,
        available: false,
        directed,
        local_domain: "example.test",
    }
}

fn snapshot(directed_presence: Vec<String>) -> sm::SmSessionSnapshot {
    sm::SmSessionSnapshot {
        inbound_h: 0,
        outbound_h: 0,
        acked_h: 0,
        available: false,
        carbons: false,
        priority: 0,
        blocklist_requested: false,
        roster_requested: false,
        roster_version: None,
        active_privacy_list: None,
        privacy_requested: false,
        peer_ip: "127.0.0.1".parse().unwrap(),
        user_agent_id: None,
        joined_rooms: Vec::new(),
        directed_presence,
        last_presence: None,
        unacked: Vec::new(),
    }
}

async fn stream(
    pool: &PgPool,
    owner: &User,
    connection: Uuid,
    token: [u8; 32],
    snapshot: &sm::SmSessionSnapshot,
) -> Uuid {
    sm::create_sm_session(
        pool,
        &northstar_session_core::SessionEntropy::default(),
        &token,
        owner.id,
        owner.auth_generation,
        &format!("{}@example.test/phone", owner.username),
        "phone",
        "example.test",
        connection,
        snapshot,
        300,
        30,
    )
    .await
    .unwrap()
}

async fn suspend(pool: &PgPool, session: Uuid, connection: Uuid, snapshot: &sm::SmSessionSnapshot) {
    assert!(
        sm::suspend_sm_session(pool, session, connection, snapshot, 300, 64, 65_536)
            .await
            .unwrap()
    );
}

/// `peer` gets the presence of `owner`.
async fn contacts(pool: &PgPool, owner: &User, peer: &User) {
    for (actor, from, target, to, kind) in [
        (
            peer.id,
            BARE_PEER,
            owner.id,
            "alice@example.test",
            "subscribe",
        ),
        (
            owner.id,
            "alice@example.test",
            peer.id,
            BARE_PEER,
            "subscribed",
        ),
    ] {
        let stanza = format!("<presence from='{from}' to='{to}' type='{kind}'/>");
        assert!(
            northstar_workflows::roster::transition_local_presence_subscription(
                pool, actor, from, target, to, kind, &stanza,
            )
            .await
            .unwrap()
            .is_some()
        );
    }
}

async fn disable(pool: &PgPool, account: &User) {
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_user_quiesce_deletion($1,$2)")
            .bind(account.id)
            .bind(account.auth_generation)
            .fetch_one(pool)
            .await
            .unwrap()
    );
}

async fn replace(pool: &PgPool, account: &User) -> User {
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_user_delete_quiesced($1,$2)")
            .bind(account.id)
            .bind(&account.username)
            .fetch_one(pool)
            .await
            .unwrap()
    );
    user(pool, &account.username).await
}

fn recipient_rule(action: PrivacyAction) -> PrivacyList {
    PrivacyList {
        name: "selected".into(),
        items: vec![PrivacyItem {
            order: 1,
            action,
            match_type: None,
            match_value: None,
            message: false,
            iq: false,
            presence_in: true,
            presence_out: false,
        }],
    }
}

#[tokio::test]
#[ignore = "requires a random-schema TEST_DATABASE_URL"]
async fn replacement_while_terminal_policy_is_waiting_cannot_inherit_a_grant() {
    let db = IsolatedDatabase::create("terminal_replacement").await;
    let owner = user(&db.pool, "alice").await;
    let peer = user(&db.pool, "bob").await;
    let old_route = candidate(&peer);
    let directed = [grant(&old_route.route)];
    let connection = Uuid::new_v4();
    let repository = PostgresSmTeardownPresenceRepository::new(db.pool.clone());
    let mut blocker = db.pool.begin().await.unwrap();
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    // Pause the statement on a relation lock. Disabling an account does
    // not modify privacy rows and can commit while the read waits.
    sqlx::query("LOCK TABLE privacy_list_items IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let capture = tokio::spawn({
        let repository = repository.clone();
        let owner = owner.clone();
        let directed = directed.clone();
        let old_route = old_route.clone();
        async move {
            repository
                .capture_terminal_presence(&live(&owner, connection, &directed), &[old_route])
                .await
                .unwrap()
                .unwrap()
        }
    });
    crate::support::blocked_backend(&db.pool, blocker_pid).await;
    disable(&db.pool, &peer).await;
    blocker.commit().await.unwrap();
    let captured = capture.await.unwrap();
    let old_target = TerminalPresenceTarget::Route {
        route: old_route.route.clone(),
        scope: BARE_PEER.to_owned(),
    };
    assert!(captured.targets.is_empty() || captured.targets == [old_target]);
    let replacement = replace(&db.pool, &peer).await;
    assert_ne!(peer.id, replacement.id);
    assert!(repository
        .capture_terminal_presence(
            &live(&owner, connection, &directed),
            &[candidate(&replacement)],
        )
        .await
        .unwrap()
        .unwrap()
        .targets
        .is_empty());
    disable(&db.pool, &owner).await;
    let _ = replace(&db.pool, &owner).await;
    assert!(repository
        .capture_terminal_presence(&live(&owner, connection, &directed), &[old_route],)
        .await
        .unwrap()
        .is_none());
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires a random-schema TEST_DATABASE_URL"]
async fn live_capture_freezes_terminal_selector_and_recipient_policy() {
    let db = IsolatedDatabase::create("terminal_policy").await;
    let owner = user(&db.pool, "alice").await;
    let peer = user(&db.pool, "bob").await;
    let mut route = candidate(&peer);
    route.expects_active = true;
    let connection = Uuid::new_v4();
    contacts(&db.pool, &owner, &peer).await;
    for (account, connection) in [(owner.id, connection), (peer.id, route.route.connection_id)] {
        assert!(matches!(
            replace_privacy_list(&db.pool, account, &recipient_rule(PrivacyAction::Allow))
                .await
                .unwrap(),
            northstar_roster_postgres::privacy::ReplacePrivacyListOutcome::Stored
        ));
        assert!(
            set_active_privacy_list(&db.pool, account, connection, Some("selected"))
                .await
                .unwrap()
        );
    }
    let repository = PostgresSmTeardownPresenceRepository::new(db.pool.clone());
    let mut request = live(&owner, connection, &[]);
    request.available = true;
    request.active_privacy_list = Some("selected");
    let captured = repository
        .capture_terminal_presence(&request, std::slice::from_ref(&route))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        captured.targets,
        [TerminalPresenceTarget::Route {
            route: route.route.clone(),
            scope: BARE_PEER.to_owned(),
        }]
    );

    replace_privacy_list(&db.pool, peer.id, &recipient_rule(PrivacyAction::Deny))
        .await
        .unwrap();
    assert!(repository
        .capture_terminal_presence(&request, std::slice::from_ref(&route))
        .await
        .unwrap()
        .unwrap()
        .targets
        .is_empty());
    block_jids(&db.pool, peer.id, &["alice@example.test".to_owned()])
        .await
        .unwrap();
    replace_privacy_list(&db.pool, peer.id, &recipient_rule(PrivacyAction::Allow))
        .await
        .unwrap();
    assert!(repository
        .capture_terminal_presence(&request, std::slice::from_ref(&route))
        .await
        .unwrap()
        .unwrap()
        .targets
        .is_empty());
    northstar_roster_postgres::roster::unblock_jids(
        &db.pool,
        peer.id,
        Some(&["alice@example.test".to_owned()]),
    )
    .await
    .unwrap();
    northstar_roster_postgres::privacy::clear_active_privacy_session(
        &db.pool, owner.id, connection,
    )
    .await
    .unwrap();
    assert!(repository
        .capture_terminal_presence(&request, &[route])
        .await
        .unwrap()
        .unwrap()
        .targets
        .is_empty());
    assert_eq!(captured.targets.len(), 1);
    db.finish().await;
}

#[derive(Default)]
struct LocalOnly {
    away: Arc<TestAwayStreams>,
}

northstar_stream::delegate_away_streams!(LocalOnly, away);

impl SessionCleanupUnavailablePorts for LocalOnly {
    async fn capture_remote_routes(&self, _: &str) -> anyhow::Result<Vec<TerminalRouteCandidate>> {
        Ok(Vec::new())
    }

    async fn send_terminal_unavailable(
        &self,
        _: &TerminalRoute,
        _: &TerminalRoute,
        _: &str,
    ) -> anyhow::Result<ExactPresenceAcceptance> {
        panic!("unexpected remote route")
    }

    fn external_route_domain_allowed(&self, _: &str) -> bool {
        false
    }

    async fn send_federation(&self, _: &str, _: String, _: Option<String>) -> bool {
        panic!("unexpected federation route")
    }
}

#[tokio::test]
#[ignore = "requires a random-schema TEST_DATABASE_URL"]
async fn rebind_during_directed_withdrawal_does_not_retarget_acceptance() {
    let db = IsolatedDatabase::create("terminal_rebind").await;
    let owner = user(&db.pool, "alice").await;
    let peer = user(&db.pool, "bob").await;
    let old = candidate(&peer);
    let new = candidate(&peer);
    let sessions = Arc::default();
    let unavailable = Arc::new(SessionCleanupUnavailable::new(
        SmTeardownPresenceService::new(PostgresSmTeardownPresenceRepository::new(db.pool.clone())),
        Arc::clone(&sessions),
        LocalOnly::default(),
        "example.test".to_owned(),
    ));
    let (old_session, mut old_queue) = test_online_session(
        peer.id,
        peer.auth_generation,
        old.route.connection_id,
        "phone",
        4,
    );
    let (new_session, mut new_queue) = test_online_session(
        peer.id,
        peer.auth_generation,
        new.route.connection_id,
        "phone",
        4,
    );
    sessions.insert(PEER.to_owned(), old_session);
    let mut blocker = db.pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("LOCK TABLE privacy_list_items IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let withdraw = tokio::spawn({
        let unavailable = Arc::clone(&unavailable);
        async move {
            let directed = [grant(&old.route)];
            let audience = unavailable
                .capture(live(&owner, Uuid::new_v4(), &directed))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(audience.targets.len(), 1);
            unavailable.publish(audience).await.unwrap();
        }
    });
    crate::support::blocked_backend(&db.pool, pid).await;
    sessions.insert(PEER.to_owned(), new_session);
    blocker.commit().await.unwrap();
    withdraw.await.unwrap();
    assert!(old_queue.try_recv().is_err());
    assert!(new_queue.try_recv().is_err());
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires a random-schema TEST_DATABASE_URL"]
async fn suspended_resources_learn_that_another_one_is_gone() {
    let db = IsolatedDatabase::create("terminal_suspended").await;
    let owner = user(&db.pool, "alice").await;
    let peer = user(&db.pool, "bob").await;
    let away = |account: &User, full_jid: &str, available| AwayStream {
        account_id: account.id,
        auth_generation: account.auth_generation,
        connection_id: Uuid::new_v4(),
        full_jid: full_jid.to_owned(),
        suspended: true,
        available,
        ..AwayStream::default()
    };
    // The queue of a connection that has just ended is closed.
    let ending = away(&owner, "alice@example.test/ending", true);
    let (session, queue) = test_online_session(
        owner.id,
        owner.auth_generation,
        ending.connection_id,
        "ending",
        4,
    );
    drop(queue);
    let sessions = Arc::<dashmap::DashMap<_, _>>::default();
    sessions.insert(ending.full_jid.clone(), session);
    let connection = Uuid::new_v4();
    let own = AwayStream {
        connection_id: connection,
        ..away(&owner, SOURCE, true)
    };
    let away = Arc::new(TestAwayStreams::new(vec![
        own,
        ending,
        away(&owner, "alice@example.test/laptop", true),
        away(&owner, "alice@example.test/silent", false),
        away(&peer, PEER, true),
        away(&peer, "bob@example.test/other", true),
    ]));
    let unavailable = SessionCleanupUnavailable::new(
        SmTeardownPresenceService::new(PostgresSmTeardownPresenceRepository::new(db.pool.clone())),
        sessions,
        LocalOnly {
            away: Arc::clone(&away),
        },
        "example.test".to_owned(),
    );
    // Presence was directed at one resource of a stranger.
    let directed = [grant(&candidate(&peer).route)];
    let mut request = live(&owner, connection, &directed);
    request.available = true;
    let audience = unavailable.capture(request).await.unwrap().unwrap();
    unavailable.publish(audience).await.unwrap();
    let mut kept = away.take_kept();
    kept.sort();
    let resources: Vec<_> = kept.iter().map(|(full_jid, _)| full_jid.as_str()).collect();
    assert_eq!(
        resources,
        ["alice@example.test/ending", "alice@example.test/laptop"]
    );
    assert!(kept[0].1.contains("type='unavailable'") && kept[0].1.contains(SOURCE));
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires a random-schema TEST_DATABASE_URL"]
async fn a_suspended_recipient_keeps_the_privacy_list_it_has_selected() {
    let db = IsolatedDatabase::create("terminal_suspended_list").await;
    let owner = user(&db.pool, "alice").await;
    let peer = user(&db.pool, "bob").await;
    contacts(&db.pool, &owner, &peer).await;
    let connection = Uuid::new_v4();
    let route = candidate(&peer);
    let resource = route.route.connection_id;
    let suspended = snapshot(Vec::new());
    let session = stream(&db.pool, &peer, resource, [22; 32], &suspended).await;
    suspend(&db.pool, session, resource, &suspended).await;
    let repository = PostgresSmTeardownPresenceRepository::new(db.pool.clone());
    for (default, selected, admitted) in [
        (PrivacyAction::Allow, None, true),
        (PrivacyAction::Deny, None, false),
        (PrivacyAction::Deny, Some(PrivacyAction::Allow), true),
        (PrivacyAction::Allow, Some(PrivacyAction::Deny), false),
    ] {
        let mut list = recipient_rule(default);
        list.name = "default".into();
        replace_privacy_list(&db.pool, peer.id, &list)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO privacy_default_lists(owner_id,list_name) VALUES($1,'default')
             ON CONFLICT DO NOTHING",
        )
        .bind(peer.id)
        .execute(&db.pool)
        .await
        .unwrap();
        if let Some(action) = selected {
            replace_privacy_list(&db.pool, peer.id, &recipient_rule(action))
                .await
                .unwrap();
            sqlx::query("UPDATE sm_resume_sessions SET active_privacy_list='selected' WHERE id=$1")
                .bind(session)
                .execute(&db.pool)
                .await
                .unwrap();
        }
        let mut request = live(&owner, connection, &[]);
        request.available = true;
        let captured = repository
            .capture_terminal_presence(&request, std::slice::from_ref(&route))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            !captured.targets.is_empty(),
            admitted,
            "{default:?} {selected:?}"
        );
    }
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires a random-schema TEST_DATABASE_URL"]
async fn sm_expiry_captures_directed_only_grants_from_an_unavailable_source() {
    let db = IsolatedDatabase::create("terminal_sm_expiry").await;
    let owner = user(&db.pool, "alice").await;
    let peer = user(&db.pool, "bob").await;
    let route = candidate(&peer);
    let connection = Uuid::new_v4();
    let snapshot = snapshot(vec![grant(&route.route)]);
    let session = stream(&db.pool, &owner, connection, [21; 32], &snapshot).await;
    suspend(&db.pool, session, connection, &snapshot).await;
    sqlx::query("UPDATE sm_resume_sessions SET expires_at=clock_timestamp() WHERE id=$1")
        .bind(session)
        .execute(&db.pool)
        .await
        .unwrap();
    let claimed = sm::cleanup_expired_sm_sessions(
        &db.pool,
        &northstar_session_core::SessionEntropy::default(),
        30,
    )
    .await
    .unwrap()
    .pop()
    .unwrap();
    let mut request = live(&owner, connection, &claimed.directed_presence);
    request.available = claimed.available;
    request.owner = TerminalOwner::Suspended {
        session_id: session,
        deadline: claimed.presence_deadline,
    };
    let repository = PostgresSmTeardownPresenceRepository::new(db.pool.clone());
    let captured = repository
        .capture_terminal_presence(&request, std::slice::from_ref(&route))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        captured.targets,
        [TerminalPresenceTarget::Route {
            route: route.route,
            scope: BARE_PEER.to_owned(),
        }]
    );
    assert!(
        sm::finalize_sm_teardown(&db.pool, session, claimed.teardown_token)
            .await
            .unwrap()
    );
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires a random-schema TEST_DATABASE_URL"]
async fn a_new_connection_ends_only_the_stream_it_replaced() {
    let db = IsolatedDatabase::create("terminal_replaced").await;
    let owner = user(&db.pool, "alice").await;
    let entropy = northstar_session_core::SessionEntropy::default();
    let snapshot = snapshot(Vec::new());
    let old = Uuid::new_v4();
    let old_stream = stream(&db.pool, &owner, old, [21; 32], &snapshot).await;
    suspend(&db.pool, old_stream, old, &snapshot).await;
    let new = Uuid::new_v4();
    let take = async |full_jid: &str, connection_id: Uuid| -> Vec<Uuid> {
        sm::take_replaced_sm_sessions(
            &db.pool,
            &entropy,
            &ReplacedResource {
                user_id: owner.id,
                full_jid,
                connection_id,
            },
            30,
        )
        .await
        .unwrap()
        .into_iter()
        .map(|snapshot| snapshot.session_id)
        .collect()
    };
    let mut tx = db.pool.begin().await.unwrap();
    assert_eq!(
        reserve_live_session_in_transaction(&mut tx, new, owner.id, SOURCE, 60, true)
            .await
            .unwrap(),
        LiveSessionReservation::ReplacedResumable
    );
    tx.commit().await.unwrap();
    // Until its bind is complete, the client can still resume the old stream.
    assert!(take(SOURCE, new).await.is_empty());
    let mut tx = db.pool.begin().await.unwrap();
    assert!(
        publish_binding_live_session_in_transaction(&mut tx, new, owner.id, SOURCE, 60)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    let new_stream = stream(&db.pool, &owner, new, [22; 32], &snapshot).await;
    assert!(take("alice@example.test/other", new).await.is_empty());
    assert!(take(SOURCE, old).await.is_empty());
    assert_eq!(take(SOURCE, new).await, [old_stream]);
    // It is leased to that teardown now.
    assert!(take(SOURCE, new).await.is_empty());
    let left: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM sm_resume_sessions WHERE claim_token IS NULL")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(left, [new_stream]);
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires a random-schema TEST_DATABASE_URL"]
async fn contacts_keep_a_resource_that_has_a_new_connection() {
    let db = IsolatedDatabase::create("terminal_successor").await;
    let owner = user(&db.pool, "alice").await;
    let peer = user(&db.pool, "bob").await;
    let stranger = user(&db.pool, "carol").await;
    contacts(&db.pool, &owner, &peer).await;
    let route = candidate(&peer);
    let mut other = candidate(&stranger);
    other.route.full_jid = "carol@example.test/phone".to_owned();
    let directed = [
        grant(&route.route),
        DirectedGrant {
            scope: "carol@example.test".to_owned(),
            route: other.route.clone(),
        }
        .encode(),
    ];
    let old = Uuid::new_v4();
    let mut request = live(&owner, old, &directed);
    request.available = true;
    let mut own = candidate(&owner);
    own.route.full_jid = SOURCE.to_owned();
    let repository = PostgresSmTeardownPresenceRepository::new(db.pool.clone());
    let told = async |request: &_, connection: Uuid, available: bool| -> Vec<String> {
        let mut own = own.clone();
        own.route.connection_id = connection;
        own.available = available;
        let mut told: Vec<_> = repository
            .capture_terminal_presence(request, &[route.clone(), other.clone(), own])
            .await
            .unwrap()
            .unwrap()
            .targets
            .into_iter()
            .map(|target| match target {
                TerminalPresenceTarget::Route { scope, .. } => scope,
                TerminalPresenceTarget::External(peer) => peer,
            })
            .collect();
        told.sort_unstable();
        told
    };
    // The connection itself, or a new one that is not available yet.
    let everybody = [BARE_PEER, "carol@example.test"];
    assert_eq!(told(&request, old, true).await, everybody);
    assert_eq!(told(&request, Uuid::new_v4(), false).await, everybody);
    // Contacts have the presence of the new connection. Somebody who got
    // presence only from the old one does not see the new one.
    let only_the_stranger = ["carol@example.test"];
    assert_eq!(
        told(&request, Uuid::new_v4(), true).await,
        only_the_stranger
    );
    // Also when the old connection was available to nobody else.
    request.available = false;
    assert_eq!(told(&request, old, true).await, everybody);
    assert_eq!(
        told(&request, Uuid::new_v4(), true).await,
        only_the_stranger
    );
    db.finish().await;
}
