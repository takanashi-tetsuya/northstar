use northstar_room_application::mix_service::MixPublisherIdentity;
use northstar_room_postgres::mix::*;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::BTreeSet;
use uuid::Uuid;

fn query(
    page: northstar_archive_core::MamRsmPage,
    max: i64,
) -> northstar_archive_core::MamArchiveQuery {
    northstar_archive_core::MamArchiveQuery {
        with_jid: None,
        start: None,
        end: None,
        before_id: None,
        after_id: None,
        ids: Vec::new(),
        page,
        max,
    }
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn mix_mam_snapshot_filters_cursors_and_metadata_are_consistent() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::mix_hosted_elsewhere(&pool).await;
    let payloads = northstar_room_application::mix_service::MixPayloads;

    let suffix = Uuid::new_v4().simple().to_string();
    let owner = format!("owner-{suffix}@example.test");
    crate::support::local_account(&pool, &owner).await;
    let localpart = format!("mam-{}", &suffix[..16]);
    let (outcome, _) = create_mix_channel(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        "mix.example.test",
        Some(&localpart),
        &owner,
        100,
        &payloads,
        None,
        crate::support::remote_peer(),
    )
    .await
    .unwrap();
    let CreateChannelOutcome::Created(channel_id) = outcome else {
        panic!("unique MIX MAM test channel was not created");
    };
    let first = Uuid::parse_str("00000000-0000-0000-0000-000000000101").unwrap();
    let second = Uuid::parse_str("00000000-0000-0000-0000-000000000102").unwrap();
    let third = Uuid::parse_str("00000000-0000-0000-0000-000000000103").unwrap();
    let fourth = Uuid::parse_str("00000000-0000-0000-0000-000000000104").unwrap();
    // All rows share one timestamp. Storage IDs intentionally sort opposite
    // to the authoritative IDs used by MAM cursors and stanza-id values.
    for (id, storage_id, publisher) in [
        (first, Uuid::from_u128(0x204), "alice@example.test"),
        (second, Uuid::from_u128(0x203), "bob@example.test"),
        (third, Uuid::from_u128(0x202), "alice@example.test"),
        (fourth, Uuid::from_u128(0x201), "bob@example.test"),
    ] {
        sqlx::query(
            "INSERT INTO mix_events
                 (id, channel_id, node, item_id, publisher_jid, payload, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6,
                         TIMESTAMPTZ '2026-01-01 00:00:00Z')",
        )
        .bind(storage_id)
        .bind(channel_id)
        .bind(NODE_MESSAGES)
        .bind(id.to_string())
        .bind(publisher)
        .bind(format!("<message id='{id}'/>"))
        .execute(&pool)
        .await
        .unwrap();
    }

    let first_page = mix_mam_page(
        &pool,
        channel_id,
        &query(northstar_archive_core::MamRsmPage::First, 2),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        first_page
            .events
            .iter()
            .map(|event| event.id)
            .collect::<Vec<_>>(),
        vec![first, second]
    );
    assert_eq!(first_page.total, Some(4));
    assert_eq!(first_page.first_index, Some(0));
    assert!(!first_page.complete);

    let after = mix_mam_page(
        &pool,
        channel_id,
        &query(northstar_archive_core::MamRsmPage::After(second), 2),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        after
            .events
            .iter()
            .map(|event| event.id)
            .collect::<Vec<_>>(),
        vec![third, fourth]
    );
    assert_eq!(after.first_index, Some(2));
    assert!(after.complete);

    let before = mix_mam_page(
        &pool,
        channel_id,
        &query(northstar_archive_core::MamRsmPage::Before(third), 1),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(before.events[0].id, second);
    assert_eq!(before.first_index, Some(1));
    assert!(!before.complete);

    let indexed = mix_mam_page(
        &pool,
        channel_id,
        &query(northstar_archive_core::MamRsmPage::Index(1), 2),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        indexed
            .events
            .iter()
            .map(|event| event.id)
            .collect::<Vec<_>>(),
        vec![second, third]
    );
    assert_eq!(indexed.first_index, Some(1));
    assert!(!indexed.complete);

    let mut intersected = query(northstar_archive_core::MamRsmPage::Before(fourth), 10);
    intersected.after_id = Some(first);
    let intersected = mix_mam_page(&pool, channel_id, &intersected)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        intersected
            .events
            .iter()
            .map(|event| event.id)
            .collect::<Vec<_>>(),
        vec![second, third]
    );
    assert_eq!(intersected.total, Some(3));
    assert_eq!(intersected.first_index, Some(0));
    assert!(intersected.complete);

    let mut filtered = query(northstar_archive_core::MamRsmPage::Last, 1);
    filtered.with_jid = Some("bob@example.test".to_owned());
    let filtered = mix_mam_page(&pool, channel_id, &filtered)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(filtered.total, Some(2));
    assert_eq!(filtered.first_index, Some(1));
    assert_eq!(filtered.events[0].id, fourth);

    let mut filtered_cursor = query(northstar_archive_core::MamRsmPage::After(first), 10);
    filtered_cursor.with_jid = Some("bob@example.test".to_owned());
    let filtered_cursor = mix_mam_page(&pool, channel_id, &filtered_cursor)
        .await
        .unwrap()
        .expect("the cursor exists in the archive's visible scope");
    assert_eq!(
        filtered_cursor
            .events
            .iter()
            .map(|event| event.id)
            .collect::<Vec<_>>(),
        vec![second, fourth]
    );
    assert_eq!(filtered_cursor.total, Some(2));
    assert!(filtered_cursor.complete);

    let mut filtered_form_cursor = query(northstar_archive_core::MamRsmPage::First, 10);
    filtered_form_cursor.with_jid = Some("bob@example.test".to_owned());
    filtered_form_cursor.after_id = Some(first);
    let filtered_form_cursor = mix_mam_page(&pool, channel_id, &filtered_form_cursor)
        .await
        .unwrap()
        .expect("a visible form cursor need not match the publisher filter");
    assert_eq!(
        filtered_form_cursor
            .events
            .iter()
            .map(|event| event.id)
            .collect::<Vec<_>>(),
        vec![second, fourth]
    );

    let mut filtered_item_id = query(northstar_archive_core::MamRsmPage::First, 10);
    filtered_item_id.with_jid = Some("bob@example.test".to_owned());
    filtered_item_id.ids = vec![first];
    let visible_but_filtered = mix_mam_page(&pool, channel_id, &filtered_item_id)
        .await
        .unwrap()
        .expect("a visible item ID need not match the publisher filter");
    assert!(visible_but_filtered.events.is_empty());
    assert_eq!(visible_but_filtered.total, Some(0));
    assert!(visible_but_filtered.complete);
    filtered_item_id.ids = vec![second, second];
    let duplicate_item_id = mix_mam_page(&pool, channel_id, &filtered_item_id)
        .await
        .unwrap()
        .expect("duplicate visible item IDs denote one reference");
    assert_eq!(duplicate_item_id.total, Some(1));
    assert_eq!(duplicate_item_id.events[0].id, second);

    let viewer_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash)
             VALUES($1,$2,'mix-mam-test-only')",
    )
    .bind(viewer_id)
    .bind(format!("viewer-{}", &suffix[..12]))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO blocked_jids(owner_id,blocked_jid) VALUES($1,$2)")
        .bind(viewer_id)
        .bind("bob@example.test")
        .execute(&pool)
        .await
        .unwrap();
    let visible = mix_mam_page_visible(
        &pool,
        channel_id,
        viewer_id,
        &query(northstar_archive_core::MamRsmPage::First, 10),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(visible.total, Some(2));
    assert_eq!(
        visible
            .events
            .iter()
            .map(|event| event.id)
            .collect::<Vec<_>>(),
        vec![first, third]
    );
    assert!(
        mix_mam_page_visible(
            &pool,
            channel_id,
            viewer_id,
            &query(northstar_archive_core::MamRsmPage::After(second), 10),
        )
        .await
        .unwrap()
        .is_none(),
        "a blocked MIX publisher cannot be used as a cursor oracle"
    );
    sqlx::query("INSERT INTO blocked_jids(owner_id,blocked_jid) VALUES($1,$2)")
        .bind(viewer_id)
        .bind("alice@example.test/Phone")
        .execute(&pool)
        .await
        .unwrap();
    let visible_with_full_jid_block = mix_mam_page_visible(
        &pool,
        channel_id,
        viewer_id,
        &query(northstar_archive_core::MamRsmPage::First, 10),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        visible_with_full_jid_block
            .events
            .iter()
            .map(|event| event.id)
            .collect::<Vec<_>>(),
        vec![first, third],
        "MIX stores bare publishers, so a resource-specific block cannot hide them"
    );

    let zero = mix_mam_page(
        &pool,
        channel_id,
        &query(northstar_archive_core::MamRsmPage::First, 0),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(zero.events.is_empty());
    assert_eq!(zero.total, Some(4));
    assert!(!zero.complete);

    let missing = mix_mam_page(
        &pool,
        channel_id,
        &query(
            northstar_archive_core::MamRsmPage::Before(Uuid::new_v4()),
            10,
        ),
    )
    .await
    .unwrap();
    assert!(missing.is_none());

    let boundaries = mix_mam_boundaries(&pool, channel_id).await.unwrap();
    assert_eq!(boundaries.0.unwrap().id, first);
    assert_eq!(boundaries.1.unwrap().id, fourth);

    sqlx::query("DELETE FROM mix_channels WHERE id = $1")
        .bind(channel_id)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn authorized_mix_mam_peer_filter_uses_current_visibility_snapshot() {
    use northstar_room_application::mix_service::{
        MixMamReadActor, MixMamReadCommand, MixMamReadOperation, MixMamReadOutcome,
        MixMamReadRepository, MixMamReadResult, MixMamReadTarget,
    };
    use northstar_workflows::room_effects::PostgresMixRepository;

    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::mix_hosted_elsewhere(&pool).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("owner-{suffix}");
    let owner = format!("{username}@example.test");
    let account_id = Uuid::new_v4();
    let auth_generation: i64 = sqlx::query_scalar(
        "INSERT INTO users (id, username, password_hash) VALUES ($1, $2, 'test-only')
         RETURNING auth_generation",
    )
    .bind(account_id)
    .bind(&username)
    .fetch_one(&pool)
    .await
    .unwrap();
    let localpart = format!("mam-policy-{}", &suffix[..16]);
    let (created, _) = create_mix_channel(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        "mix.example.test",
        Some(&localpart),
        &owner,
        100,
        &northstar_room_application::mix_service::MixPayloads,
        None,
        crate::support::remote_peer(),
    )
    .await
    .unwrap();
    let CreateChannelOutcome::Created(channel_id) = created else {
        panic!("unique MIX MAM policy test channel was not created");
    };
    let mut filtered = query(northstar_archive_core::MamRsmPage::First, 10);
    filtered.with_jid = Some("peer@example.test".to_owned());
    let repository = PostgresMixRepository::new(pool.clone());
    let read = |query: northstar_archive_core::MamArchiveQuery| {
        repository.read_mix_mam(MixMamReadCommand {
            target: MixMamReadTarget {
                service_domain: "mix.example.test".to_owned(),
                localpart: localpart.clone(),
            },
            actor: MixMamReadActor::Local {
                account_id,
                username: username.clone(),
                auth_generation,
                local_domain: "example.test".to_owned(),
            },
            operation: MixMamReadOperation::Query(query.into()),
        })
    };

    let visible_channel = mix_channel_by_id(&pool, channel_id).await.unwrap().unwrap();
    assert_eq!(visible_channel.jid_visibility, "visible");
    sqlx::query("UPDATE mix_channels SET jid_visibility='hidden' WHERE id=$1")
        .bind(channel_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        read(filtered.clone()).await.unwrap(),
        MixMamReadOutcome::NotAuthorized { .. }
    ));
    assert!(matches!(
        read(query(northstar_archive_core::MamRsmPage::First, 10))
            .await
            .unwrap(),
        MixMamReadOutcome::Authorized {
            result: MixMamReadResult::Page(_),
            ..
        }
    ));

    let hidden_channel = mix_channel_by_id(&pool, channel_id).await.unwrap().unwrap();
    assert_eq!(hidden_channel.jid_visibility, "hidden");
    sqlx::query("UPDATE mix_channels SET jid_visibility='visible' WHERE id=$1")
        .bind(channel_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        read(filtered).await.unwrap(),
        MixMamReadOutcome::Authorized {
            result: MixMamReadResult::Page(_),
            ..
        }
    ));
    sqlx::query("DELETE FROM mix_channels WHERE id=$1")
        .bind(channel_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(account_id)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn mix_anon_misc_permissions_are_atomic_and_private() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::hosted_domain(&pool, "example.test").await;
    let payloads = northstar_room_application::mix_service::MixPayloads;

    let suffix = Uuid::new_v4().simple().to_string();
    let owner_user_id = Uuid::new_v4();
    let owner_username = format!("owner-{suffix}");
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(owner_user_id)
        .bind(&owner_username)
        .execute(&pool)
        .await
        .unwrap();
    // Local MIX deliveries bind the recipient account (C4-11), so the guest
    // needs one to stay in the committed message audience below.
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(Uuid::new_v4())
        .bind(format!("guest-{suffix}"))
        .execute(&pool)
        .await
        .unwrap();
    let owner = format!("{owner_username}@example.test");
    let guest = format!("guest-{suffix}@example.test");
    let localpart = format!("family-{}", &suffix[..16]);
    let (created, _) = create_mix_channel(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        "mix.example.test",
        Some(&localpart),
        &owner,
        100,
        &payloads,
        None,
        crate::support::mix_actor(&pool, &owner).await.as_ref(),
    )
    .await
    .unwrap();
    let CreateChannelOutcome::Created(channel_id) = created else {
        panic!("MIX family test channel was not created")
    };
    let channel = mix_channel_by_id(&pool, channel_id).await.unwrap().unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT discoverable FROM mix_channels WHERE id = $1")
            .bind(channel_id)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    assert!(channel.allow_private_messages);
    assert_eq!(channel.administrator_retraction_rights, "owners");

    let owner_preference = MixParticipantPreference {
        jid_visibility: "prefer not".to_owned(),
        ..MixParticipantPreference::default()
    };
    let owner_credential =
        crate::support::mix_account_credential(&pool, owner_user_id, &format!("{owner}/mam")).await;
    let owner_join = join_mix_channel(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        channel_id,
        JoinMixRequest {
            actor_jid: &owner,
            nick: Some("Owner"),
            nodes: &[NODE_MESSAGES.to_owned(), NODE_AVATAR_METADATA.to_owned()],
            pam_user_id: Some(owner_user_id),
            invitation: None,
            preference: Some(&owner_preference),
            anonymous_profile: false,
            actor_credential: Some(&owner_credential),
        },
        &payloads,
        None,
    )
    .await
    .unwrap();
    let JoinChannelOutcome::Joined {
        participant: owner_participant,
        ..
    } = owner_join
    else {
        panic!("owner did not join")
    };
    let guest_preference = MixParticipantPreference {
        private_messages: "block".to_owned(),
        ..MixParticipantPreference::default()
    };
    let guest_credential = crate::support::mix_actor(&pool, &guest).await;
    let guest_join = join_mix_channel(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        channel_id,
        JoinMixRequest {
            actor_jid: &guest,
            nick: Some("Guest"),
            nodes: &[NODE_MESSAGES.to_owned()],
            pam_user_id: None,
            invitation: None,
            preference: Some(&guest_preference),
            anonymous_profile: false,
            actor_credential: guest_credential.as_ref(),
        },
        &payloads,
        None,
    )
    .await
    .unwrap();
    let JoinChannelOutcome::Joined {
        participant: guest_participant,
        ..
    } = guest_join
    else {
        panic!("guest did not join")
    };
    let registration = register_mix_nick(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        "mix.example.test",
        &owner,
        "Owner Registered",
        &payloads,
        None,
        crate::support::mix_actor(&pool, &owner).await.as_ref(),
    )
    .await
    .unwrap();
    let RegisterMixNickOutcome::Registered {
        nick: registered_nick,
    } = registration
    else {
        panic!("unique registered nick unexpectedly conflicted")
    };
    assert_eq!(registered_nick, "Owner Registered");
    let participant_nick: Option<String> = sqlx::query_scalar(
        "SELECT nick FROM mix_participants WHERE channel_id=$1 AND participant_id=$2",
    )
    .bind(channel_id)
    .bind(owner_participant.participant_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(participant_nick.as_deref(), Some("Owner Registered"));
    let preference_row = sqlx::query(
        "SELECT jid_visibility,private_messages,vcard,share_presence
               FROM mix_participant_preferences
              WHERE channel_id=$1 AND participant_id=$2",
    )
    .bind(channel_id)
    .bind(owner_participant.participant_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        MixParticipantPreference {
            jid_visibility: preference_row.get("jid_visibility"),
            private_messages: preference_row.get("private_messages"),
            vcard: preference_row.get("vcard"),
            share_presence: preference_row.get("share_presence"),
        },
        owner_preference
    );
    let pam_nick: Option<String> = sqlx::query_scalar(
        "SELECT nick FROM mix_pam_memberships
              WHERE user_id=$1 AND channel_jid=$2 AND participant_id=$3",
    )
    .bind(owner_user_id)
    .bind(channel.jid())
    .bind(owner_participant.participant_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pam_nick.as_deref(), Some("Owner Registered"));
    let participant_projection: String = sqlx::query_scalar(
        "SELECT payload FROM mix_events
              WHERE channel_id=$1 AND node=$2 AND item_id=$3",
    )
    .bind(channel_id)
    .bind(NODE_PARTICIPANTS)
    .bind(owner_participant.participant_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(participant_projection.contains("Owner Registered"));
    assert!(!participant_projection.contains(">Owner<"));
    assert!(
        mix_private_message_recipient(&pool, channel_id, &owner, guest_participant.participant_id,)
            .await
            .unwrap()
            .is_none(),
        "recipient private-message preference must fail closed"
    );
    let mut allowed_guest = guest_preference;
    allowed_guest.private_messages = "allow".to_owned();
    update_mix_participant_preference(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        channel_id,
        &guest,
        &allowed_guest,
        &payloads,
        None,
        crate::support::mix_actor(&pool, &guest).await.as_ref(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(mix_private_message_recipient(
        &pool,
        channel_id,
        &owner,
        guest_participant.participant_id,
    )
    .await
    .unwrap()
    .is_some());
    assert_eq!(
        mix_jid_map_entries(&pool, channel_id, &owner, 10)
            .await
            .unwrap()
            .unwrap()
            .len(),
        2
    );
    assert!(mix_jid_map_entries(&pool, channel_id, &guest, 10)
        .await
        .unwrap()
        .is_none());
    assert!(publish_mix_avatar(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        channel_id,
        &owner,
        NODE_AVATAR_METADATA,
        "avatar",
        "<metadata xmlns='urn:xmpp:avatar:metadata'/>",
        &payloads,
        None,
    )
    .await
    .unwrap());
    assert!(!publish_mix_avatar(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        channel_id,
        &guest,
        NODE_AVATAR_METADATA,
        "attacker",
        "<metadata xmlns='urn:xmpp:avatar:metadata'/>",
        &payloads,
        None,
    )
    .await
    .unwrap());

    let target_id = Uuid::new_v4();
    let publisher = mix_participant(&pool, channel_id, &owner)
        .await
        .unwrap()
        .unwrap();
    let publisher_identity = MixPublisherIdentity::from_state(&channel, &publisher);
    let message_admission = store_mix_message(
        &pool,
        channel_id,
        &owner,
        &target_id.to_string(),
        "<message><body>remove me</body></message>",
        None,
        "<body>remove me</body>",
        &publisher_identity,
        Some(&owner),
        false,
        &payloads,
    )
    .await
    .unwrap();
    assert!(matches!(
        message_admission.outcome,
        StoreEventOutcome::Stored(_)
    ));
    assert_eq!(
        message_admission
            .recipients
            .iter()
            .map(|participant| participant.jid.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([owner.as_str(), guest.as_str()]),
        "the channel-locked message admission must return its exact committed audience"
    );
    let retraction_id = Uuid::new_v4();
    let retraction_admission = retract_mix_message(
        &pool,
        channel_id,
        &owner,
        target_id,
        retraction_id,
        "<message><retracted xmlns='urn:xmpp:mix:misc:0'/></message>",
        "<message><retract xmlns='urn:xmpp:mix:misc:0'/></message>",
        None,
        &publisher_identity,
        Some(&owner),
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &payloads,
        crate::support::mix_actor(&pool, &owner).await.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(
        retraction_admission.outcome,
        RetractMixMessageOutcome::Retracted
    );
    assert_eq!(
        retraction_admission
            .recipients
            .iter()
            .map(|participant| participant.jid.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([owner.as_str(), guest.as_str()]),
        "the retraction and its audience must share one transaction"
    );
    let stored: String = sqlx::query_scalar(
        "SELECT payload FROM mix_events WHERE channel_id = $1 AND node = $2 AND item_id = $3",
    )
    .bind(channel_id)
    .bind(NODE_MESSAGES)
    .bind(target_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(stored.contains("retracted"));
    let facts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mix_source_retractions WHERE source_by=$1 AND action_stanza_id=$2",
    )
    .bind(channel.jid())
    .bind(retraction_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(facts, 1);

    // A subscription change and message admission must serialize on the
    // channel row. Hold an admission open after persisting its event and
    // audience, then prove the public unsubscribe operation cannot commit
    // until that admission commits. This catches the former
    // participant-only lock, under which an unsubscribe could overtake a
    // message after its audience was read but before it committed.
    let mut admission = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM mix_channels WHERE id = $1 FOR UPDATE")
        .bind(channel_id)
        .fetch_one(&mut *admission)
        .await
        .unwrap();
    let concurrent_message_id = Uuid::new_v4();
    assert!(store_mix_event_tx(
        &mut admission,
        &channel,
        NODE_MESSAGES,
        &concurrent_message_id.to_string(),
        Some(&owner_participant),
        "<message><body>before unsubscribe</body></message>",
        None,
    )
    .await
    .unwrap()
    .is_some());
    let admitted_audience = mix_subscribers_tx(&mut admission, channel_id, NODE_MESSAGES)
        .await
        .unwrap();
    let concurrent_pool = pool.clone();
    let concurrent_guest = guest.clone();
    let concurrent_credential = guest_credential.clone();
    let concurrent_payloads = payloads.clone();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let mut concurrent_unsubscribe = tokio::spawn(async move {
        let _ = started_tx.send(());
        update_mix_subscriptions(
            &northstar_workflows::room_effects::WorkflowRoomEffects,
            &concurrent_pool,
            channel_id,
            &concurrent_guest,
            &[],
            &[NODE_MESSAGES.to_owned()],
            &concurrent_payloads,
            None,
            concurrent_credential.as_ref(),
        )
        .await
    });
    started_rx.await.expect("unsubscribe task did not start");
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(150),
            &mut concurrent_unsubscribe,
        )
        .await
        .is_err(),
        "subscription mutation bypassed the channel admission lock"
    );
    admission.commit().await.unwrap();
    assert_eq!(
        admitted_audience
            .iter()
            .map(|participant| participant.jid.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([owner.as_str(), guest.as_str()]),
        "the admission committed before unsubscribe and must retain that exact audience"
    );
    let unsubscribe_outcome =
        tokio::time::timeout(std::time::Duration::from_secs(5), concurrent_unsubscribe)
            .await
            .expect("unsubscribe remained blocked after message admission committed")
            .expect("unsubscribe task panicked")
            .unwrap()
            .expect("participant disappeared during serialized unsubscribe");
    assert!(
        !unsubscribe_outcome
            .subscriptions
            .iter()
            .any(|node| node == NODE_MESSAGES),
        "serialized unsubscribe did not remove the messages node"
    );
    let post_unsubscribe = store_mix_message(
        &pool,
        channel_id,
        &owner,
        &Uuid::new_v4().to_string(),
        "<message><body>after unsubscribe</body></message>",
        None,
        "<body>after unsubscribe</body>",
        &publisher_identity,
        Some(&owner),
        false,
        &payloads,
    )
    .await
    .unwrap();
    assert_eq!(
        post_unsubscribe
            .recipients
            .iter()
            .map(|participant| participant.jid.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([owner.as_str()]),
        "message admission must use the audience committed after a serialized unsubscribe"
    );

    assert!(mix_channel_discoverable_to(&pool, &channel, &owner)
        .await
        .unwrap());
    assert!(mix_channel_discoverable_to(&pool, &channel, &guest)
        .await
        .unwrap());
    assert_eq!(owner_participant.jid, owner);
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn federated_mutation_result_and_outbox_share_the_authority_transaction() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::mix_hosted_elsewhere(&pool).await;
    let payloads = northstar_room_application::mix_service::MixPayloads;
    let suffix = Uuid::new_v4().simple().to_string();
    let localpart = format!("atomic-{}", &suffix[..16]);
    let actor = format!("owner-{suffix}@remote.example.test");
    let request_id = format!("create-{suffix}");
    let digest = Sha256::digest(b"exact-federated-create").into();
    let mut context = FederatedMixMutation {
        authenticated_domain: "remote.example.test".to_owned(),
        actor_jid: format!("{actor}/device"),
        request_id: request_id.clone(),
        request_digest: digest,
        addressed: "mix.example.test".to_owned(),
        reply_to: format!("{actor}/device"),
        policy: northstar_federation_core::S2sOutboxPolicy {
            ttl_seconds: 300,
            max_rows: 0,
            max_bytes: 1_048_576,
            max_per_domain: 100,
        },
    };

    assert!(create_mix_channel(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        "mix.example.test",
        Some(&localpart),
        &actor,
        100,
        &payloads,
        Some(&context),
        crate::support::remote_peer(),
    )
    .await
    .is_err());
    assert!(mix_channel(&pool, "mix.example.test", &localpart)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        federated_mix_iq_replay(
            &pool,
            &context.authenticated_domain,
            &context.actor_jid,
            &request_id,
            &digest,
        )
        .await
        .unwrap(),
        FederatedMixIqReplay::Miss,
        "outbox capacity rejection must roll back authority and result journal"
    );

    context.policy.max_rows = 100_000;
    let (created, _) = create_mix_channel(
        &northstar_workflows::room_effects::WorkflowRoomEffects,
        &pool,
        "mix.example.test",
        Some(&localpart),
        &actor,
        100,
        &payloads,
        Some(&context),
        crate::support::remote_peer(),
    )
    .await
    .unwrap();
    assert!(matches!(created, CreateChannelOutcome::Created(_)));
    let exact = federated_mix_iq_replay(
        &pool,
        &context.authenticated_domain,
        &context.actor_jid,
        &request_id,
        &digest,
    )
    .await
    .unwrap();
    let FederatedMixIqReplay::Replay(response) = exact else {
        panic!("committed mutation lost its exact result")
    };
    let document = roxmltree::Document::parse(&response).unwrap();
    let iq = document.root_element();
    assert!(iq.has_tag_name(("jabber:client", "iq")));
    assert_eq!(iq.attribute("type"), Some("result"));
    assert_eq!(iq.attribute("id"), Some(request_id.as_str()));
    let create = iq.children().find(|child| child.is_element()).unwrap();
    assert!(create.has_tag_name(("urn:xmpp:mix:core:1", "create")));
    assert_eq!(create.attribute("channel"), Some(localpart.as_str()));
    assert!(
        create_mix_channel(
            &northstar_workflows::room_effects::WorkflowRoomEffects,
            &pool,
            "mix.example.test",
            Some(&localpart),
            &actor,
            100,
            &payloads,
            Some(&context),
            crate::support::remote_peer(),
        )
        .await
        .is_err(),
        "an exact retry must stop at the durable result fence"
    );
    assert_eq!(
        federated_mix_iq_replay(
            &pool,
            &context.authenticated_domain,
            &context.actor_jid,
            &request_id,
            &digest,
        )
        .await
        .unwrap(),
        FederatedMixIqReplay::Replay(response),
        "an exact retry must preserve the committed response byte for byte"
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mix_channels WHERE service_domain=$1 AND localpart=$2",
    )
    .bind("mix.example.test")
    .bind(&localpart)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        count, 1,
        "replay must not execute the business mutation twice"
    );
}
