//! Migration 0243: a hosted MUC actor is proven only by its own live stream's
//! credential, and the proof lasts only for the transaction that made it.

use northstar_room_postgres::cluster_muc::{authorize_muc_actor, MucActorCredential};
use northstar_room_postgres::muc::get_or_create_muc_room;
use sqlx::PgPool;
use uuid::Uuid;

const OWNER: &str = "binding-owner@local.test/Phone";
const OTHER: &str = "binding-other@local.test/Phone";

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("run this ignored test through scripts/muc-db-wsl.sh");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::hosted_domain(&pool, "local.test").await;
    pool
}

async fn account(pool: &PgPool, username: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test')
         ON CONFLICT (username) DO UPDATE SET is_disabled=FALSE RETURNING id",
    )
    .bind(id)
    .bind(username)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query_scalar("SELECT id FROM users WHERE username=$1")
        .bind(username)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Whether the credential proves `actor` for `room` in a fresh transaction.
async fn proves(
    pool: &PgPool,
    room: Uuid,
    actor: &str,
    credential: Option<&MucActorCredential>,
) -> bool {
    let mut tx = pool.begin().await.unwrap();
    let proven = authorize_muc_actor(&mut tx, room, actor, credential)
        .await
        .is_ok();
    tx.rollback().await.unwrap();
    proven
}

fn forged() -> MucActorCredential {
    MucActorCredential::new(zeroize::Zeroizing::new(format!(
        "{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )))
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn muc_actors_need_their_own_live_stream_credential() {
    let pool = pool().await;
    let owner = account(&pool, "binding-owner").await;
    let other = account(&pool, "binding-other").await;
    let room = Uuid::new_v4();
    let credential = crate::support::muc_actor(&pool, OWNER).await.unwrap();
    let other_credential = crate::support::muc_actor(&pool, OTHER).await.unwrap();
    let second_stream = crate::support::muc_actor(&pool, "binding-owner@local.test/Laptop")
        .await
        .unwrap();

    assert!(proves(&pool, room, OWNER, Some(&credential)).await);
    // A forged value, another account's or another stream's credential, or
    // none at all proves nothing for a hosted actor.
    assert!(!proves(&pool, room, OWNER, Some(&forged())).await);
    assert!(!proves(&pool, room, OWNER, Some(&other_credential)).await);
    assert!(!proves(&pool, room, OWNER, Some(&second_stream)).await);
    assert!(!proves(&pool, room, OWNER, None).await);
    // A remote actor presents its connection's peer-domain credential
    // (0248); it cannot go without one or borrow a hosted stream's.
    let peer = crate::support::peer_credential(&pool, "remote.test").await;
    assert!(proves(&pool, room, "guest@remote.test/x", Some(&peer)).await);
    assert!(!proves(&pool, room, "guest@remote.test/x", None).await);
    assert!(!proves(&pool, room, "guest@remote.test/x", Some(&credential)).await);
    // Nor can a hosted actor pose as remote with a peer credential.
    assert!(!proves(&pool, room, OWNER, Some(&peer)).await);

    // The proof lives only in the transaction that made it.
    let mut tx = pool.begin().await.unwrap();
    authorize_muc_actor(&mut tx, room, OWNER, Some(&credential))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let remaining: i64 = sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM muc_transaction_authorities WHERE room_id=$1",
    )
    .bind(room)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining, 0);

    // Disconnection: the runtime forgets the stream's credential.
    let leased: Uuid =
        sqlx::query_scalar("SELECT connection_id FROM deployment_session_leases WHERE full_jid=$1")
            .bind(OTHER)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_stream_credential_revoke($1)")
            .bind(leased)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    assert!(!proves(&pool, room, OTHER, Some(&other_credential)).await);

    // An expired lease ends the credential.
    sqlx::query(
        "UPDATE deployment_session_leases SET lease_until=clock_timestamp()-INTERVAL '1 second'
          WHERE full_jid='binding-owner@local.test/Laptop'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        !proves(
            &pool,
            room,
            "binding-owner@local.test/Laptop",
            Some(&second_stream)
        )
        .await
    );

    // A password change (a new generation) and disabling the account end it.
    let changed = crate::support::muc_actor(&pool, OTHER).await.unwrap();
    assert!(proves(&pool, room, OTHER, Some(&changed)).await);
    sqlx::query("UPDATE users SET auth_generation=auth_generation+1 WHERE id=$1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!proves(&pool, room, OTHER, Some(&changed)).await);
    assert!(proves(&pool, room, OWNER, Some(&credential)).await);
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!proves(&pool, room, OWNER, Some(&credential)).await);
    sqlx::query("UPDATE users SET is_disabled=FALSE WHERE id=$1")
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();

    // Without the recorded hosted domain nothing is proven (fail closed).
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM deployment_xmpp_domain")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(authorize_muc_actor(&mut tx, room, OWNER, Some(&credential))
        .await
        .is_err());
    assert!(
        authorize_muc_actor(&mut tx, room, "guest@remote.test/x", Some(&peer))
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn muc_changes_need_a_proven_actor_with_the_privilege() {
    let pool = pool().await;
    let owner = account(&pool, "proof-owner").await;
    let member = account(&pool, "proof-member").await;
    let owner_jid = "proof-owner@local.test/Phone";
    let member_jid = "proof-member@local.test/Phone";
    let owner_credential = crate::support::muc_actor(&pool, owner_jid).await;
    let (room, _) = get_or_create_muc_room(
        &pool,
        &format!("proof-{}", &Uuid::new_v4().simple().to_string()[..8]),
        owner,
        owner_jid,
        owner_credential.as_ref(),
    )
    .await
    .unwrap();
    // Another account cannot create the owner's room by naming the owner.
    let member_credential = crate::support::muc_actor(&pool, member_jid).await;
    assert!(get_or_create_muc_room(
        &pool,
        &format!("proof-{}", &Uuid::new_v4().simple().to_string()[..8]),
        owner,
        owner_jid,
        member_credential.as_ref(),
    )
    .await
    .is_err());

    // The capability itself refuses a proven actor without the privilege, and
    // the refusal aborts the transaction instead of skipping the change.
    let change = |credential: Option<MucActorCredential>, actor: &'static str, to: &'static str| {
        let pool = pool.clone();
        let room = room.id;
        async move {
            let mut tx = pool.begin().await.unwrap();
            authorize_muc_actor(&mut tx, room, actor, credential.as_ref()).await?;
            let applied: Option<bool> =
                sqlx::query_scalar("SELECT northstar_muc_affiliation_set($1,$2,NULL,$3,FALSE)")
                    .bind(room)
                    .bind(member)
                    .bind(to)
                    .fetch_one(&mut *tx)
                    .await?;
            tx.commit().await?;
            anyhow::Ok(applied)
        }
    };
    assert_eq!(
        change(owner_credential.clone(), owner_jid, "member")
            .await
            .unwrap(),
        Some(true)
    );
    let refused = change(member_credential.clone(), member_jid, "owner")
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("may not make this change"));
    assert_eq!(
        northstar_room_postgres::muc::muc_affiliation(&pool, room.id, member)
            .await
            .unwrap()
            .as_deref(),
        Some("member")
    );
    // Without any proof the capability refuses too.
    let mut tx = pool.begin().await.unwrap();
    let unproven = sqlx::query("SELECT northstar_muc_affiliation_set($1,$2,NULL,'admin',FALSE)")
        .bind(room.id)
        .bind(member)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(unproven.to_string().contains("may not make this change"));
    tx.rollback().await.unwrap();
    // The owner's change is refused with another account's credential.
    assert!(change(member_credential.clone(), owner_jid, "admin")
        .await
        .is_err());

    // Anybody may register as a member of an open room, but not of a room
    // that only its members may enter.
    change(owner_credential.clone(), owner_jid, "none")
        .await
        .unwrap();
    for (members_only, admitted) in [(true, false), (false, true)] {
        sqlx::query("UPDATE muc_rooms SET members_only=$2 WHERE id=$1")
            .bind(room.id)
            .bind(members_only)
            .execute(&pool)
            .await
            .unwrap();
        let registered = change(member_credential.clone(), member_jid, "member").await;
        assert_eq!(registered.is_ok(), admitted, "{registered:?}");
    }
    pool.close().await;
}
