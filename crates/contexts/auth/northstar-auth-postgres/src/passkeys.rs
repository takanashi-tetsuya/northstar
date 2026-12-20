use anyhow::Result;
use northstar_time::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(sqlx::FromRow, Serialize)]
pub struct Credential {
    pub id: Uuid,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    pub credential: Value,
    #[serde(skip)]
    pub revision: Uuid,
}

pub async fn credentials(pool: &PgPool, user: Uuid) -> Result<Vec<Credential>> {
    Ok(sqlx::query_as(
        "SELECT id,label,created_at,last_used_at,credential,revision
        FROM webauthn_credentials WHERE user_id=$1 ORDER BY created_at,id LIMIT 10",
    )
    .bind(user)
    .fetch_all(pool)
    .await?)
}

pub async fn credentials_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
) -> Result<Vec<Credential>> {
    Ok(sqlx::query_as(
        "SELECT id,label,created_at,last_used_at,credential,revision
        FROM webauthn_credentials WHERE user_id=$1 ORDER BY created_at,id LIMIT 10",
    )
    .bind(user)
    .fetch_all(&mut **tx)
    .await?)
}

/// Issue a ceremony challenge prepared from `credentials`, the account's
/// complete credential set in ascending order (C8-07).
///
/// The capability locks the account at SHARE strength, which credential
/// registration and removal exclude, before it inserts the challenge. The
/// set is then read again in the same transaction, and the challenge rolls
/// back unless it is unchanged. A passkey use advances a revision without
/// that lock; one committing after the comparison is ordered after the
/// issue and leaves a challenge that needs a new ceremony (C8-10).
pub async fn challenge(
    pool: &PgPool,
    user: Uuid,
    generation: i64,
    kind: &str,
    session_token: Option<&str>,
    credentials: &[CredentialRevision],
    state: &Value,
) -> Result<ChallengeIssue> {
    let mut tx = pool.begin().await?;
    let issued =
        sqlx::query_scalar::<_, Option<Uuid>>("SELECT northstar_passkey_challenge($1,$2,$3,$4,$5)")
            .bind(user)
            .bind(generation)
            .bind(kind)
            .bind(session_token)
            .bind(state)
            .fetch_one(&mut *tx)
            .await?;
    let Some(id) = issued else {
        tx.rollback().await?;
        return Ok(ChallengeIssue::Refused);
    };
    let current = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT id,revision FROM webauthn_credentials WHERE user_id=$1 ORDER BY id",
    )
    .bind(user)
    .fetch_all(&mut *tx)
    .await?;
    let unchanged = current
        .into_iter()
        .map(|(id, revision)| CredentialRevision { id, revision })
        .eq(credentials.iter().copied());
    if !unchanged {
        tx.rollback().await?;
        return Ok(ChallengeIssue::Stale);
    }
    tx.commit().await?;
    Ok(ChallengeIssue::Issued(id))
}

#[derive(sqlx::FromRow)]
pub struct Challenge {
    pub user_id: Uuid,
    pub auth_generation: i64,
    pub state: Value,
}

pub async fn consume(
    pool: &PgPool,
    id: Uuid,
    kind: &str,
    session_hash: Option<&[u8]>,
) -> Result<Option<Challenge>> {
    Ok(
        sqlx::query_as("SELECT * FROM northstar_passkey_consume($1,$2,$3)")
            .bind(id)
            .bind(kind)
            .bind(session_hash)
            .fetch_optional(pool)
            .await?,
    )
}

pub async fn register(
    pool: &PgPool,
    user: Uuid,
    generation: i64,
    session_token: &str,
    credential_id: &[u8],
    credential: &Value,
    label: &str,
) -> Result<Option<Uuid>> {
    Ok(
        sqlx::query_scalar("SELECT northstar_passkey_register($1,$2,$3,$4,$5,$6)")
            .bind(user)
            .bind(generation)
            .bind(session_token)
            .bind(credential_id)
            .bind(credential)
            .bind(label)
            .fetch_one(pool)
            .await?,
    )
}

pub async fn accept(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
    generation: i64,
    id: Uuid,
    revision: Uuid,
    credential: &Value,
    counter: u32,
) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT northstar_passkey_accept($1,$2,$3,$4,$5,$6)")
            .bind(user)
            .bind(generation)
            .bind(id)
            .bind(revision)
            .bind(credential)
            .bind(i64::from(counter))
            .fetch_one(&mut **tx)
            .await?,
    )
}

pub async fn remove(
    pool: &PgPool,
    user: Uuid,
    generation: i64,
    session_token: &str,
    id: Uuid,
) -> Result<Option<i64>> {
    Ok(
        sqlx::query_scalar("SELECT northstar_passkey_remove($1,$2,$3,$4)")
            .bind(user)
            .bind(generation)
            .bind(session_token)
            .bind(id)
            .fetch_one(pool)
            .await?,
    )
}

use northstar_auth_application::passkeys::{
    ChallengeIssue, CredentialRevision, PasskeyAccount, PasskeyActor, PasskeyCeremony,
    PasskeyLoginCommit, PasskeyLoginSession, PasskeyRepository, StoredChallenge, StoredCredential,
};
use std::sync::Arc;
use zeroize::Zeroizing;

pub struct PostgresPasskeyRepository {
    pool: PgPool,
    fast_token_secret: Arc<Zeroizing<Vec<u8>>>,
    issuance: northstar_auth_core::IssuanceEntropy,
    issuer: crate::issuance::AuthIssuer,
}

impl PostgresPasskeyRepository {
    pub fn new(pool: PgPool, fast_token_secret: Arc<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            pool,
            fast_token_secret,
            issuance: northstar_auth_core::IssuanceEntropy::default(),
            issuer: crate::issuance::AuthIssuer::same_connection(),
        }
    }

    /// Issues the FAST token and API session grants of a passkey login
    /// (migration 0239) through `issuer`, in production the dedicated
    /// `northstar_auth` pool.
    pub fn with_auth_issuer(mut self, issuer: crate::issuance::AuthIssuer) -> Self {
        self.issuer = issuer;
        self
    }

    /// Draws the FAST token and API session a passkey login issues from
    /// `issuance` instead of the operating system (C8-17).
    pub fn with_issuance_entropy(mut self, issuance: northstar_auth_core::IssuanceEntropy) -> Self {
        self.issuance = issuance;
        self
    }
}

impl From<Credential> for StoredCredential {
    fn from(key: Credential) -> Self {
        Self {
            id: key.id,
            label: key.label,
            created_at: key.created_at,
            last_used_at: key.last_used_at,
            credential: key.credential,
            revision: key.revision,
        }
    }
}

impl PasskeyRepository for PostgresPasskeyRepository {
    async fn account(&self, username: &str) -> Result<Option<PasskeyAccount>> {
        Ok(crate::users::find_enabled_user(&self.pool, username)
            .await?
            .map(|user| PasskeyAccount {
                id: user.id,
                auth_generation: user.auth_generation,
            }))
    }

    async fn credentials(&self, user_id: Uuid) -> Result<Vec<StoredCredential>> {
        Ok(credentials(&self.pool, user_id)
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    async fn authorized_credentials(
        &self,
        actor: &PasskeyActor<'_>,
    ) -> Result<Option<Vec<StoredCredential>>> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await?;
        if !crate::users::authorize_user_in_tx(
            &mut tx,
            actor.id,
            actor.auth_generation,
            actor.session_token,
        )
        .await?
        {
            tx.rollback().await?;
            return Ok(None);
        }
        let keys = credentials_in_tx(&mut tx, actor.id).await?;
        tx.commit().await?;
        Ok(Some(keys.into_iter().map(Into::into).collect()))
    }

    async fn verify_password(&self, actor: &PasskeyActor<'_>, password: &str) -> Result<bool> {
        Ok(
            crate::users::verify_login_password(&self.pool, actor.username, password)
                .await?
                .is_some_and(|verified| {
                    verified.user_id == actor.id
                        && verified.auth_generation == actor.auth_generation
                }),
        )
    }

    async fn challenge(
        &self,
        user: Uuid,
        generation: i64,
        ceremony: PasskeyCeremony<'_>,
        credentials: &[CredentialRevision],
        state: &Value,
    ) -> Result<ChallengeIssue> {
        challenge(
            &self.pool,
            user,
            generation,
            ceremony.kind(),
            ceremony.bearer(),
            credentials,
            state,
        )
        .await
    }

    async fn consume(
        &self,
        id: Uuid,
        ceremony: PasskeyCeremony<'_>,
    ) -> Result<Option<StoredChallenge>> {
        let session = ceremony.session();
        Ok(consume(
            &self.pool,
            id,
            ceremony.kind(),
            session
                .as_ref()
                .map(|session| session.as_bytes().as_slice()),
        )
        .await?
        .map(|challenge| StoredChallenge {
            user_id: challenge.user_id,
            auth_generation: challenge.auth_generation,
            state: challenge.state,
        }))
    }

    async fn register(
        &self,
        actor: &PasskeyActor<'_>,
        credential_id: &[u8],
        credential: &Value,
        label: &str,
    ) -> Result<Option<Uuid>> {
        register(
            &self.pool,
            actor.id,
            actor.auth_generation,
            actor.session_token,
            credential_id,
            credential,
            label,
        )
        .await
    }

    async fn complete_login(
        &self,
        command: PasskeyLoginCommit<'_>,
    ) -> Result<Option<PasskeyLoginSession>> {
        let mut tx = self.pool.begin().await?;
        if !accept(
            &mut tx,
            command.user_id,
            command.auth_generation,
            command.credential_id,
            command.credential_revision,
            command.credential,
            command.counter,
        )
        .await?
        {
            tx.rollback().await?;
            return Ok(None);
        }
        let fast = crate::fast::issue_fast_token_in_transaction(
            &mut tx,
            &self.issuance,
            &self.issuer,
            &self.fast_token_secret,
            command.user_id,
            command.device_id,
            northstar_auth_core::FastMechanism::HtSha256None.as_str(),
            command.auth_generation,
            command.fast_token_ttl_days,
            command.fast_strong_reauth_max_days,
            None,
        )
        .await?;
        let session = crate::users::create_api_session_in_tx(
            &mut tx,
            &self.issuance,
            &self.issuer,
            command.user_id,
            command.auth_generation,
            command.session_ttl_hours,
            None,
        )
        .await?;
        let Some(user) = crate::users::user_for_token_in_tx(&mut tx, &session.token).await? else {
            tx.rollback().await?;
            return Ok(None);
        };
        tx.commit().await?;
        Ok(Some(PasskeyLoginSession {
            token: Zeroizing::new(session.token),
            username: user.username,
            is_admin: user.is_admin,
            fast_token: fast.token,
            fast_expires_at: fast.expires_at,
        }))
    }

    async fn remove(&self, actor: &PasskeyActor<'_>, id: Uuid) -> Result<Option<i64>> {
        remove(
            &self.pool,
            actor.id,
            actor.auth_generation,
            actor.session_token,
            id,
        )
        .await
    }
}
