//! Resolve account authentication state and persist credentials and login epochs.

use super::*;

/// Remove legacy verifier material when compatibility mode is disabled. This
/// is safe to repeat at every startup and leaves the stronger SHA-256 and
/// Argon2 credentials untouched.
pub async fn clear_scram_sha1_credentials(pool: &PgPool) -> Result<u64> {
    let changed: i64 = sqlx::query_scalar("SELECT northstar_user_clear_scram_sha1()")
        .fetch_one(pool)
        .await
        .context("could not clear disabled SCRAM-SHA-1 verifiers")?;
    u64::try_from(changed).context("SCRAM-SHA-1 cleanup returned a negative row count")
}

/// Load the complete bounded set of SCRAM costs that can appear on the wire.
/// Unknown-account challenges select from this set with a deployment-keyed
/// mapping, preventing a historical iteration count from becoming a trivial
/// account-existence oracle. New/rotated credentials always use the configured
/// profile, which is included even before the first such account exists.
///
/// A cost that no account has must stay out: a challenge with it would tell
/// that the name is unknown. That holds for the RFC minimum and for the
/// durable floors, which only bound later verifiers.
pub async fn scram_iteration_profiles(pool: &PgPool, configured: u32) -> Result<Vec<u32>> {
    anyhow::ensure!(
        (auth::MIN_SCRAM_ITERATIONS..=auth::MAX_SCRAM_ITERATIONS).contains(&configured),
        "configured SCRAM iteration profile is invalid"
    );
    let stored = sqlx::query_scalar::<_, i32>(
        "SELECT DISTINCT iterations FROM (
             SELECT scram_sha256_iterations AS iterations FROM users
             UNION
             SELECT scram_sha1_iterations AS iterations FROM users
         ) profiles
         WHERE iterations IS NOT NULL
         ORDER BY iterations",
    )
    .fetch_all(pool)
    .await
    .context("could not load SCRAM iteration profiles")?;
    // Do not impose a second, artificial cardinality limit here. Every row is
    // already bounded by the account-capacity authority and contributes at
    // most two current values. Refusing to start at
    // 65 distinct historical costs turned otherwise-valid rolling upgrades
    // into an availability failure; truncating instead would make the omitted
    // profiles an account-enumeration signal.
    let mut profiles = Vec::with_capacity(stored.len() + 1);
    profiles.push(configured);
    for stored in stored {
        let stored = u32::try_from(stored).context("stored SCRAM iteration count is negative")?;
        anyhow::ensure!(
            (auth::MIN_SCRAM_ITERATIONS..=auth::MAX_SCRAM_ITERATIONS).contains(&stored),
            "stored SCRAM iteration profile is outside the accepted range"
        );
        profiles.push(stored);
    }
    profiles.sort_unstable();
    profiles.dedup();
    Ok(profiles)
}

pub async fn find_user(pool: &PgPool, username: &str) -> Result<Option<User>> {
    // Every account is stored under the RFC 7622/PRECIS canonical localpart.
    // Normalize at the repository boundary as well as at authentication and
    // registration boundaries so legacy protocol call sites cannot make a
    // Unicode account unreachable by applying ASCII-only casing.
    let Ok(username) = auth::normalize_username(username) else {
        return Ok(None);
    };
    let row = sqlx::query("SELECT * FROM users WHERE username = $1")
        .bind(&username)
        .fetch_optional(pool)
        .await?;
    Ok(row.as_ref().map(user_from_row))
}

/// Least-authority local routing lookup. Disabled accounts are deliberately
/// indistinguishable from missing accounts and no password/SCRAM verifier is
/// loaded into the application service performing the route decision.
pub async fn find_enabled_user<'e>(
    executor: impl sqlx::Executor<'e, Database = Postgres>,
    username: &str,
) -> Result<Option<EnabledUser>> {
    let Ok(username) = auth::normalize_username(username) else {
        return Ok(None);
    };
    Ok(sqlx::query(
        "SELECT id,username,display_name,auth_generation
           FROM users WHERE username=$1 AND NOT is_disabled",
    )
    .bind(username)
    .fetch_optional(executor)
    .await?
    .map(|row| EnabledUser {
        id: row.get("id"),
        username: row.get("username"),
        display_name: row.get("display_name"),
        auth_generation: row.get("auth_generation"),
    }))
}

pub async fn find_enabled_user_by_id(pool: &PgPool, id: Uuid) -> Result<Option<EnabledUser>> {
    Ok(sqlx::query(
        "SELECT id,username,display_name,auth_generation
           FROM users WHERE id=$1 AND NOT is_disabled",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?
    .map(|row| EnabledUser {
        id: row.get("id"),
        username: row.get("username"),
        display_name: row.get("display_name"),
        auth_generation: row.get("auth_generation"),
    }))
}

pub async fn enabled_user_id(pool: &PgPool, username: &str) -> Result<Option<Uuid>> {
    Ok(find_enabled_user(pool, username).await?.map(|user| user.id))
}

/// Lock a deterministic set of enabled account incarnations for the lifetime
/// of an application-owned write transaction.  Administrative disable/delete
/// takes an exclusive row lock, so a durable projection either commits before
/// that state change or observes the account as unavailable afterwards.
pub async fn lock_enabled_users_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    user_ids: &[Uuid],
) -> Result<bool> {
    if user_ids.is_empty() {
        return Ok(true);
    }
    let mut user_ids = user_ids.to_vec();
    user_ids.sort_unstable();
    user_ids.dedup();
    let candidates = sqlx::query_as::<_, (Uuid, i64)>(
        "SELECT id,auth_generation FROM users
          WHERE id=ANY($1) AND NOT is_disabled
          ORDER BY id",
    )
    .bind(&user_ids)
    .fetch_all(&mut **transaction)
    .await?;
    if candidates.len() != user_ids.len() {
        return Ok(false);
    }
    for (user_id, generation) in candidates {
        let locked: bool = sqlx::query_scalar("SELECT northstar_lock_auth_generation($1,$2)")
            .bind(user_id)
            .bind(generation)
            .fetch_one(&mut **transaction)
            .await?;
        if !locked {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The credential authority of a bounded set of live sessions.
#[derive(Debug, Default)]
pub struct SessionAuthorityRows {
    pub accounts: HashMap<Uuid, UserAuthState>,
    pub device_epochs: HashMap<(Uuid, Uuid), i64>,
}

/// Read the account state of every user and the published epoch of every
/// device in one statement, so both come from one snapshot (C8-12). Missing
/// rows deliberately stay absent so deleted accounts and devices without a
/// published epoch fail closed.
pub async fn session_authority_rows(
    pool: &PgPool,
    user_ids: &[Uuid],
    agents: &[(Uuid, Uuid)],
) -> Result<SessionAuthorityRows> {
    if user_ids.is_empty() && agents.is_empty() {
        return Ok(SessionAuthorityRows::default());
    }
    let agent_users = agents.iter().map(|(user, _)| *user).collect::<Vec<_>>();
    let agent_devices = agents.iter().map(|(_, device)| *device).collect::<Vec<_>>();
    let rows = sqlx::query(
        "SELECT account.id AS user_id,NULL::UUID AS device_id,
                account.auth_generation AS value,account.is_disabled
           FROM users account
          WHERE account.id=ANY($1)
         UNION ALL
         SELECT epoch.user_id,epoch.device_id,epoch.epoch,NULL::BOOLEAN
           FROM user_agent_login_epochs epoch
           JOIN UNNEST($2::UUID[],$3::UUID[]) AS requested(user_id,device_id)
             ON requested.user_id=epoch.user_id AND requested.device_id=epoch.device_id",
    )
    .bind(user_ids)
    .bind(agent_users)
    .bind(agent_devices)
    .fetch_all(pool)
    .await?;
    let mut projection = SessionAuthorityRows::default();
    for row in rows {
        let user_id: Uuid = row.get("user_id");
        let value: i64 = row.get("value");
        match row.get::<Option<Uuid>, _>("device_id") {
            None => {
                projection.accounts.insert(
                    user_id,
                    UserAuthState {
                        auth_generation: value,
                        is_disabled: row.get("is_disabled"),
                    },
                );
            }
            Some(device_id) => {
                projection.device_epochs.insert((user_id, device_id), value);
            }
        }
    }
    Ok(projection)
}

/// Allocate, but do not publish, the next XEP-0388 user-agent epoch.
///
/// The returned epoch is invisible to replacement maintenance until
/// `publish_user_agent_login_epoch` consumes the exact operation/connection
/// fence after the terminal authentication frame has been written.
pub async fn stage_user_agent_login_epoch_in_transaction(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    device_id: Uuid,
    expected_auth_generation: i64,
    connection_id: Uuid,
    operation_id: Uuid,
    ttl_seconds: u64,
) -> Result<Option<i64>> {
    // Migration 0175: the capability locks the account at the expected
    // generation, advances the device's allocation sequence and stores the
    // stage with a bounded database-clock lifetime (1..3600 seconds).
    let ttl_seconds =
        i32::try_from(ttl_seconds).context("user-agent login epoch stage TTL is too large")?;
    let epoch = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT northstar_login_epoch_stage($1,$2,$3,$4,$5,$6)",
    )
    .bind(user_id)
    .bind(device_id)
    .bind(expected_auth_generation)
    .bind(connection_id)
    .bind(operation_id)
    .bind(ttl_seconds)
    .fetch_one(&mut **tx)
    .await?;
    Ok(epoch)
}

pub async fn cleanup_expired_user_agent_login_epoch_stages(
    pool: &PgPool,
    limit: i64,
) -> Result<u64> {
    let limit =
        i32::try_from(limit.clamp(1, 10_000)).context("login epoch cleanup batch is invalid")?;
    let deleted = sqlx::query_scalar::<_, i64>("SELECT northstar_login_epoch_stage_cleanup($1)")
        .bind(limit)
        .fetch_one(pool)
        .await?;
    u64::try_from(deleted).context("login epoch stage cleanup returned a negative count")
}

pub struct PreparedScramUpgrade {
    /// The configured (iterations, SHA-1 enabled) profile the upgrade was
    /// prepared for; publication re-evaluates it against the committed
    /// verifier (C8-09).
    pub profile: (u32, bool),
    pub sha256_salt: Vec<u8>,
    pub sha1_salt: Option<Vec<u8>>,
    pub sha256_iterations: u32,
    pub sha1_iterations: Option<u32>,
    pub sha256_stored_key: Vec<u8>,
    pub sha256_server_key: Vec<u8>,
    pub sha1_stored_key: Option<Vec<u8>>,
    pub sha1_server_key: Option<Vec<u8>>,
    /// The password matched only as its raw bytes, so the SCRAM verifier is
    /// re-derived from its prepared form even where the iteration profile
    /// alone would keep it.
    pub rehash_prepared: bool,
}

impl Drop for PreparedScramUpgrade {
    fn drop(&mut self) {
        self.sha256_salt.zeroize();
        self.sha1_salt.zeroize();
        self.sha256_stored_key.zeroize();
        self.sha256_server_key.zeroize();
        self.sha1_stored_key.zeroize();
        self.sha1_server_key.zeroize();
    }
}

pub struct PreparedLogin {
    pub user: User,
    pub expected_password_hash: Zeroizing<String>,
    pub scram_upgrade: Option<PreparedScramUpgrade>,
}

impl std::fmt::Debug for PreparedLogin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedLogin")
            .field("user_id", &self.user.id)
            .field("username", &self.user.username)
            .field("auth_generation", &self.user.auth_generation)
            .field("expected_password_hash", &"[REDACTED]")
            .field("scram_upgrade", &self.scram_upgrade.is_some())
            .finish()
    }
}

impl Drop for PreparedLogin {
    fn drop(&mut self) {
        self.expected_password_hash.zeroize();
        self.user.password_hash.zeroize();
    }
}

pub fn scram_upgrade_targets(
    stored_sha256: Option<u32>,
    sha256_floor: u32,
    stored_sha1: Option<u32>,
    sha1_floor: u32,
    configured: u32,
    sha1_enabled: bool,
) -> (u32, Option<u32>, bool) {
    let sha256 = stored_sha256
        .unwrap_or(configured)
        .max(configured)
        .max(sha256_floor);
    let sha1 = sha1_enabled.then(|| {
        stored_sha1
            .unwrap_or(configured)
            .max(configured)
            .max(sha1_floor)
    });
    let required = stored_sha256 != Some(sha256) || stored_sha1 != sha1;
    (sha256, sha1, required)
}

/// An account whose current password a caller proved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedPassword {
    pub user_id: Uuid,
    pub auth_generation: i64,
}

/// Verify a login password and prepare any SCRAM upgrade the configured
/// profile requires, for [`apply_prepared_login_in_tx`] to publish.
pub async fn prepare_login(
    pool: &PgPool,
    username: &str,
    password: &str,
    scram_iterations: u32,
    scram_sha1_enabled: bool,
) -> Result<Option<PreparedLogin>> {
    prepare_password_login(
        pool,
        username,
        password,
        Some((scram_iterations, scram_sha1_enabled)),
    )
    .await
}

/// Verify an account password for a caller that publishes no login, such as
/// passkey registration (C8-19). Admission, the unknown-account dummy work,
/// malformed-verifier handling and secret disposal are those of
/// [`prepare_login`], but no salt is generated and no SCRAM family derived.
pub async fn verify_login_password(
    pool: &PgPool,
    username: &str,
    password: &str,
) -> Result<Option<VerifiedPassword>> {
    Ok(prepare_password_login(pool, username, password, None)
        .await?
        .map(|login| VerifiedPassword {
            user_id: login.user.id,
            auth_generation: login.user.auth_generation,
        }))
}

/// `scram_profile` is the configured (iterations, SHA-1 enabled) profile a
/// successful login upgrades to; `None` only verifies.
async fn prepare_password_login(
    pool: &PgPool,
    username: &str,
    password: &str,
    scram_profile: Option<(u32, bool)>,
) -> Result<Option<PreparedLogin>> {
    let Ok(username) = auth::normalize_username(username) else {
        return Ok(None);
    };
    // Bound the whole password-authentication request before its user lookup,
    // not only the Argon2 closure. Otherwise a random-username flood could
    // bypass the retained-work cap while consuming database connections.
    let password_work = northstar_security::password_work::admit()
        .map_err(anyhow::Error::from)
        .context("password authentication admission failed")?;
    let row = sqlx::query("SELECT * FROM users WHERE username = $1")
        .bind(&username)
        .fetch_optional(pool)
        .await?;
    // The committed SCRAM-SHA-256 verifier, so that a legacy match whose
    // verifier was already re-derived from the prepared password does not
    // rewrite it (and rotate its salt) on every later PLAIN login.
    let committed_sha256 = row.as_ref().and_then(committed_scram_sha256);
    let Some(mut user) = row.as_ref().map(user_from_row) else {
        let candidate = Zeroizing::new(password.to_owned());
        password_work
            .run(move || {
                auth::verify_against_dummy_hash(&candidate)
                    .context("dummy Argon2 verifier failed integrity validation")?;
                Ok(())
            })
            .await
            .map_err(anyhow::Error::from)
            .context("dummy password verification task failed")?;
        return Ok(None);
    };
    let stored_password_hash = std::mem::take(&mut user.password_hash);
    let hash = Zeroizing::new(stored_password_hash.as_str().to_owned());
    let candidate = Zeroizing::new(password.to_owned());
    // Treat each SCRAM family independently. The capability currently
    // replaces the complete SCRAM set atomically, so an update re-derives both
    // enabled families, but each keeps the greater of its own stored cost and
    // the configured floor. A SHA-1 compatibility update can therefore never
    // lower a stronger SHA-256 verifier (and vice versa).
    let upgrade_targets = scram_profile.map(|profile| {
        let (scram_iterations, scram_sha1_enabled) = profile;
        let (sha256_iterations, sha1_iterations, upgrade_required) = scram_upgrade_targets(
            user.scram_iterations,
            user.scram_iteration_floor,
            user.scram_sha1_iterations,
            user.scram_sha1_iteration_floor,
            scram_iterations,
            scram_sha1_enabled,
        );
        (
            profile,
            sha256_iterations,
            sha1_iterations,
            upgrade_required,
        )
    });
    let is_disabled = user.is_disabled;
    // Verification and an optional SCRAM upgrade share one admission and one
    // blocking closure.  A login cannot consume two queue positions, and a
    // cancellation cannot release the active slot between the two CPU-heavy
    // phases while work is still running.
    let verified = password_work
        .run(move || {
            let password_match = match auth::verify_password_match(&hash, &candidate) {
                Ok(password_match) => password_match,
                Err(error) => {
                    // A malformed or policy-violating stored verifier is an
                    // operator-visible integrity failure, but it must not be
                    // a cheap remote account oracle. Spend the same bounded
                    // Argon2 work as the unknown-user path before returning
                    // the typed error to the caller. The candidate and both
                    // verifiers remain Zeroizing for every exit path.
                    let _ = auth::verify_against_dummy_hash(&candidate);
                    return Err(anyhow::Error::new(error)
                        .context("stored Argon2 verifier failed integrity validation"));
                }
            };
            if !password_match.matched() || is_disabled {
                return Ok(None);
            }
            // A verifier written before passwords were prepared matched only
            // as raw bytes. Its SCRAM verifier is re-derived from the
            // prepared password, which a SCRAM client that prepares its
            // password can use. The Argon2 verifier is kept: no login
            // capability may replace it, so the raw form keeps verifying.
            let rehash_prepared = password_match == auth::PasswordMatch::Legacy
                && !committed_sha256
                    .as_ref()
                    .is_some_and(|committed| committed.derives_from(&candidate));
            let Some((profile, sha256_iterations, sha1_iterations, _)) = upgrade_targets
                .filter(|(_, _, _, upgrade_required)| *upgrade_required || rehash_prepared)
            else {
                return Ok(Some(None));
            };
            let sha256_salt = auth::generate_scram_salt();
            let sha1_salt = sha1_iterations.map(|_| auth::generate_scram_salt());
            let (sha256_stored_key, sha256_server_key) =
                auth::compute_scram_sha256(&candidate, &sha256_salt, sha256_iterations);
            let sha1 = sha1_salt
                .as_deref()
                .zip(sha1_iterations)
                .map(|(salt, iterations)| auth::compute_scram_sha1(&candidate, salt, iterations));
            let (sha1_stored_key, sha1_server_key) = sha1
                .map(|(stored, server)| (Some(stored), Some(server)))
                .unwrap_or((None, None));
            Ok(Some(Some(PreparedScramUpgrade {
                profile,
                sha256_salt,
                sha1_salt,
                sha256_iterations,
                sha1_iterations,
                sha256_stored_key,
                sha256_server_key,
                sha1_stored_key,
                sha1_server_key,
                rehash_prepared,
            })))
        })
        .await
        .map_err(anyhow::Error::from)
        .context("password verification task failed")?;
    let Some(scram_upgrade) = verified else {
        return Ok(None);
    };
    Ok(Some(PreparedLogin {
        user,
        expected_password_hash: stored_password_hash,
        scram_upgrade,
    }))
}

/// The SCRAM verifier state of an account as committed, in the terms
/// [`scram_upgrade_targets`] compares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CommittedScram {
    sha256: Option<u32>,
    sha256_floor: u32,
    sha1: Option<u32>,
    sha1_floor: u32,
}

impl CommittedScram {
    fn of(user: &User) -> Self {
        Self {
            sha256: user.scram_iterations,
            sha256_floor: user.scram_iteration_floor,
            sha1: user.scram_sha1_iterations,
            sha1_floor: user.scram_sha1_iteration_floor,
        }
    }
}

/// Whether `upgrade` is still what its profile requires of the verifier
/// `current` committed now. Another login may have published a verifier
/// after this one was prepared. Either that verifier already satisfies the
/// profile, or the plan would lower a family below its floor or replace
/// material no weaker than its own. Such a plan is discarded and the login
/// publishes without an upgrade. The next login prepares against the
/// committed verifier.
fn prepared_upgrade_still_required(
    upgrade: &PreparedScramUpgrade,
    current: CommittedScram,
) -> bool {
    let (configured, sha1_enabled) = upgrade.profile;
    let (sha256, sha1, required) = scram_upgrade_targets(
        current.sha256,
        current.sha256_floor,
        current.sha1,
        current.sha1_floor,
        configured,
        sha1_enabled,
    );
    (required || upgrade.rehash_prepared)
        && (sha256, sha1) == (upgrade.sha256_iterations, upgrade.sha1_iterations)
}

/// Lock the account a prepared login observed and read its committed
/// verifier, or `None` once its password, generation or status changed.
async fn locked_login_verifier_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    prepared: &PreparedLogin,
) -> Result<Option<CommittedScram>> {
    // The runtime role has no UPDATE on users, so the lock uses the reviewed
    // row-lock capability. It is the exclusive lock the login capability
    // takes next; holding it first fences every UPDATE of the row, so the
    // read below sees exactly the version the capability will publish over.
    let account_current = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
             SELECT 1 FROM northstar_lock_user_rows_update(ARRAY[$1::uuid]) account
              WHERE account.auth_generation=$2 AND NOT account.is_disabled
         )",
    )
    .bind(prepared.user.id)
    .bind(prepared.user.auth_generation)
    .fetch_one(&mut **tx)
    .await
    .context("login account lock failed")?;
    if !account_current {
        return Ok(None);
    }
    let row = sqlx::query("SELECT * FROM users WHERE id=$1 AND password_hash=$2")
        .bind(prepared.user.id)
        .bind(prepared.expected_password_hash.as_str())
        .fetch_optional(&mut **tx)
        .await
        .context("login verifier read failed")?;
    Ok(row
        .as_ref()
        .map(|row| CommittedScram::of(&user_from_row(row))))
}

pub async fn apply_prepared_login_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    issuer: &crate::issuance::AuthIssuer,
    prepared: PreparedLogin,
) -> Result<bool> {
    // An upgrade was planned against the verifier observed before password
    // work. Re-evaluate it under the account lock before publishing (C8-09).
    let upgrade = match prepared.scram_upgrade.as_ref() {
        Some(upgrade) => {
            let Some(current) = locked_login_verifier_in_tx(tx, &prepared).await? else {
                return Ok(false);
            };
            prepared_upgrade_still_required(upgrade, current).then_some(upgrade)
        }
        None => None,
    };
    let iterations = upgrade
        .map(|upgrade| i32::try_from(upgrade.sha256_iterations))
        .transpose()?;
    let sha1_iterations = upgrade
        .and_then(|upgrade| upgrade.sha1_iterations)
        .map(i32::try_from)
        .transpose()?;
    // Migration 0239: new SCRAM verifiers are written only with a grant the
    // authentication login issued for exactly this verifier set.
    let grant = match (upgrade, iterations) {
        (Some(upgrade), Some(iterations)) => {
            let sha1 = match (
                upgrade.sha1_salt.as_deref(),
                sha1_iterations,
                upgrade.sha1_stored_key.as_deref(),
                upgrade.sha1_server_key.as_deref(),
            ) {
                (Some(salt), Some(iterations), Some(stored_key), Some(server_key)) => {
                    Some((salt, iterations, stored_key, server_key))
                }
                _ => None,
            };
            let digest = crate::issuance::scram_verifier_digest(
                (
                    upgrade.sha256_salt.as_slice(),
                    iterations,
                    upgrade.sha256_stored_key.as_slice(),
                    upgrade.sha256_server_key.as_slice(),
                ),
                sha1,
            );
            let Some(grant) = issuer
                .grant_in_tx(
                    tx,
                    crate::issuance::GrantPurpose::ScramUpgrade,
                    prepared.user.id,
                    prepared.user.auth_generation,
                    &digest,
                )
                .await?
            else {
                return Ok(false);
            };
            Some(grant)
        }
        _ => None,
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT northstar_user_apply_login(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(prepared.user.id)
    .bind(prepared.expected_password_hash.as_str())
    .bind(prepared.user.auth_generation)
    .bind(upgrade.map(|upgrade| &upgrade.sha256_salt))
    .bind(iterations)
    .bind(upgrade.map(|upgrade| &upgrade.sha256_stored_key))
    .bind(upgrade.map(|upgrade| &upgrade.sha256_server_key))
    .bind(upgrade.and_then(|upgrade| upgrade.sha1_salt.as_ref()))
    .bind(sha1_iterations)
    .bind(upgrade.and_then(|upgrade| upgrade.sha1_stored_key.as_ref()))
    .bind(upgrade.and_then(|upgrade| upgrade.sha1_server_key.as_ref()))
    .bind(grant)
    .fetch_one(&mut **tx)
    .await
    .context("login publication capability failed")
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum PasswordChangeOutcome {
    Changed,
    InvalidCurrentPassword,
    StaleAuthorization,
}

pub enum PreparedPasswordChange {
    InvalidCurrentPassword,
    Ready(auth::PasswordCredentials),
}

pub async fn prepare_password_change(
    expected_password_hash: &str,
    current_password: &str,
    new_password: &str,
    scram_iterations: u32,
    scram_sha1_enabled: bool,
) -> Result<PreparedPasswordChange> {
    let current_hash = Zeroizing::new(expected_password_hash.to_owned());
    let current_candidate = Zeroizing::new(current_password.to_owned());
    let password = Zeroizing::new(new_password.to_owned());
    let prepared = northstar_security::password_work::run(move || {
        if !auth::verify_password(&current_hash, &current_candidate)
            .context("stored Argon2 verifier failed integrity validation")?
        {
            return Ok(PreparedPasswordChange::InvalidCurrentPassword);
        }
        auth::hash_password(&password, true, scram_iterations, scram_sha1_enabled)
            .map(PreparedPasswordChange::Ready)
    })
    .await
    .map_err(anyhow::Error::from)
    .context("password-change preparation task failed")?;
    Ok(prepared)
}

pub async fn authorize_password_change_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    expected_password_hash: &str,
    expected_auth_generation: i64,
    presented_session: &str,
) -> Result<bool> {
    if presented_session.len() != 64
        || !presented_session
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric())
    {
        return Ok(false);
    }
    // Lock the actor and then the session, the order of the former joined
    // FOR UPDATE OF actor,session. The runtime role has no UPDATE on users or
    // api_sessions, so both locks use reviewed capabilities. The exclusive lock
    // fences every UPDATE of the row, so the verifier comparison below reads
    // exactly the locked version.
    let actor_current = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
             SELECT 1 FROM northstar_lock_user_rows_update(ARRAY[$1::uuid]) actor
              WHERE actor.auth_generation=$2 AND NOT actor.is_disabled
         )",
    )
    .bind(user_id)
    .bind(expected_auth_generation)
    .fetch_one(&mut **tx)
    .await?;
    if !actor_current {
        return Ok(false);
    }
    let verifier_current =
        sqlx::query_scalar::<_, bool>("SELECT TRUE FROM users WHERE id=$1 AND password_hash=$2")
            .bind(user_id)
            .bind(expected_password_hash)
            .fetch_optional(&mut **tx)
            .await?
            .is_some();
    if !verifier_current {
        return Ok(false);
    }
    hold_api_session(tx, user_id, presented_session, true).await
}

#[allow(clippy::too_many_arguments)]
pub async fn apply_prepared_password_change_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    expected_password_hash: &str,
    expected_auth_generation: i64,
    presented_session: &str,
    prepared: PreparedPasswordChange,
    request_id: Option<Uuid>,
) -> Result<PasswordChangeOutcome> {
    let PreparedPasswordChange::Ready(creds) = prepared else {
        return Ok(PasswordChangeOutcome::InvalidCurrentPassword);
    };
    let scram_iterations = i32::try_from(creds.scram_iterations)?;
    let sha1_iterations = creds
        .scram_sha1_stored_key
        .as_ref()
        .map(|_| scram_iterations);
    let changed: bool = sqlx::query_scalar(
        "SELECT northstar_user_change_password_api(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
    )
    .bind(user_id)
    .bind(expected_password_hash)
    .bind(expected_auth_generation)
    .bind(presented_session)
    .bind(&creds.hash)
    .bind(&creds.scram_salt)
    .bind(scram_iterations)
    .bind(&creds.scram_stored_key)
    .bind(&creds.scram_server_key)
    .bind(&creds.scram_sha1_salt)
    .bind(sha1_iterations)
    .bind(&creds.scram_sha1_stored_key)
    .bind(&creds.scram_sha1_server_key)
    .bind(request_id)
    .fetch_one(&mut **tx)
    .await?;
    if !changed {
        return Ok(PasswordChangeOutcome::StaleAuthorization);
    }
    Ok(PasswordChangeOutcome::Changed)
}

/// Replaces the credentials of the account whose live stream holds
/// `stream_credential`; the database refuses any other caller (migration 0256).
pub async fn change_own_password_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    expected_auth_generation: i64,
    creds: auth::PasswordCredentials,
    stream_credential: &str,
) -> Result<bool> {
    let scram_iterations = i32::try_from(creds.scram_iterations)?;
    let sha1_iterations = creds
        .scram_sha1_stored_key
        .as_ref()
        .map(|_| scram_iterations);
    sqlx::query_scalar(
        "SELECT northstar_user_change_own_password(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(user_id)
    .bind(expected_auth_generation)
    .bind(&creds.hash)
    .bind(&creds.scram_salt)
    .bind(scram_iterations)
    .bind(&creds.scram_stored_key)
    .bind(&creds.scram_server_key)
    .bind(&creds.scram_sha1_salt)
    .bind(sha1_iterations)
    .bind(&creds.scram_sha1_stored_key)
    .bind(&creds.scram_sha1_server_key)
    .bind(stream_credential)
    .fetch_one(&mut **tx)
    .await
    .context("stream password-change capability failed")
}

/// Replaces an account's credentials in a test. Only the authentication login
/// may execute this capability in a deployment with separated roles.
#[cfg(any(test, feature = "test-support"))]
pub async fn apply_password_credentials_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    expected_auth_generation: i64,
    creds: auth::PasswordCredentials,
) -> Result<bool> {
    let scram_iterations = i32::try_from(creds.scram_iterations)?;
    let sha1_iterations = creds
        .scram_sha1_stored_key
        .as_ref()
        .map(|_| scram_iterations);
    sqlx::query_scalar(
        "SELECT northstar_user_change_password_stream(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(user_id)
    .bind(expected_auth_generation)
    .bind(&creds.hash)
    .bind(&creds.scram_salt)
    .bind(scram_iterations)
    .bind(&creds.scram_stored_key)
    .bind(&creds.scram_server_key)
    .bind(&creds.scram_sha1_salt)
    .bind(sha1_iterations)
    .bind(&creds.scram_sha1_stored_key)
    .bind(&creds.scram_sha1_server_key)
    .fetch_one(&mut **tx)
    .await
    .context("stream password-change capability failed")
}

/// The account's authorization generation as this transaction wrote it.
/// A credential change reads it after its capability succeeds: sessions
/// below it predate the commit and are torn down, and sessions at or above
/// it authenticated with the new credentials and survive.
pub async fn written_auth_generation_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
) -> Result<i64> {
    sqlx::query_scalar("SELECT auth_generation FROM users WHERE id=$1")
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await
        .context("could not read the written authorization generation")
}

/// A committed SCRAM-SHA-256 verifier, kept only to check whether it was
/// derived from a given password.
struct CommittedScramSha256 {
    salt: Zeroizing<Vec<u8>>,
    iterations: u32,
    stored_key: Zeroizing<Vec<u8>>,
}

impl CommittedScramSha256 {
    /// Whether this verifier was derived from `password` (prepared as SCRAM
    /// clients prepare it). Costs one PBKDF2 at the committed iterations.
    fn derives_from(&self, password: &str) -> bool {
        use subtle::ConstantTimeEq;
        let (stored_key, server_key) =
            auth::compute_scram_sha256(password, &self.salt, self.iterations);
        let (stored_key, _server_key) = (Zeroizing::new(stored_key), Zeroizing::new(server_key));
        stored_key
            .as_slice()
            .ct_eq(self.stored_key.as_slice())
            .into()
    }
}

fn committed_scram_sha256(row: &sqlx::postgres::PgRow) -> Option<CommittedScramSha256> {
    let salt = Zeroizing::new(row.get::<Option<Vec<u8>>, _>("scram_sha256_salt")?);
    let iterations = u32::try_from(row.get::<Option<i32>, _>("scram_sha256_iterations")?).ok()?;
    let stored_key = Zeroizing::new(row.get::<Option<Vec<u8>>, _>("scram_sha256_stored_key")?);
    (!salt.is_empty()
        && (auth::MIN_SCRAM_ITERATIONS..=auth::MAX_SCRAM_ITERATIONS).contains(&iterations)
        && stored_key.len() == 32)
        .then_some(CommittedScramSha256 {
            salt,
            iterations,
            stored_key,
        })
}

pub fn user_from_row(row: &sqlx::postgres::PgRow) -> User {
    let mut salt = row.get::<Option<Vec<u8>>, _>("scram_sha256_salt");
    let iterations = row
        .get::<Option<i32>, _>("scram_sha256_iterations")
        .and_then(|iterations| u32::try_from(iterations).ok());
    let mut stored_key = row.get::<Option<Vec<u8>>, _>("scram_sha256_stored_key");
    let mut server_key = row.get::<Option<Vec<u8>>, _>("scram_sha256_server_key");
    let scram_iterations = match (
        salt.as_deref(),
        iterations,
        stored_key.as_deref(),
        server_key.as_deref(),
    ) {
        (Some(salt), Some(iterations), Some(stored_key), Some(server_key))
            if !salt.is_empty()
                && (auth::MIN_SCRAM_ITERATIONS..=auth::MAX_SCRAM_ITERATIONS)
                    .contains(&iterations)
                && stored_key.len() == 32
                && server_key.len() == 32 =>
        {
            Some(iterations)
        }
        _ => None,
    };
    salt.zeroize();
    stored_key.zeroize();
    server_key.zeroize();
    let mut sha1_salt = row.get::<Option<Vec<u8>>, _>("scram_sha1_salt");
    let sha1_iterations = row
        .get::<Option<i32>, _>("scram_sha1_iterations")
        .and_then(|iterations| u32::try_from(iterations).ok());
    let mut sha1_stored_key = row.get::<Option<Vec<u8>>, _>("scram_sha1_stored_key");
    let mut sha1_server_key = row.get::<Option<Vec<u8>>, _>("scram_sha1_server_key");
    let scram_sha1_iterations = match (
        sha1_salt.as_deref(),
        sha1_iterations,
        sha1_stored_key.as_deref(),
        sha1_server_key.as_deref(),
    ) {
        (Some(salt), Some(iterations), Some(stored_key), Some(server_key))
            if !salt.is_empty()
                && (auth::MIN_SCRAM_ITERATIONS..=auth::MAX_SCRAM_ITERATIONS)
                    .contains(&iterations)
                && stored_key.len() == auth::ScramAlgorithm::Sha1.key_len()
                && server_key.len() == auth::ScramAlgorithm::Sha1.key_len() =>
        {
            Some(iterations)
        }
        _ => None,
    };
    let scram_iteration_floor = row
        .get::<i32, _>("scram_sha256_iteration_floor")
        .try_into()
        .unwrap_or(auth::MIN_SCRAM_ITERATIONS);
    let scram_sha1_iteration_floor = row
        .get::<i32, _>("scram_sha1_iteration_floor")
        .try_into()
        .unwrap_or(auth::MIN_SCRAM_ITERATIONS);
    sha1_salt.zeroize();
    sha1_stored_key.zeroize();
    sha1_server_key.zeroize();
    User {
        id: row.get("id"),
        username: row.get("username"),
        password_hash: Zeroizing::new(row.get("password_hash")),
        scram_iterations,
        scram_iteration_floor,
        scram_sha1_iterations,
        scram_sha1_iteration_floor,
        display_name: row.get("display_name"),
        is_admin: row.get("is_admin"),
        is_disabled: row.get("is_disabled"),
        auth_generation: row.get("auth_generation"),
        created_at: row.get("created_at"),
        last_login_at: row.get("last_login_at"),
    }
}

#[cfg(test)]
mod upgrade_reevaluation_tests {
    use super::{prepared_upgrade_still_required, CommittedScram, PreparedScramUpgrade};

    const OFF: bool = false;
    const ON: bool = true;

    fn plan(profile: (u32, bool), sha256: u32, sha1: Option<u32>) -> PreparedScramUpgrade {
        PreparedScramUpgrade {
            profile,
            sha256_salt: vec![1; 16],
            sha1_salt: sha1.map(|_| vec![2; 16]),
            sha256_iterations: sha256,
            sha1_iterations: sha1,
            sha256_stored_key: vec![3; 32],
            sha256_server_key: vec![4; 32],
            sha1_stored_key: sha1.map(|_| vec![5; 20]),
            sha1_server_key: sha1.map(|_| vec![6; 20]),
            rehash_prepared: false,
        }
    }

    fn committed(sha256: Option<u32>, sha1: Option<u32>, floors: (u32, u32)) -> CommittedScram {
        CommittedScram {
            sha256,
            sha256_floor: floors.0,
            sha1,
            sha1_floor: floors.1,
        }
    }

    #[test]
    fn an_unchanged_verifier_keeps_the_plan_prepared_against_it() {
        let observed = committed(Some(4_096), Some(4_096), (4_096, 4_096));
        assert!(prepared_upgrade_still_required(
            &plan((8_000, ON), 8_000, Some(8_000)),
            observed
        ));
        assert!(prepared_upgrade_still_required(
            &plan((8_000, OFF), 8_000, None),
            observed
        ));
        // Dropping SHA-1 alone is an upgrade for a node with it off.
        let sha256_done = committed(Some(8_000), Some(4_096), (8_000, 4_096));
        assert!(prepared_upgrade_still_required(
            &plan((8_000, OFF), 8_000, None),
            sha256_done
        ));
    }

    #[test]
    fn a_verifier_another_login_already_published_is_not_replaced() {
        // Same profile: the first publication satisfies the second plan.
        let published = committed(Some(8_000), Some(8_000), (8_000, 8_000));
        assert!(!prepared_upgrade_still_required(
            &plan((8_000, ON), 8_000, Some(8_000)),
            published
        ));
        // A stronger SHA-1 publication satisfies a weaker SHA-1 profile.
        let stronger = committed(Some(10_000), Some(8_000), (10_000, 8_000));
        assert!(!prepared_upgrade_still_required(
            &plan((6_000, ON), 10_000, Some(6_000)),
            stronger
        ));
        assert!(!prepared_upgrade_still_required(
            &plan((8_000, OFF), 8_000, None),
            committed(Some(8_000), None, (8_000, 4_096))
        ));
    }

    #[test]
    fn a_prepared_password_rehash_replaces_an_equally_strong_verifier() {
        let current = committed(Some(8_000), Some(8_000), (8_000, 8_000));
        let mut rehash = plan((8_000, ON), 8_000, Some(8_000));
        assert!(!prepared_upgrade_still_required(&rehash, current));
        rehash.rehash_prepared = true;
        assert!(prepared_upgrade_still_required(&rehash, current));
        // It still never lowers a family below its floor.
        let raised = committed(Some(10_000), Some(8_000), (10_000, 8_000));
        assert!(!prepared_upgrade_still_required(&rehash, raised));
    }

    #[test]
    fn a_plan_below_a_raised_floor_is_discarded() {
        // A SHA-1-off node raised SHA-256 and cleared SHA-1. The SHA-1-on
        // plan would lower SHA-256; its profile now needs (8k, 6k).
        let cleared = committed(Some(8_000), None, (8_000, 4_096));
        assert!(!prepared_upgrade_still_required(
            &plan((6_000, ON), 6_000, Some(6_000)),
            cleared
        ));
        // A cleared SHA-1 keeps its high-water mark.
        let sha1_floor = committed(Some(10_000), None, (10_000, 8_000));
        assert!(!prepared_upgrade_still_required(
            &plan((6_000, ON), 10_000, Some(6_000)),
            sha1_floor
        ));
        assert!(prepared_upgrade_still_required(
            &plan((6_000, ON), 10_000, Some(8_000)),
            sha1_floor
        ));
    }
}

#[cfg(test)]
mod drop_contract_tests {
    use super::{PreparedLogin, PreparedScramUpgrade};

    #[test]
    fn prepared_credentials_have_custom_drop() {
        #[allow(drop_bounds)]
        fn require_custom_drop<T: Drop>() {}

        require_custom_drop::<PreparedScramUpgrade>();
        require_custom_drop::<PreparedLogin>();
    }
}
