//! Prepare and persist bootstrap and invitation-based account registration.

use super::*;

pub async fn create_user(
    pool: &PgPool,
    username: &str,
    password: &str,
    admin: bool,
    force: bool,
    scram_iterations: u32,
    scram_sha1_enabled: bool,
) -> Result<User> {
    let username = auth::normalize_username(username)?;
    let password = Zeroizing::new(password.to_owned());
    let creds = northstar_security::password_work::run(move || {
        auth::hash_password(&password, !force, scram_iterations, scram_sha1_enabled)
    })
    .await
    .map_err(anyhow::Error::from)
    .context("password hashing task failed")?;
    let user_id = Uuid::new_v4();
    #[cfg(not(any(test, feature = "test-support")))]
    let row = {
        anyhow::ensure!(
            admin,
            "production create_user is reserved for the empty-database bootstrap administrator"
        );
        let created = create_bootstrap_admin_row(pool, user_id, &username, &creds).await?;
        anyhow::ensure!(
            created,
            "bootstrap administrator requires an empty users table"
        );
        sqlx::query("SELECT * FROM users WHERE id=$1")
            .bind(user_id)
            .fetch_one(pool)
            .await?
    };
    #[cfg(any(test, feature = "test-support"))]
    let row = sqlx::query(
        "INSERT INTO users (id, username, password_hash, is_admin, scram_sha256_salt, scram_sha256_iterations, scram_sha256_stored_key, scram_sha256_server_key, scram_sha1_salt, scram_sha1_iterations, scram_sha1_stored_key, scram_sha1_server_key) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING *",
    )
    .bind(user_id)
    .bind(username)
    .bind(&creds.hash)
    .bind(admin)
    .bind(&creds.scram_salt)
    .bind(creds.scram_iterations as i32)
    .bind(&creds.scram_stored_key)
    .bind(&creds.scram_server_key)
    .bind(&creds.scram_sha1_salt)
    .bind(creds.scram_sha1_stored_key.as_ref().map(|_| creds.scram_iterations as i32))
    .bind(&creds.scram_sha1_stored_key)
    .bind(&creds.scram_sha1_server_key)
    .fetch_one(pool)
    .await
    .context("could not create user")?;
    Ok(user_from_row(&row))
}

/// The empty-database bootstrap administrator capability. `false` means the
/// users table was not empty and nothing was written.
async fn create_bootstrap_admin_row(
    pool: &PgPool,
    user_id: Uuid,
    username: &str,
    creds: &auth::PasswordCredentials,
) -> Result<bool> {
    sqlx::query_scalar(
        "SELECT northstar_user_create_bootstrap_admin(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(user_id)
    .bind(username)
    .bind(&creds.hash)
    .bind(&creds.scram_salt)
    .bind(i32::try_from(creds.scram_iterations)?)
    .bind(&creds.scram_stored_key)
    .bind(&creds.scram_server_key)
    .bind(&creds.scram_sha1_salt)
    .bind(
        creds
            .scram_sha1_stored_key
            .as_ref()
            .map(|_| i32::try_from(creds.scram_iterations))
            .transpose()?,
    )
    .bind(&creds.scram_sha1_stored_key)
    .bind(&creds.scram_sha1_server_key)
    .fetch_one(pool)
    .await
    .context("bootstrap administrator capability failed")
}

/// An account ready to be stored: its id, drawn from the caller's
/// [`auth::LifecycleEntropy`] (C9-17), the canonical username and the
/// derived password credentials.
pub struct PreparedRegistration {
    pub account_id: Uuid,
    pub username: String,
    pub credentials: auth::PasswordCredentials,
}

pub async fn prepare_registration(
    entropy: &auth::LifecycleEntropy,
    username: &str,
    password: &str,
    scram_iterations: u32,
    scram_sha1_enabled: bool,
) -> std::result::Result<PreparedRegistration, RegistrationError> {
    let username =
        auth::normalize_username(username).map_err(RegistrationError::InvalidUsername)?;
    let account_id = entropy.account_id();
    let password = Zeroizing::new(password.to_owned());
    let creds = northstar_security::password_work::run(move || {
        auth::hash_password(&password, true, scram_iterations, scram_sha1_enabled)
    })
    .await
    .map_err(|error| {
        if error.is_overloaded() {
            RegistrationError::PasswordWorkOverloaded
        } else {
            RegistrationError::Internal(anyhow::Error::new(error))
        }
    })?;
    Ok(PreparedRegistration {
        account_id,
        username,
        credentials: creds,
    })
}

/// Prepare credentials using CPU capacity reserved before the caller opened
/// its transaction.  XMPP registration uses this variant so invalid PoW is
/// rejected before Argon2 runs while proof consumption and account creation
/// still share one rollback boundary.  Reserving first also caps the number of
/// database connections that can be held during the expensive computation.
pub async fn prepare_registration_with_reservation(
    entropy: &auth::LifecycleEntropy,
    username: &str,
    password: &str,
    scram_iterations: u32,
    scram_sha1_enabled: bool,
    password_work: northstar_security::password_work::PasswordWorkReservation,
) -> std::result::Result<PreparedRegistration, RegistrationError> {
    let username =
        auth::normalize_username(username).map_err(RegistrationError::InvalidUsername)?;
    let account_id = entropy.account_id();
    let password = Zeroizing::new(password.to_owned());
    let creds = password_work
        .run(move || auth::hash_password(&password, true, scram_iterations, scram_sha1_enabled))
        .await
        .map_err(|error| {
            if error.is_overloaded() {
                RegistrationError::PasswordWorkOverloaded
            } else {
                RegistrationError::Internal(anyhow::Error::new(error))
            }
        })?;
    Ok(PreparedRegistration {
        account_id,
        username,
        credentials: creds,
    })
}

/// Register the prepared account (migration 0242). The authentication login
/// grants this exact registration first; whether registration is closed,
/// whether an invitation is required and the hourly limit are the database's
/// own settings, and the invitation is sent as given and hashed there.
pub async fn create_user_with_invitation_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    issuer: &crate::issuance::AuthIssuer,
    prepared: PreparedRegistration,
    invitation_token: Option<&str>,
    request_id: Option<Uuid>,
) -> std::result::Result<User, RegistrationError> {
    if invitation_token.is_some_and(|token| token.trim().len() > 512) {
        return Err(RegistrationError::InvitationRejected);
    }
    let PreparedRegistration {
        account_id: user_id,
        username,
        credentials: creds,
    } = prepared;
    let invitation_token = invitation_token
        .map(str::trim)
        .filter(|token| !token.is_empty());
    let scram_iterations = i32::try_from(creds.scram_iterations)
        .map_err(|error| RegistrationError::Internal(error.into()))?;
    let sha1 = match (
        creds.scram_sha1_salt.as_deref(),
        creds.scram_sha1_stored_key.as_deref(),
        creds.scram_sha1_server_key.as_deref(),
    ) {
        (Some(salt), Some(stored_key), Some(server_key)) => {
            Some((salt, scram_iterations, stored_key, server_key))
        }
        _ => None,
    };
    let digest = crate::issuance::registration_digest(
        &username,
        &creds.hash,
        (
            creds.scram_salt.as_slice(),
            scram_iterations,
            creds.scram_stored_key.as_slice(),
            creds.scram_server_key.as_slice(),
        ),
        sha1,
    );
    // A refused grant is passed on as NULL: the capability still reports a
    // closed registration, the hourly limit or a taken username first.
    let grant = issuer
        .registration_grant_in_tx(tx, user_id, &username, &digest)
        .await
        .map_err(RegistrationError::Internal)?;
    let outcome: String = sqlx::query_scalar(
        "SELECT northstar_user_register(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
    )
    .bind(user_id)
    .bind(&username)
    .bind(&creds.hash)
    .bind(&creds.scram_salt)
    .bind(scram_iterations)
    .bind(&creds.scram_stored_key)
    .bind(&creds.scram_server_key)
    .bind(&creds.scram_sha1_salt)
    .bind(
        creds
            .scram_sha1_stored_key
            .as_ref()
            .map(|_| i32::try_from(creds.scram_iterations))
            .transpose()
            .map_err(|error| RegistrationError::Internal(error.into()))?,
    )
    .bind(&creds.scram_sha1_stored_key)
    .bind(&creds.scram_sha1_server_key)
    .bind(invitation_token)
    .bind(request_id)
    .bind(grant)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| RegistrationError::Internal(error.into()))?;
    match outcome.as_str() {
        "created" => {}
        "closed" => return Err(RegistrationError::Closed),
        "rate_limited" => return Err(RegistrationError::RateLimited),
        "username_taken" => return Err(RegistrationError::UsernameTaken),
        "invitation_rejected" => return Err(RegistrationError::InvitationRejected),
        "capacity_exhausted" => return Err(RegistrationError::CapacityExhausted),
        "grant_rejected" => {
            return Err(RegistrationError::Internal(anyhow::anyhow!(
                "the authentication login did not grant this registration"
            )))
        }
        _ => {
            return Err(RegistrationError::Internal(anyhow::anyhow!(
                "registration capability returned unknown outcome {outcome:?}"
            )))
        }
    }
    let row = sqlx::query("SELECT * FROM users WHERE id=$1")
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| RegistrationError::Internal(error.into()))?;
    let user = user_from_row(&row);
    Ok(user)
}

pub async fn audit_registration_rejection_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    request_id: Uuid,
    reason: &str,
) -> Result<()> {
    anyhow::ensure!(
        matches!(reason, "username_unavailable" | "invitation_rejected"),
        "invalid registration rejection reason"
    );
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_audit_log_append(NULL,'user.register.reject',NULL,$1,$2,NULL)",
    )
    .bind(serde_json::json!({"reason":reason}))
    .bind(request_id)
    .fetch_one(&mut **tx)
    .await
    .and_then(audit_log_appended)?;
    Ok(())
}

pub(super) const REGISTRATIONS_LAST_HOUR: &str =
    "SELECT COUNT(*) FROM public_registration_admissions
      WHERE admitted_at > clock_timestamp() - INTERVAL '1 hour'";

/// How the configured bootstrap administrator was established.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapAdminOutcome {
    /// This call created the administrator in an empty database.
    Created,
    /// The configured administrator already exists, possibly created by a
    /// node that started at the same time.
    Current,
}

pub async fn ensure_bootstrap_admin(pool: &PgPool, config: &Config) -> Result<()> {
    let (Some(username), Some(password)) = (
        config.bootstrap_admin_username.as_deref(),
        config.bootstrap_admin_password.as_deref(),
    ) else {
        return Ok(());
    };
    if ensure_bootstrap_admin_account(
        pool,
        username,
        password,
        config.scram_iterations,
        config.scram_sha1_enabled,
    )
    .await?
        == BootstrapAdminOutcome::Created
    {
        tracing::warn!(%username, "created bootstrap administrator; rotate its password immediately");
    }
    Ok(())
}

/// Create the configured administrator in an empty database, or confirm
/// that it already exists. The capability refuses a non-empty users table;
/// after that refusal the account is read again, so a node that loses a
/// concurrent bootstrap to another node with the same configuration
/// observes the winner instead of failing startup (C9-19). A different
/// account, a non-administrator at the configured address, or any database
/// error still fails.
pub async fn ensure_bootstrap_admin_account(
    pool: &PgPool,
    username: &str,
    password: &str,
    scram_iterations: u32,
    scram_sha1_enabled: bool,
) -> Result<BootstrapAdminOutcome> {
    let username = auth::normalize_username(username)?;
    if configured_admin_exists(pool, &username).await? {
        return Ok(BootstrapAdminOutcome::Current);
    }
    let password = Zeroizing::new(password.to_owned());
    let creds = northstar_security::password_work::run(move || {
        auth::hash_password(&password, true, scram_iterations, scram_sha1_enabled)
    })
    .await
    .map_err(anyhow::Error::from)
    .context("password hashing task failed")?;
    if create_bootstrap_admin_row(pool, Uuid::new_v4(), &username, &creds).await? {
        return Ok(BootstrapAdminOutcome::Created);
    }
    if configured_admin_exists(pool, &username).await? {
        return Ok(BootstrapAdminOutcome::Current);
    }
    anyhow::bail!("bootstrap administrator requires an empty users table")
}

async fn configured_admin_exists(pool: &PgPool, username: &str) -> Result<bool> {
    match find_user(pool, username).await? {
        Some(existing) if existing.is_admin => Ok(true),
        Some(_) => {
            anyhow::bail!("bootstrap administrator username already belongs to a non-admin account")
        }
        None => Ok(false),
    }
}

/// Public registrations admitted in the last hour (C9-11, migration 0169).
/// A deleted account keeps its admission, and accounts created by an
/// administrator or the bootstrap path have none. This is the cheap HTTP
/// pre-check; `northstar_user_register` decides under the registration-hour
/// lock.
pub async fn registrations_last_hour_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<i64> {
    Ok(sqlx::query_scalar(REGISTRATIONS_LAST_HOUR)
        .fetch_one(&mut **tx)
        .await?)
}

/// Whether public registration is closed, read from the authoritative
/// runtime setting inside the caller's transaction (C9-09). Submissions
/// read it before they consume an anti-abuse proof or derive a password, so
/// a node's cached copy of the setting only shapes forms and feature
/// advertisements and can neither refuse a reopened deployment nor admit
/// expensive work into a closed one. A missing setting reads as closed.
/// `northstar_user_register` reads the row again under a share lock, so a
/// closure committed after this read still refuses the account.
pub async fn registration_closed_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<bool> {
    let closed: Option<bool> = sqlx::query_scalar(
        "SELECT enabled FROM admin_runtime_settings WHERE key='registration_closed'",
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(closed.unwrap_or(true))
}

#[cfg(test)]
mod tests;

/// `northstar_audit_log_append` (migration 0224) returns TRUE once the row is written and NULL
/// when PostgreSQL refused the action or details as invalid; the rejection must not commit
/// without its audit row.
fn audit_log_appended(appended: Option<bool>) -> Result<(), sqlx::Error> {
    if appended == Some(true) {
        Ok(())
    } else {
        Err(sqlx::Error::Protocol(
            "PostgreSQL refused an invalid audit log entry".to_owned(),
        ))
    }
}
