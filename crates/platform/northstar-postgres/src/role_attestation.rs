use anyhow::{Context, Result};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::collections::HashSet;
use std::net::IpAddr;

mod catalog;
mod manifests;

use self::catalog::*;
use self::manifests::*;

const CAPABILITY_MANIFEST_SQL: &str =
    include_str!("../../../../deploy/postgres-init/lib/northstar-capability-manifest.sql");
const RUNTIME_RELATION_MANIFEST_SQL: &str = CAPABILITY_MANIFEST_SQL;
const MIGRATION_LEDGER_MANIFEST_SQL: &str =
    include_str!("../../../../deploy/postgres-init/lib/northstar-migration-ledger-manifest.sql");
// PostgreSQL's polymorphic `unnest` overload accepts one array at a time.
// Keep independently typed manifest arrays aligned through ordinality instead
// of relying on a non-existent `unnest(int8[], text[], text[])` signature.
const MIGRATION_LEDGER_ATTESTATION_SQL: &str = r#"WITH version_rows AS (
             SELECT version,ordinality
               FROM pg_catalog.unnest($1::pg_catalog.int8[])
                    WITH ORDINALITY AS value(version,ordinality)
           ), description_rows AS (
             SELECT description,ordinality
               FROM pg_catalog.unnest($2::pg_catalog.text[])
                    WITH ORDINALITY AS value(description,ordinality)
           ), checksum_rows AS (
             SELECT checksum_hex,ordinality
               FROM pg_catalog.unnest($3::pg_catalog.text[])
                    WITH ORDINALITY AS value(checksum_hex,ordinality)
           ), expected AS (
             SELECT version,description,checksum_hex
               FROM version_rows
               JOIN description_rows USING(ordinality)
               JOIN checksum_rows USING(ordinality)
           ), actual AS (
             SELECT version,description,success,
                    pg_catalog.encode(checksum,'hex') AS checksum_hex
               FROM public._sqlx_migrations
           )
           SELECT (SELECT pg_catalog.count(*) FROM version_rows)
                  =(SELECT pg_catalog.count(*) FROM description_rows)
             AND (SELECT pg_catalog.count(*) FROM version_rows)
                  =(SELECT pg_catalog.count(*) FROM checksum_rows)
             AND NOT EXISTS (
                    SELECT 1 FROM actual
                     WHERE NOT success OR version<=0 OR description=''
                        OR pg_catalog.length(checksum_hex)<>96
                  )
             AND (SELECT pg_catalog.count(*) FROM actual)
                  =(SELECT pg_catalog.count(DISTINCT version) FROM actual)
             AND (SELECT pg_catalog.count(*) FROM actual)
                  =(SELECT pg_catalog.count(*) FROM expected)
             AND NOT EXISTS (
               (SELECT version,description,checksum_hex FROM actual WHERE success
                EXCEPT
                SELECT version,description,checksum_hex FROM expected)
               UNION ALL
               (SELECT version,description,checksum_hex FROM expected
                EXCEPT
                SELECT version,description,checksum_hex FROM actual WHERE success)
             )"#;

#[derive(Debug, PartialEq, Eq)]
struct MigrationLedgerManifest {
    versions: Vec<i64>,
    descriptions: Vec<String>,
    checksum_hex: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct RuntimeRelationManifest {
    relation_names: Vec<String>,
    can_select: Vec<bool>,
    can_insert: Vec<bool>,
    can_update: Vec<bool>,
    can_delete: Vec<bool>,
    origins: Vec<String>,
}

/// Pure comparison model used by parser fixtures. Runtime attestation reads
/// the compiled ledger through `attest_migration_ledger` instead.
#[cfg(test)]
fn validate_migration_ledger_source(
    expected: &[(i64, String, String)],
    manifest: &MigrationLedgerManifest,
) -> Result<()> {
    anyhow::ensure!(
        expected.len() == manifest.versions.len()
            && expected.len() == manifest.descriptions.len()
            && expected.len() == manifest.checksum_hex.len(),
        "embedded migration ledger does not contain the complete migration set"
    );
    for (
        (version, description, checksum),
        (actual_version, (actual_description, actual_checksum)),
    ) in expected.iter().zip(
        manifest.versions.iter().zip(
            manifest
                .descriptions
                .iter()
                .zip(manifest.checksum_hex.iter()),
        ),
    ) {
        anyhow::ensure!(
            version == actual_version
                && description == actual_description
                && checksum == actual_checksum,
            "embedded migration ledger entry differs from the migration compiled into this binary"
        );
    }
    Ok(())
}

pub fn security_definer_capability_manifest() -> Result<(Vec<String>, Vec<String>)> {
    parse_security_definer_capability_manifest(CAPABILITY_MANIFEST_SQL)
}

/// The exact signatures of one workload partition of the embedded capability
/// manifest. Startup attestation binds this list instead of keeping its own
/// copy, so a new capability is declared once, in the manifest.
fn security_definer_capability_partition(workload: &str) -> Result<Vec<String>> {
    let (signatures, workloads) = security_definer_capability_manifest()?;
    let expected: Vec<_> = signatures
        .into_iter()
        .zip(workloads)
        .filter_map(|(signature, candidate)| (candidate == workload).then_some(signature))
        .collect();
    anyhow::ensure!(
        !expected.is_empty(),
        "capability manifest has no {workload} partition"
    );
    Ok(expected)
}

/// Production database capabilities are defined only for the `public`
/// application schema. Pin every physical pooled connection instead of
/// trusting a caller-controlled DSN `options=-c search_path=...` value.
pub fn pin_public_application_schema(options: PgPoolOptions) -> PgPoolOptions {
    options.after_connect(|connection, _| {
        Box::pin(async move {
            sqlx::query("SELECT pg_catalog.set_config('search_path','public',FALSE)")
                .execute(&mut *connection)
                .await?;
            Ok(())
        })
    })
}

/// Verify the development database is local before allowing relaxed roles.
/// The caller must first verify a reserved test domain and loopback listeners.
pub async fn attest_development_database_is_loopback(pool: &PgPool) -> Result<()> {
    let server_address: Option<String> =
        sqlx::query_scalar("SELECT pg_catalog.inet_server_addr()::text")
            .fetch_one(pool)
            .await
            .context("could not inspect the development PostgreSQL server address")?;
    if let Some(server_address) = server_address {
        let address = server_address
            .split_once('/')
            .map_or(server_address.as_str(), |(address, _)| address)
            .parse::<IpAddr>()
            .context("PostgreSQL returned an invalid server address")?;
        anyhow::ensure!(
            address.is_loopback(),
            "the unsafe development database-role override is restricted to loopback PostgreSQL"
        );
    }
    Ok(())
}

/// Proves that the long-lived application connection is not an owner or DDL
/// identity.  Object-specific ACLs remain enforced by the reconciled database
/// capability manifest; this check prevents an accidentally-mounted migrator
/// or bootstrap URL from turning those boundaries into advisory conventions.
pub async fn attest_runtime_role(pool: &PgPool) -> Result<()> {
    attest_migration_ledger(pool).await?;
    attest_database_capability_catalog(pool).await?;
    attest_security_definer_capability_acls(pool).await?;
    attest_runtime_relation_capability_manifest(pool).await?;
    let expected = security_definer_capability_partition("runtime")?;
    let accepted: bool = sqlx::query_scalar(
        r#"WITH expected_definer(signature) AS (
             SELECT pg_catalog.unnest($1::pg_catalog.text[])
            ), resolved_definer AS (
              SELECT signature,
                     pg_catalog.to_regprocedure('public.' || signature) AS oid
                FROM expected_definer
            )
           SELECT role.rolname='northstar_runtime'
             AND session_user=current_user
             AND session_user='northstar_runtime'
             AND role.rolcanlogin
             AND NOT role.rolsuper
             AND NOT role.rolinherit
             AND NOT role.rolcreatedb
             AND NOT role.rolcreaterole
             AND NOT role.rolreplication
             AND NOT role.rolbypassrls
             AND role.rolconnlimit=64
             AND current_schema()='public'
             AND current_schemas(FALSE)=ARRAY['public'::pg_catalog.name]
              AND pg_catalog.pg_get_userbyid(database.datdba)='northstar_migrator'
              AND pg_catalog.pg_get_userbyid(namespace.nspowner)='northstar_migrator'
              AND NOT pg_catalog.has_database_privilege(current_user,current_database(),'CREATE')
              AND NOT pg_catalog.has_database_privilege(current_user,current_database(),'TEMP')
              AND NOT pg_catalog.has_schema_privilege(current_user,namespace.oid,'CREATE')
             AND NOT EXISTS (
                 SELECT 1 FROM (VALUES
                   ('northstar_protect_admin_session_cleanup_identity()'),
                   ('northstar_enqueue_admin_generation_cleanup(uuid,uuid,int8,text)'),
                   ('northstar_enqueue_admin_exact_session_cleanup(uuid,uuid,int8,text,uuid)'),
                   ('northstar_upload_require_capacity_lock()'),
                   ('guard_upload_capacity_nowait()'),
                   ('northstar_sm_lock_suspended(uuid)'),
                   ('northstar_sm_advance_suspended(uuid,int8,int8)'),
                   ('northstar_sm_expire_before_generation(uuid,int8)')
                 ) private_helper(signature)
                 CROSS JOIN LATERAL (
                   SELECT pg_catalog.to_regprocedure(
                     pg_catalog.format('%I.%s',namespace.nspname,private_helper.signature)
                   ) AS oid
                 ) routine
                 WHERE routine.oid IS NULL
                    OR pg_catalog.has_function_privilege(
                         current_user,routine.oid,'EXECUTE')
             )
             AND NOT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_class sequence
                 WHERE sequence.relnamespace=namespace.oid
                   AND CASE WHEN sequence.relkind='S' THEN
                         pg_catalog.has_sequence_privilege(
                           current_user,sequence.oid,'UPDATE')
                       ELSE FALSE END
             )
             AND NOT EXISTS (
                 SELECT 1 FROM resolved_definer allowed
                 LEFT JOIN pg_catalog.pg_proc routine ON routine.oid=allowed.oid
                 WHERE allowed.oid IS NULL
                    OR routine.prokind<>'f'
                    OR NOT routine.prosecdef
                    OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
                    OR routine.proconfig IS DISTINCT FROM
                         ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
                    OR NOT pg_catalog.has_function_privilege(
                         current_user,routine.oid,'EXECUTE')
             )
             AND NOT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_proc routine
                 WHERE routine.pronamespace=namespace.oid
                   AND routine.prosecdef
                   AND pg_catalog.has_function_privilege(current_user,routine.oid,'EXECUTE')
                   AND NOT EXISTS (
                     SELECT 1 FROM resolved_definer allowed WHERE allowed.oid=routine.oid
                   )
             )
             AND NOT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_auth_members membership
                  WHERE membership.member=role.oid OR membership.roleid=role.oid
             )
          FROM pg_catalog.pg_roles role
          JOIN pg_catalog.pg_database database ON database.datname=current_database()
          JOIN pg_catalog.pg_namespace namespace ON namespace.nspname='public'
          WHERE role.rolname=current_user"#,
    )
    .bind(&expected)
    .fetch_one(pool)
    .await
    .context("could not inspect runtime PostgreSQL role")?;
    anyhow::ensure!(
        accepted,
        "PostgreSQL runtime role attestation failed: mount the bounded northstar_runtime URL; owner, superuser, CREATE, TEMP, role-membership and unbounded-login identities are refused"
    );
    Ok(())
}

/// The upload pool can execute only the owner-held upload capabilities. It
/// has no direct table access, including to its own storage metadata.
pub async fn attest_storage_role(pool: &PgPool) -> Result<()> {
    attest_database_capability_catalog(pool).await?;
    attest_security_definer_capability_acls(pool).await?;
    let expected = security_definer_capability_partition("storage")?;
    anyhow::ensure!(
        expected.len() == 37
            && expected
                .iter()
                .all(|signature| signature.starts_with("northstar_upload_")),
        "storage capability manifest must contain only the exact upload function set"
    );
    let accepted: bool = sqlx::query_scalar(
        r#"WITH expected(signature) AS (
             SELECT pg_catalog.unnest($1::pg_catalog.text[])
           ), resolved AS (
             SELECT signature,
                    pg_catalog.to_regprocedure('public.' || signature) AS oid
               FROM expected
           )
           SELECT role.rolname='northstar_storage'
             AND session_user=current_user
             AND session_user='northstar_storage'
             AND role.rolcanlogin
             AND NOT role.rolsuper
             AND NOT role.rolinherit
             AND NOT role.rolcreatedb
             AND NOT role.rolcreaterole
             AND NOT role.rolreplication
             AND NOT role.rolbypassrls
             AND role.rolconnlimit=16
             AND current_schema()='public'
             AND current_schemas(FALSE)=ARRAY['public'::pg_catalog.name]
             AND pg_catalog.pg_get_userbyid(database.datdba)='northstar_migrator'
             AND pg_catalog.pg_get_userbyid(namespace.nspowner)='northstar_migrator'
             AND NOT pg_catalog.has_database_privilege(current_user,current_database(),'CREATE')
             AND NOT pg_catalog.has_database_privilege(current_user,current_database(),'TEMP')
             AND NOT pg_catalog.has_schema_privilege(current_user,namespace.oid,'CREATE')
             AND NOT EXISTS (
                 SELECT 1 FROM resolved allowed
                 LEFT JOIN pg_catalog.pg_proc routine ON routine.oid=allowed.oid
                 WHERE allowed.oid IS NULL
                    OR routine.prokind<>'f'
                    OR NOT routine.prosecdef
                    OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
                    OR routine.proconfig IS DISTINCT FROM
                         ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
                    OR NOT pg_catalog.has_function_privilege(
                         current_user,routine.oid,'EXECUTE')
             )
             AND NOT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_proc routine
                 WHERE routine.pronamespace=namespace.oid
                   AND pg_catalog.has_function_privilege(current_user,routine.oid,'EXECUTE')
                   AND NOT EXISTS (
                     SELECT 1 FROM resolved allowed WHERE allowed.oid=routine.oid
                   )
             )
             AND NOT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_auth_members membership
                  WHERE membership.member=role.oid OR membership.roleid=role.oid
             )
          FROM pg_catalog.pg_roles role
          JOIN pg_catalog.pg_database database ON database.datname=current_database()
          JOIN pg_catalog.pg_namespace namespace ON namespace.nspname='public'
          WHERE role.rolname=current_user"#,
    )
    .bind(&expected)
    .fetch_one(pool)
    .await
    .context("could not inspect upload storage PostgreSQL role")?;
    anyhow::ensure!(
        accepted,
        "PostgreSQL storage role attestation failed: mount the bounded northstar_storage URL with only upload capabilities"
    );
    Ok(())
}

/// Proves that the isolated command login has no relation access and can
/// execute only the eight XEP-0133 session commands and nine REST command
/// capabilities. Neither workload can mint administrative authority through
/// arbitrary table access.
pub async fn attest_admin_command_role(pool: &PgPool) -> Result<()> {
    attest_database_capability_catalog(pool).await?;
    attest_security_definer_capability_acls(pool).await?;
    let expected = security_definer_capability_partition("command")?;
    anyhow::ensure!(
        expected.len() == 17,
        "command capability manifest must contain only the exact command function set"
    );
    let accepted = capability_only_role_accepted(pool, &expected, "northstar_commands", 8)
        .await
        .context("could not inspect XEP-0133 command PostgreSQL role")?;
    anyhow::ensure!(
        accepted,
        "PostgreSQL command role attestation failed: mount the no-table-access northstar_commands URL with the exact administrator capability set"
    );
    Ok(())
}

/// Proves that the isolated authentication login (migration 0239) has no
/// relation access and can execute only the `auth` partition: issuing the
/// one-time grants the runtime consumes to store API sessions, FAST tokens
/// and SCRAM upgrades, and the stream password change. The runtime login
/// cannot execute any of them.
pub async fn attest_auth_role(pool: &PgPool) -> Result<()> {
    attest_database_capability_catalog(pool).await?;
    attest_security_definer_capability_acls(pool).await?;
    let expected = security_definer_capability_partition("auth")?;
    let accepted = capability_only_role_accepted(pool, &expected, "northstar_auth", 16)
        .await
        .context("could not inspect the authentication PostgreSQL role")?;
    anyhow::ensure!(
        accepted,
        "PostgreSQL authentication role attestation failed: mount the no-table-access northstar_auth URL with the exact auth capability set"
    );
    Ok(())
}

/// Whether the session login is `role`, a non-inheriting, non-privileged
/// login with `connection_limit`, has no relation access in `public`, and
/// executes exactly the `expected` migrator-owned, pinned definers.
async fn capability_only_role_accepted(
    pool: &PgPool,
    expected: &[String],
    role: &str,
    connection_limit: i32,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        r#"WITH expected(signature) AS (
             SELECT pg_catalog.unnest($1::pg_catalog.text[])
           ), resolved AS (
             SELECT signature,
                    pg_catalog.to_regprocedure('public.' || signature) AS oid
               FROM expected
           )
           SELECT role.rolname=$2
             AND session_user=current_user
             AND session_user=$2
             AND role.rolcanlogin
             AND NOT role.rolsuper
             AND NOT role.rolinherit
             AND NOT role.rolcreatedb
             AND NOT role.rolcreaterole
             AND NOT role.rolreplication
             AND NOT role.rolbypassrls
             AND role.rolconnlimit=$3
             AND current_schema()='public'
             AND current_schemas(FALSE)=ARRAY['public'::pg_catalog.name]
             AND pg_catalog.pg_get_userbyid(database.datdba)='northstar_migrator'
             AND pg_catalog.pg_get_userbyid(namespace.nspowner)='northstar_migrator'
             AND NOT pg_catalog.has_database_privilege(current_user,current_database(),'CREATE')
             AND NOT pg_catalog.has_database_privilege(current_user,current_database(),'TEMP')
             AND NOT pg_catalog.has_schema_privilege(current_user,namespace.oid,'CREATE')
             AND NOT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_class relation
                  WHERE relation.relnamespace=namespace.oid
                    AND relation.relkind IN ('r','p','v','m','f','S')
                    AND (pg_catalog.has_table_privilege(current_user,relation.oid,'SELECT')
                      OR pg_catalog.has_table_privilege(current_user,relation.oid,'INSERT')
                      OR pg_catalog.has_table_privilege(current_user,relation.oid,'UPDATE')
                      OR pg_catalog.has_table_privilege(current_user,relation.oid,'DELETE')
                      OR pg_catalog.has_table_privilege(current_user,relation.oid,'TRUNCATE')
                      OR pg_catalog.has_table_privilege(current_user,relation.oid,'REFERENCES')
                      OR pg_catalog.has_table_privilege(current_user,relation.oid,'TRIGGER')
                      OR pg_catalog.has_any_column_privilege(current_user,relation.oid,'SELECT')
                      OR pg_catalog.has_any_column_privilege(current_user,relation.oid,'INSERT')
                      OR pg_catalog.has_any_column_privilege(current_user,relation.oid,'UPDATE')
                      OR pg_catalog.has_any_column_privilege(current_user,relation.oid,'REFERENCES'))
             )
             AND NOT EXISTS (
                 SELECT 1 FROM resolved allowed
                 LEFT JOIN pg_catalog.pg_proc routine ON routine.oid=allowed.oid
                 WHERE allowed.oid IS NULL
                    OR routine.prokind<>'f'
                    OR NOT routine.prosecdef
                    OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
                    OR routine.proconfig IS DISTINCT FROM
                         ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
                    OR NOT pg_catalog.has_function_privilege(
                         current_user,routine.oid,'EXECUTE')
             )
             AND NOT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_proc routine
                 WHERE routine.pronamespace=namespace.oid
                   AND routine.prosecdef
                   AND pg_catalog.has_function_privilege(current_user,routine.oid,'EXECUTE')
                   AND NOT EXISTS (
                     SELECT 1 FROM resolved allowed WHERE allowed.oid=routine.oid
                   )
             )
             AND NOT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_auth_members membership
                  WHERE membership.member=role.oid OR membership.roleid=role.oid
             )
          FROM pg_catalog.pg_roles role
          JOIN pg_catalog.pg_database database ON database.datname=current_database()
          JOIN pg_catalog.pg_namespace namespace ON namespace.nspname='public'
         WHERE role.rolname=current_user"#,
    )
    .bind(expected)
    .bind(role)
    .bind(connection_limit)
    .fetch_one(pool)
    .await?)
}

/// The one-shot migrator owns the database/application schema but must not be
/// a superuser or inherit any other capability-bearing role.
pub async fn attest_migrator_role(pool: &PgPool) -> Result<()> {
    let accepted: bool = sqlx::query_scalar(
        "SELECT role.rolname='northstar_migrator'
             AND session_user=current_user
             AND session_user='northstar_migrator'
             AND role.rolcanlogin
             AND NOT role.rolsuper
             AND NOT role.rolinherit
             AND NOT role.rolcreatedb
             AND NOT role.rolcreaterole
             AND NOT role.rolreplication
             AND NOT role.rolbypassrls
             AND role.rolconnlimit=4
             AND role.rolvaliduntil IS NOT DISTINCT FROM
                  'infinity'::pg_catalog.timestamptz
             AND role.rolconfig IS NULL
             AND current_schema()='public'
             AND current_schemas(FALSE)=ARRAY['public'::pg_catalog.name]
             AND pg_catalog.pg_get_userbyid(database.datdba)='northstar_migrator'
             AND pg_catalog.pg_get_userbyid(namespace.nspowner)='northstar_migrator'
             AND pg_catalog.has_schema_privilege(current_user,namespace.oid,'CREATE')
             AND NOT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_auth_members membership
                  WHERE membership.member=role.oid OR membership.roleid=role.oid
             )
          FROM pg_catalog.pg_roles role
          JOIN pg_catalog.pg_database database ON database.datname=current_database()
          JOIN pg_catalog.pg_namespace namespace ON namespace.nspname='public'
         WHERE role.rolname=current_user",
    )
    .fetch_one(pool)
    .await
    .context("could not inspect migrator PostgreSQL role")?;
    anyhow::ensure!(
        accepted,
        "PostgreSQL migrator role attestation failed: migrations require the bounded, non-superuser northstar_migrator owner"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
