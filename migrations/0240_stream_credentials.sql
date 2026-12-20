-- Stream credentials from the northstar_auth login, and the XEP-0133 binding
-- that uses them (ARCH-DB-ROLE, authentication authority slice 2; design in
-- docs/architecture/auth-authority.zh-TW.md, section 7).
--
-- Until now an XEP-0133 command session was created for whatever actor the
-- caller named: the command login checked that the account was an enabled
-- administrator at the given generation, but nothing proved that a live
-- stream of that account asked for it. A stream credential is that proof.
--
-- After resource binding or an XEP-0198 resume the server asks the
-- authentication pool to record the SHA-256 digest of a fresh random
-- credential for the stream's live-session lease. The row is keyed by the
-- lease and records the lease's connection, full JID, account and the
-- account's generation; only the digest is stored and the credential itself
-- stays in the connection's memory. A credential is live only while the
-- lease exists and has not expired, still names the same connection and
-- full JID, and the account is enabled at the recorded generation. It
-- therefore ends when the lease expires or is released (the row cascades),
-- when XEP-0198 moves the lease to another connection, when the stream
-- disconnects (the runtime deletes the connection's row), and when a
-- password change, disable or credential revocation advances or disables the
-- account.
--
-- northstar_admin_command_create_session now takes the credential and
-- records the lease and digest it proved on the command session.
-- northstar_admin_command_lock_claim, through which every runtime XEP-0133
-- capability (and every other capability that takes an administrator claim)
-- locks its claim, refuses a claim whose session's credential is no longer
-- live, so a command started on one stream cannot run after that
-- stream is gone.
--
-- Issuance locks the lease row FOR KEY SHARE before it touches the
-- credential row, the order the cascade from a lease release uses, and is
-- never called while a runtime transaction holds a lock it needs.

CREATE TABLE stream_credentials (
    lease_id UUID PRIMARY KEY
        REFERENCES deployment_session_leases(lease_id) ON DELETE CASCADE,
    connection_id UUID NOT NULL,
    user_id UUID NOT NULL,
    full_jid TEXT NOT NULL CHECK (octet_length(full_jid) BETWEEN 3 AND 3071),
    auth_generation BIGINT NOT NULL CHECK (auth_generation >= 0),
    credential_digest BYTEA NOT NULL UNIQUE
        CHECK (octet_length(credential_digest) = 32),
    issued_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX stream_credentials_connection_idx
    ON stream_credentials(connection_id);
REVOKE ALL ON TABLE stream_credentials FROM PUBLIC;

ALTER TABLE admin_command_sessions
    ADD COLUMN stream_lease_id UUID,
    ADD COLUMN stream_credential_digest BYTEA
        CHECK (stream_credential_digest IS NULL
               OR octet_length(stream_credential_digest) = 32);

-- auth workload: record the digest of a new credential for the live lease
-- of exactly this connection, account and full JID. FALSE refuses.
CREATE FUNCTION northstar_stream_credential_issue(
    requested_connection UUID,
    requested_user UUID,
    requested_full_jid TEXT,
    expected_generation BIGINT,
    requested_digest BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_stream_credential_issue$
DECLARE
    live_lease UUID;
BEGIN
    IF requested_connection IS NULL OR requested_user IS NULL
       OR requested_full_jid IS NULL OR expected_generation IS NULL
       OR requested_digest IS NULL
       OR pg_catalog.octet_length(requested_digest) <> 32 THEN
        RETURN FALSE;
    END IF;
    SELECT lease.lease_id INTO live_lease
      FROM deployment_session_leases AS lease
     WHERE lease.connection_id = requested_connection
       AND lease.user_id = requested_user
       AND lease.full_jid = requested_full_jid
       AND lease.lease_until > pg_catalog.clock_timestamp()
     FOR KEY SHARE;
    IF live_lease IS NULL THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id = requested_user
       AND account.auth_generation = expected_generation
       AND NOT account.is_disabled;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO stream_credentials AS credential
        (lease_id, connection_id, user_id, full_jid, auth_generation,
         credential_digest, issued_at)
    VALUES (live_lease, requested_connection, requested_user, requested_full_jid,
            expected_generation, requested_digest, pg_catalog.clock_timestamp())
    ON CONFLICT (lease_id) DO UPDATE
       SET connection_id = EXCLUDED.connection_id,
           user_id = EXCLUDED.user_id,
           full_jid = EXCLUDED.full_jid,
           auth_generation = EXCLUDED.auth_generation,
           credential_digest = EXCLUDED.credential_digest,
           issued_at = EXCLUDED.issued_at;
    RETURN TRUE;
END;
$northstar_stream_credential_issue$;

-- runtime workload: forget the credential of a stream that disconnected.
-- Deleting proves nothing, so the runtime may do it for any connection.
CREATE FUNCTION northstar_stream_credential_revoke(
    requested_connection UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_stream_credential_revoke$
BEGIN
    IF requested_connection IS NULL THEN
        RETURN FALSE;
    END IF;
    DELETE FROM stream_credentials AS credential
     WHERE credential.connection_id = requested_connection;
    RETURN FOUND;
END;
$northstar_stream_credential_revoke$;

-- Private: the lease a presented credential proves for this account, full
-- JID and generation, share-locked until the transaction ends, or NULL.
CREATE FUNCTION northstar_stream_credential_bind_actor(
    presented_credential TEXT,
    requested_user UUID,
    requested_full_jid TEXT,
    expected_generation BIGINT
) RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_stream_credential_bind_actor$
DECLARE
    proved_lease UUID;
BEGIN
    IF presented_credential IS NULL
       OR presented_credential !~ '^[0-9A-Za-z]{64}$'
       OR requested_user IS NULL OR requested_full_jid IS NULL
       OR expected_generation IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT lease.lease_id INTO proved_lease
      FROM stream_credentials AS credential
      JOIN deployment_session_leases AS lease
        ON lease.lease_id = credential.lease_id
       AND lease.connection_id = credential.connection_id
       AND lease.user_id = credential.user_id
       AND lease.full_jid = credential.full_jid
      JOIN users AS account
        ON account.id = credential.user_id
       AND account.auth_generation = credential.auth_generation
       AND NOT account.is_disabled
     WHERE credential.credential_digest = pg_catalog.sha256(
               pg_catalog.convert_to(presented_credential, 'UTF8'))
       AND credential.user_id = requested_user
       AND credential.full_jid = requested_full_jid
       AND credential.auth_generation = expected_generation
       AND lease.lease_until > pg_catalog.clock_timestamp()
     FOR SHARE OF lease, credential;
    RETURN proved_lease;
END;
$northstar_stream_credential_bind_actor$;

DROP FUNCTION northstar_admin_command_create_session(UUID, TEXT, UUID, TEXT, TEXT, TEXT, BIGINT, TEXT, TEXT);

-- 0048/0108 body; the actor's stream credential must prove a live lease for
-- the owner full JID, and the session records which.
CREATE FUNCTION northstar_admin_command_create_session(
    requested_id UUID, requested_bearer TEXT,
    requested_actor_id UUID, requested_actor_username TEXT,
    requested_owner_full_jid TEXT, requested_server_domain TEXT,
    expected_actor_generation BIGINT, requested_node TEXT, requested_stage TEXT,
    presented_stream_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
AS $northstar_admin_command_create_session$
DECLARE
    active_global BIGINT;
    active_owner BIGINT;
    proved_lease UUID;
BEGIN
    IF requested_id IS NULL OR requested_actor_id IS NULL
       OR requested_bearer IS NULL
       OR octet_length(requested_bearer) NOT BETWEEN 43 AND 256
       OR requested_actor_username IS NULL
       OR octet_length(requested_actor_username) NOT BETWEEN 1 AND 64
       OR requested_owner_full_jid IS NULL
       OR octet_length(requested_owner_full_jid) NOT BETWEEN 3 AND 3071
       OR requested_server_domain IS NULL
       OR octet_length(requested_server_domain) NOT BETWEEN 1 AND 253
       OR requested_stage NOT IN ('form','executing')
       OR NOT northstar_admin_command_node_valid(requested_node)
       OR pg_catalog.split_part(requested_owner_full_jid,'/',1)
          <>requested_actor_username || '@' || requested_server_domain THEN
      RETURN FALSE;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120133);
    DELETE FROM admin_command_sessions WHERE id IN (
      SELECT id FROM admin_command_sessions
       WHERE (completed_at IS NOT NULL
              AND completed_at<pg_catalog.clock_timestamp()-INTERVAL '10 minutes')
          OR expires_at<pg_catalog.clock_timestamp()-INTERVAL '10 minutes'
       ORDER BY COALESCE(completed_at,expires_at),id LIMIT 1000
    );
    PERFORM 1 FROM users
     WHERE id=requested_actor_id AND username=requested_actor_username
       AND auth_generation=expected_actor_generation
       AND is_admin AND NOT is_disabled FOR SHARE;
    IF NOT FOUND THEN RETURN FALSE; END IF;
    proved_lease := northstar_stream_credential_bind_actor(
        presented_stream_credential, requested_actor_id,
        requested_owner_full_jid, expected_actor_generation);
    IF proved_lease IS NULL THEN RETURN FALSE; END IF;
    SELECT pg_catalog.count(*),
           pg_catalog.count(*) FILTER(WHERE owner_id=requested_actor_id)
      INTO active_global,active_owner FROM admin_command_sessions
     WHERE completed_at IS NULL AND expires_at>pg_catalog.clock_timestamp();
    IF active_global>=1000 OR active_owner>=8 THEN RETURN FALSE; END IF;
    INSERT INTO admin_command_sessions(
      id,owner_id,owner_full_jid,owner_auth_generation,node,stage,
      expires_at,bearer_hash,stream_lease_id,stream_credential_digest
    ) VALUES(
      requested_id,requested_actor_id,requested_owner_full_jid,
      expected_actor_generation,requested_node,requested_stage,
      pg_catalog.clock_timestamp()+INTERVAL '10 minutes',
      northstar_admin_command_bearer_hash(
        requested_bearer,requested_actor_id,requested_actor_username,
        expected_actor_generation,requested_owner_full_jid,requested_node),
      proved_lease,
      pg_catalog.sha256(pg_catalog.convert_to(presented_stream_credential,'UTF8'))
    );
    RETURN TRUE;
END;
$northstar_admin_command_create_session$;

-- 0108 body; the claim's session must still be backed by the live stream
-- credential it was created with. Only definers owned by the migrator call
-- it, so it becomes a private definer and enters the canonical manifest.
CREATE OR REPLACE FUNCTION northstar_admin_command_lock_claim(
    requested_claim_token TEXT,
    requested_actor_id UUID,
    requested_actor_username TEXT,
    expected_actor_generation BIGINT,
    requested_node TEXT,
    requested_target_digest BYTEA
) RETURNS UUID
LANGUAGE plpgsql
AS $northstar_admin_command_lock_claim$
DECLARE
    locked_session UUID;
    session_lease UUID;
    session_credential BYTEA;
BEGIN
    IF requested_claim_token IS NULL
       OR octet_length(requested_claim_token) NOT BETWEEN 43 AND 256
       OR octet_length(requested_target_digest)<>32
       OR NOT northstar_admin_command_node_valid(requested_node) THEN
      RETURN NULL;
    END IF;
    SELECT id,stream_lease_id,stream_credential_digest
      INTO locked_session,session_lease,session_credential
      FROM admin_command_sessions
     WHERE claim_hash=northstar_admin_command_claim_hash(
             requested_claim_token,requested_actor_id,requested_actor_username,
             expected_actor_generation,requested_node,requested_target_digest)
       AND owner_id=requested_actor_id
       AND owner_auth_generation=expected_actor_generation
       AND node=requested_node
       AND request_digest=northstar_admin_command_target_hash(requested_target_digest)
       AND stage='executing' AND completed_at IS NULL
       AND expires_at>pg_catalog.clock_timestamp()
       AND claim_expires_at>pg_catalog.clock_timestamp()
     FOR UPDATE;
    IF locked_session IS NULL THEN RETURN NULL; END IF;
    PERFORM 1 FROM users
     WHERE id=requested_actor_id
       AND username=requested_actor_username
       AND auth_generation=expected_actor_generation
       AND is_admin AND NOT is_disabled
     FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    PERFORM 1
      FROM stream_credentials AS credential
      JOIN deployment_session_leases AS lease
        ON lease.lease_id = credential.lease_id
       AND lease.connection_id = credential.connection_id
       AND lease.user_id = credential.user_id
       AND lease.full_jid = credential.full_jid
     WHERE credential.lease_id = session_lease
       AND credential.credential_digest = session_credential
       AND credential.user_id = requested_actor_id
       AND credential.auth_generation = expected_actor_generation
       AND lease.lease_until > pg_catalog.clock_timestamp()
     FOR SHARE OF lease, credential;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN locked_session;
END;
$northstar_admin_command_lock_claim$;

DO $pin_stream_credentials$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'stream credentials require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_stream_credential_issue(uuid,uuid,text,int8,bytea)',
        'northstar_stream_credential_revoke(uuid)',
        'northstar_stream_credential_bind_actor(text,uuid,text,int8)',
        'northstar_admin_command_create_session(uuid,text,uuid,text,text,text,int8,text,text,text)',
        'northstar_admin_command_lock_claim(text,uuid,text,int8,text,bytea)'
    ] LOOP
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s RESET ALL', migration_schema, routine_signature
        );
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp',
            migration_schema, routine_signature, migration_schema
        );
        EXECUTE pg_catalog.format(
            'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC', migration_schema, routine_signature
        );
    END LOOP;
END;
$pin_stream_credentials$;
