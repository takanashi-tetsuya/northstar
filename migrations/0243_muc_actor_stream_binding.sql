-- Bind C2S MUC actors to stream credentials (ARCH-DB-ROLE, C2S actor slice 1;
-- design in docs/architecture/auth-authority.zh-TW.md, chapter 11).
--
-- Until now the MUC mutators (affiliations, configuration, subject, roles,
-- destruction) took no actor at all: the runtime decided in Rust who may
-- change a room and the database applied whatever it was told. Only the
-- operation journal named an actor, and nothing checked it.
--
-- This migration adds:
--
-- * deployment_xmpp_domain, the hosted XMPP domain, written by the migrator
--   at every start. The runtime cannot change it, so it can no longer call a
--   hosted address "remote" to skip a proof.
-- * northstar_stream_credential_actor, a private helper returning the lease,
--   account and full JID that a presented stream credential (0240) proves.
-- * muc_transaction_authorities, rows that live only inside the transaction
--   that wrote them (a deferred constraint trigger deletes each at commit).
--   northstar_muc_actor_authorize records the stream actor proven by a
--   credential, or a remote actor of a non-hosted domain (still trusted
--   until S2S proofs exist); the lock helpers that already check a lifecycle
--   predicate in the database record a system authority (expired initial
--   configuration, empty temporary room); an administrator's locked destroy
--   intent records an administrator authority.
-- * the MUC mutators now refuse unless this transaction holds an authority
--   that satisfies the XEP-0045 minimum for the change, read from the
--   durable affiliation and live occupancy of the recorded actor. A local
--   join needs the joining stream's proof; a local room creator likewise.
--
-- The lease and credential rows of 0240's binding helper and claim lock are
-- now locked FOR KEY SHARE: a lease renewal no longer waits, while a release,
-- an XEP-0198 transfer (connection_id is a unique key), a revocation and a
-- reissue (credential_digest is unique) still do.

CREATE TABLE deployment_xmpp_domain (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    domain TEXT NOT NULL CHECK (octet_length(domain) BETWEEN 1 AND 1023),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE deployment_xmpp_domain FROM PUBLIC;

CREATE TABLE muc_transaction_authorities (
    transaction_id XID8 NOT NULL,
    room_id UUID NOT NULL,
    source TEXT NOT NULL
        CHECK (source IN ('stream', 'remote', 'system', 'admin_intent')),
    actor_user_id UUID,
    actor_bare_jid TEXT,
    actor_full_jid TEXT,
    actor_connection UUID,
    -- The actor's affiliation when this transaction first checked it, under
    -- the room lock and before any change of its own; NULL until then.
    actor_affiliation TEXT
        CHECK (actor_affiliation IN ('owner', 'admin', 'member', 'outcast', 'none')),
    PRIMARY KEY (transaction_id, room_id, source),
    CHECK ((source = 'stream') = (actor_user_id IS NOT NULL AND actor_connection IS NOT NULL)),
    CHECK ((source IN ('stream', 'remote'))
           = (actor_bare_jid IS NOT NULL AND actor_full_jid IS NOT NULL))
);
REVOKE ALL ON TABLE muc_transaction_authorities FROM PUBLIC;

-- Private: forget an authority when its transaction commits.
CREATE FUNCTION northstar_muc_transaction_authority_forget()
RETURNS TRIGGER
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_transaction_authority_forget$
BEGIN
    DELETE FROM muc_transaction_authorities authority
     WHERE authority.transaction_id = NEW.transaction_id
       AND authority.room_id = NEW.room_id
       AND authority.source = NEW.source;
    RETURN NULL;
END;
$northstar_muc_transaction_authority_forget$;

CREATE CONSTRAINT TRIGGER muc_transaction_authorities_forget
    AFTER INSERT ON muc_transaction_authorities
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION northstar_muc_transaction_authority_forget();

-- Private: the hosted XMPP domain, or NULL before the migrator recorded it.
CREATE FUNCTION northstar_hosted_domain()
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER
AS $northstar_hosted_domain$
    SELECT hosted.domain FROM deployment_xmpp_domain hosted WHERE hosted.singleton;
$northstar_hosted_domain$;

-- Private: whether a JID's domain is the hosted domain; NULL when unknown.
CREATE FUNCTION northstar_jid_is_hosted(
    requested_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql STABLE SECURITY DEFINER
AS $northstar_jid_is_hosted$
DECLARE
    bare TEXT;
    hosted TEXT;
BEGIN
    IF requested_jid IS NULL OR requested_jid = '' THEN
        RETURN NULL;
    END IF;
    hosted := northstar_hosted_domain();
    IF hosted IS NULL THEN
        RETURN NULL;
    END IF;
    bare := pg_catalog.split_part(requested_jid, '/', 1);
    IF pg_catalog.strpos(bare, '@') > 0 THEN
        bare := pg_catalog.split_part(bare, '@', 2);
    END IF;
    RETURN bare = hosted;
END;
$northstar_jid_is_hosted$;

-- Private: what a presented stream credential proves. The lease, credential
-- and account rows are locked FOR KEY SHARE until the transaction ends, so a
-- release, transfer, revocation, reissue or account deletion waits; a lease
-- renewal, password change or disable does not, and a transaction that
-- checked first is ordered before it.
CREATE FUNCTION northstar_stream_credential_actor(
    presented_credential TEXT
) RETURNS TABLE(lease_id UUID, user_id UUID, full_jid TEXT, connection_id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_stream_credential_actor$
BEGIN
    IF presented_credential IS NULL
       OR presented_credential !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT lease.lease_id, credential.user_id, credential.full_jid,
           credential.connection_id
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
       AND lease.lease_until > pg_catalog.clock_timestamp()
     FOR KEY SHARE OF lease, credential, account;
END;
$northstar_stream_credential_actor$;

-- Private: record an authority for this transaction. TRUE when the stored
-- row names the same actor (a second, different actor of the same source is
-- refused).
CREATE FUNCTION northstar_muc_authority_record(
    requested_room UUID,
    requested_source TEXT,
    requested_user UUID,
    requested_bare_jid TEXT,
    requested_full_jid TEXT,
    requested_connection UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_authority_record$
BEGIN
    IF requested_room IS NULL OR requested_source IS NULL THEN
        RETURN FALSE;
    END IF;
    INSERT INTO muc_transaction_authorities(
        transaction_id, room_id, source, actor_user_id, actor_bare_jid,
        actor_full_jid, actor_connection)
    VALUES (pg_catalog.pg_current_xact_id(), requested_room, requested_source,
            requested_user, requested_bare_jid, requested_full_jid,
            requested_connection)
    ON CONFLICT (transaction_id, room_id, source) DO NOTHING;
    RETURN EXISTS (
        SELECT 1 FROM muc_transaction_authorities authority
         WHERE authority.transaction_id = pg_catalog.pg_current_xact_id()
           AND authority.room_id = requested_room
           AND authority.source = requested_source
           AND authority.actor_user_id IS NOT DISTINCT FROM requested_user
           AND authority.actor_bare_jid IS NOT DISTINCT FROM requested_bare_jid
           AND authority.actor_full_jid IS NOT DISTINCT FROM requested_full_jid
           AND authority.actor_connection IS NOT DISTINCT FROM requested_connection);
END;
$northstar_muc_authority_record$;

-- runtime: authorize the actor of this transaction's MUC change. A hosted
-- actor must present its own stream's credential and the actor full JID must
-- be the one the credential proves; a remote actor must not present one and
-- stays trusted by the caller until S2S proofs exist (design 11.5).
CREATE FUNCTION northstar_muc_actor_authorize(
    requested_room UUID,
    requested_actor_full_jid TEXT,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_actor_authorize$
DECLARE
    hosted BOOLEAN;
    proved_user UUID;
    proved_full_jid TEXT;
    proved_connection UUID;
BEGIN
    IF requested_room IS NULL OR requested_actor_full_jid IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_actor_full_jid) NOT BETWEEN 3 AND 3071, TRUE)
       OR pg_catalog.strpos(requested_actor_full_jid, '/') = 0 THEN
        RETURN FALSE;
    END IF;
    hosted := northstar_jid_is_hosted(requested_actor_full_jid);
    IF hosted IS NULL THEN
        RETURN FALSE;
    END IF;
    IF NOT hosted THEN
        IF presented_credential IS NOT NULL THEN
            RETURN FALSE;
        END IF;
        RETURN northstar_muc_authority_record(
            requested_room, 'remote', NULL,
            pg_catalog.split_part(requested_actor_full_jid, '/', 1),
            requested_actor_full_jid, NULL);
    END IF;
    SELECT proof.user_id, proof.full_jid, proof.connection_id
      INTO proved_user, proved_full_jid, proved_connection
      FROM northstar_stream_credential_actor(presented_credential) AS proof;
    IF proved_user IS NULL OR proved_full_jid <> requested_actor_full_jid THEN
        RETURN FALSE;
    END IF;
    RETURN northstar_muc_authority_record(
        requested_room, 'stream', proved_user,
        pg_catalog.split_part(proved_full_jid, '/', 1), proved_full_jid,
        proved_connection);
END;
$northstar_muc_actor_authorize$;

-- Private: whether this transaction's authority allows the change. The
-- actor's durable affiliation is read at the transaction's first check, when
-- the runtime already holds the room and affiliation locks and before any
-- change of its own, and kept for the rest of the request (XEP-0045 judges a
-- request by the privileges it started with); the occupancy role is read
-- live. These are XEP-0045 minimums; the runtime still applies the complete
-- rules. A mutator that is refused raises 42501, so a refused item never
-- leaves the rest of its request committed.
CREATE FUNCTION northstar_muc_authority_require(
    requested_room UUID,
    requested_action TEXT,
    requested_target_user UUID,
    requested_target_jid TEXT,
    requested_new_affiliation TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_authority_require$
DECLARE
    authority muc_transaction_authorities;
    held_affiliation TEXT;
    actor_role TEXT;
    target_affiliation TEXT;
    is_self BOOLEAN;
    allowed BOOLEAN;
    room_allows_registration BOOLEAN;
    room_allows_invites BOOLEAN;
    room_allows_subject BOOLEAN;
BEGIN
    IF requested_room IS NULL OR requested_action IS NULL
       OR requested_action NOT IN ('owner', 'configuration_owner', 'destroy', 'subject',
                                   'affiliation', 'nick', 'register', 'invite', 'role',
                                   'moderate') THEN
        RETURN FALSE;
    END IF;
    IF requested_action = 'destroy' AND EXISTS (
        SELECT 1 FROM muc_transaction_authorities recorded
         WHERE recorded.transaction_id = pg_catalog.pg_current_xact_id()
           AND recorded.room_id = requested_room
           AND recorded.source IN ('system', 'admin_intent')) THEN
        RETURN TRUE;
    END IF;
    SELECT room.allow_registration, room.allow_invites, room.allow_subject_change
      INTO room_allows_registration, room_allows_invites, room_allows_subject
      FROM muc_rooms room WHERE room.id = requested_room;
    IF requested_target_user IS NOT NULL THEN
        SELECT local.affiliation INTO target_affiliation FROM muc_affiliations local
         WHERE local.room_id = requested_room AND local.user_id = requested_target_user;
    ELSIF requested_target_jid IS NOT NULL THEN
        SELECT external.affiliation INTO target_affiliation
          FROM muc_external_affiliations external
         WHERE external.room_id = requested_room AND external.jid = requested_target_jid;
    END IF;
    target_affiliation := COALESCE(target_affiliation, 'none');
    FOR authority IN
        SELECT * FROM muc_transaction_authorities recorded
         WHERE recorded.transaction_id = pg_catalog.pg_current_xact_id()
           AND recorded.room_id = requested_room
           AND recorded.source IN ('stream', 'remote')
    LOOP
        IF authority.source = 'stream' THEN
            SELECT local.affiliation INTO held_affiliation FROM muc_affiliations local
             WHERE local.room_id = requested_room AND local.user_id = authority.actor_user_id;
        ELSE
            SELECT external.affiliation INTO held_affiliation
              FROM muc_external_affiliations external
             WHERE external.room_id = requested_room
               AND external.jid = authority.actor_bare_jid;
        END IF;
        held_affiliation := COALESCE(held_affiliation, 'none');
        -- XEP-0045 judges one request by the actor's privileges when it
        -- starts: an owner who demotes itself in a batch may still finish it.
        IF authority.actor_affiliation IS NULL THEN
            UPDATE muc_transaction_authorities recorded
               SET actor_affiliation = held_affiliation
             WHERE recorded.transaction_id = authority.transaction_id
               AND recorded.room_id = authority.room_id
               AND recorded.source = authority.source;
        ELSE
            held_affiliation := authority.actor_affiliation;
        END IF;
        SELECT CASE WHEN pg_catalog.bool_or(occupancy.role = 'moderator') THEN 'moderator'
                    WHEN pg_catalog.bool_or(occupancy.role = 'participant') THEN 'participant'
                    WHEN pg_catalog.bool_or(occupancy.role = 'visitor') THEN 'visitor'
                    ELSE 'none' END
          INTO actor_role
          FROM cluster_muc_occupancies occupancy
         WHERE occupancy.room_id = requested_room
           AND occupancy.full_jid = authority.actor_full_jid
           AND occupancy.state = 'active'
           AND occupancy.lease_until > pg_catalog.clock_timestamp()
           AND (CASE WHEN authority.source = 'stream'
                     THEN occupancy.identity_kind = 'local'
                          AND occupancy.local_user_id = authority.actor_user_id
                     ELSE occupancy.identity_kind = 'federated'
                          AND occupancy.bare_jid = authority.actor_bare_jid END);
        actor_role := COALESCE(actor_role, 'none');
        is_self := CASE WHEN authority.source = 'stream'
                        THEN requested_target_user IS NOT NULL
                             AND requested_target_user = authority.actor_user_id
                        ELSE requested_target_user IS NULL
                             AND requested_target_jid = authority.actor_bare_jid END;
        allowed := CASE requested_action
            WHEN 'owner' THEN held_affiliation = 'owner'
            WHEN 'destroy' THEN held_affiliation = 'owner'
            WHEN 'configuration_owner' THEN authority.actor_full_jid = requested_target_jid
            WHEN 'subject' THEN actor_role = 'moderator'
                OR held_affiliation IN ('owner', 'admin')
                OR (COALESCE(room_allows_subject, FALSE) AND actor_role = 'participant')
            WHEN 'affiliation' THEN held_affiliation = 'owner'
                OR (held_affiliation = 'admin'
                    AND target_affiliation NOT IN ('owner', 'admin')
                    AND COALESCE(requested_new_affiliation, 'none') NOT IN ('owner', 'admin'))
                OR (is_self AND requested_new_affiliation = 'member'
                    AND target_affiliation IN ('none', 'member')
                    AND COALESCE(room_allows_registration, FALSE))
                OR (is_self AND COALESCE(requested_new_affiliation, 'none') = 'none'
                    AND target_affiliation = 'member')
            WHEN 'nick' THEN is_self OR held_affiliation IN ('owner', 'admin')
            WHEN 'register' THEN held_affiliation IN ('owner', 'admin')
                OR (is_self AND (COALESCE(room_allows_registration, FALSE)
                                 OR target_affiliation IN ('member', 'admin', 'owner')))
            WHEN 'invite' THEN held_affiliation IN ('owner', 'admin')
                OR (COALESCE(room_allows_invites, FALSE) AND held_affiliation <> 'outcast'
                    AND (actor_role IN ('moderator', 'participant')
                         OR held_affiliation = 'member'))
            WHEN 'role' THEN actor_role = 'moderator' OR held_affiliation IN ('owner', 'admin')
            WHEN 'moderate' THEN actor_role = 'moderator'
                OR held_affiliation IN ('owner', 'admin')
            ELSE FALSE
        END;
        IF allowed THEN
            RETURN TRUE;
        END IF;
    END LOOP;
    RETURN FALSE;
END;
$northstar_muc_authority_require$;

-- Private: whether the operation journal's claimed source and actor match
-- this transaction's authority.
CREATE FUNCTION northstar_muc_authority_recorded(
    requested_room UUID,
    requested_source TEXT,
    requested_actor_bare_jid TEXT,
    requested_actor_full_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_authority_recorded$
BEGIN
    IF requested_room IS NULL OR requested_source IS NULL THEN
        RETURN FALSE;
    END IF;
    IF requested_source IN ('system', 'admin_control') THEN
        RETURN EXISTS (
            SELECT 1 FROM muc_transaction_authorities authority
             WHERE authority.transaction_id = pg_catalog.pg_current_xact_id()
               AND authority.room_id = requested_room
               AND authority.source IN ('system', 'admin_intent'));
    END IF;
    IF requested_source NOT IN ('local_database', 'federated_verified')
       OR (requested_actor_full_jid IS NULL AND requested_actor_bare_jid IS NULL) THEN
        RETURN FALSE;
    END IF;
    RETURN EXISTS (
        SELECT 1 FROM muc_transaction_authorities authority
         WHERE authority.transaction_id = pg_catalog.pg_current_xact_id()
           AND authority.room_id = requested_room
           AND authority.source = CASE requested_source
                                    WHEN 'local_database' THEN 'stream'
                                    ELSE 'remote' END
           AND (requested_actor_full_jid IS NULL
                OR authority.actor_full_jid = requested_actor_full_jid)
           AND (requested_actor_bare_jid IS NULL
                OR authority.actor_bare_jid = requested_actor_bare_jid));
END;
$northstar_muc_authority_recorded$;

-- 0240 body; the lease and credential rows are locked FOR KEY SHARE so a
-- lease renewal no longer waits (design 11.6).
CREATE OR REPLACE FUNCTION northstar_stream_credential_bind_actor(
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
     FOR KEY SHARE OF lease, credential;
    RETURN proved_lease;
END;
$northstar_stream_credential_bind_actor$;

-- 0240 body with the same FOR KEY SHARE change.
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
     FOR KEY SHARE OF lease, credential;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN locked_session;
END;
$northstar_admin_command_lock_claim$;

-- 0202 body; only an owner proven in this transaction may configure.
CREATE OR REPLACE FUNCTION northstar_muc_room_configure(
    requested_room UUID,
    requested_title TEXT,
    requested_persistent BOOLEAN,
    requested_members_only BOOLEAN,
    requested_public BOOLEAN,
    requested_moderated BOOLEAN,
    requested_non_anonymous BOOLEAN,
    requested_max_occupants INTEGER,
    requested_password_hash TEXT,
    requested_description TEXT,
    requested_allow_subject_change BOOLEAN,
    requested_allow_invites BOOLEAN,
    requested_allow_private_messages BOOLEAN,
    requested_logging_enabled BOOLEAN,
    requested_allow_registration BOOLEAN,
    requested_configuration_owner TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_configure$
DECLARE
    changed BIGINT;
BEGIN
    IF requested_room IS NULL OR requested_persistent IS NULL
       OR requested_members_only IS NULL OR requested_public IS NULL
       OR requested_moderated IS NULL OR requested_non_anonymous IS NULL
       OR requested_max_occupants IS NULL
       OR requested_max_occupants NOT BETWEEN 2 AND 1000
       OR requested_allow_subject_change IS NULL OR requested_allow_invites IS NULL
       OR requested_allow_private_messages IS NULL OR requested_logging_enabled IS NULL
       OR requested_allow_registration IS NULL
       OR requested_configuration_owner IS NULL THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'owner', NULL, NULL, NULL) THEN
        RETURN FALSE;
    END IF;
    WITH locked_room AS MATERIALIZED (
        SELECT room.id, room.configuration_state, room.configuration_expires_at
          FROM muc_rooms room
         WHERE room.id = requested_room AND room.destroyed_at IS NULL
           AND (room.configuration_state = 'active'
                OR (room.configuration_state = 'locked'
                    AND room.configuration_owner_jid = requested_configuration_owner
                    AND room.configuration_expires_at > pg_catalog.clock_timestamp()))
           FOR UPDATE
    )
    UPDATE muc_rooms SET
        title = requested_title, persistent = requested_persistent,
        members_only = requested_members_only, public = requested_public,
        moderated = requested_moderated, non_anonymous = requested_non_anonymous,
        max_occupants = requested_max_occupants,
        password_hash = requested_password_hash, description = requested_description,
        allow_subject_change = requested_allow_subject_change,
        allow_invites = requested_allow_invites,
        allow_private_messages = requested_allow_private_messages,
        logging_enabled = requested_logging_enabled,
        allow_registration = requested_allow_registration,
        configuration_state = 'active', configuration_owner_jid = NULL,
        configuration_expires_at = NULL
     WHERE id = (
        SELECT locked_room.id FROM locked_room
         WHERE locked_room.configuration_state = 'active'
            OR locked_room.configuration_expires_at > pg_catalog.clock_timestamp()
     );
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$northstar_muc_room_configure$;

-- 0202 body; only an owner proven in this transaction may configure.
CREATE OR REPLACE FUNCTION northstar_muc_room_configure_incarnation(
    requested_room UUID,
    requested_title TEXT,
    requested_persistent BOOLEAN,
    requested_members_only BOOLEAN,
    requested_public BOOLEAN,
    requested_moderated BOOLEAN,
    requested_non_anonymous BOOLEAN,
    requested_max_occupants INTEGER,
    requested_password_hash TEXT,
    requested_description TEXT,
    requested_allow_subject_change BOOLEAN,
    requested_allow_invites BOOLEAN,
    requested_allow_private_messages BOOLEAN,
    requested_logging_enabled BOOLEAN,
    requested_allow_registration BOOLEAN,
    requested_room_epoch UUID,
    requested_config_version BIGINT
) RETURNS TABLE(config_version BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_configure_incarnation$
BEGIN
    IF requested_room IS NULL OR requested_persistent IS NULL
       OR requested_members_only IS NULL OR requested_public IS NULL
       OR requested_moderated IS NULL OR requested_non_anonymous IS NULL
       OR requested_max_occupants IS NULL
       OR requested_max_occupants NOT BETWEEN 2 AND 1000
       OR requested_allow_subject_change IS NULL OR requested_allow_invites IS NULL
       OR requested_allow_private_messages IS NULL OR requested_logging_enabled IS NULL
       OR requested_allow_registration IS NULL
       OR requested_room_epoch IS NULL OR requested_config_version IS NULL THEN
        RETURN;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'owner', NULL, NULL, NULL) THEN
        RETURN;
    END IF;
    RETURN QUERY
    UPDATE muc_rooms room SET
        title = requested_title, persistent = requested_persistent,
        members_only = requested_members_only, public = requested_public,
        moderated = requested_moderated, non_anonymous = requested_non_anonymous,
        max_occupants = requested_max_occupants,
        password_hash = requested_password_hash, description = requested_description,
        allow_subject_change = requested_allow_subject_change,
        allow_invites = requested_allow_invites,
        allow_private_messages = requested_allow_private_messages,
        logging_enabled = requested_logging_enabled,
        allow_registration = requested_allow_registration,
        configuration_state = 'active', configuration_owner_jid = NULL,
        configuration_expires_at = NULL
     WHERE room.id = requested_room AND room.room_epoch = requested_room_epoch
       AND room.config_version = requested_config_version AND room.destroyed_at IS NULL
    RETURNING room.config_version;
END;
$northstar_muc_room_configure_incarnation$;

-- 0202 body; the configuration owner must be the actor proven in this transaction.
CREATE OR REPLACE FUNCTION northstar_muc_room_lock_configuration_owner(
    requested_room UUID,
    requested_configuration_owner TEXT
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_configuration_owner$
DECLARE
    locked_room UUID;
BEGIN
    IF requested_room IS NULL OR requested_configuration_owner IS NULL THEN
        RETURN;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'configuration_owner', NULL, requested_configuration_owner, NULL) THEN
        RETURN;
    END IF;
    SELECT room.id INTO locked_room FROM muc_rooms room
     WHERE room.id = requested_room AND room.destroyed_at IS NULL
       AND room.configuration_state = 'locked'
       AND room.configuration_owner_jid = requested_configuration_owner
       FOR UPDATE;
    IF locked_room IS NULL THEN
        RETURN;
    END IF;
    -- The proven configuration owner of a still-locked room may cancel it,
    -- which retires the room as a system tombstone.
    PERFORM northstar_muc_authority_record(locked_room, 'system', NULL, NULL, NULL, NULL);
    id := locked_room;
    RETURN NEXT;
END;
$northstar_muc_room_lock_configuration_owner$;

-- 0202 body; an expired initial configuration lease grants this transaction
-- the system authority to retire the room.
CREATE OR REPLACE FUNCTION northstar_muc_room_lock_expired_configuration(
    requested_room UUID
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_expired_configuration$
DECLARE
    locked_room UUID;
BEGIN
    IF requested_room IS NULL THEN
        RETURN;
    END IF;
    SELECT room.id INTO locked_room FROM muc_rooms room
     WHERE room.id = requested_room AND room.destroyed_at IS NULL
       AND room.configuration_state = 'locked'
       AND room.configuration_expires_at <= pg_catalog.clock_timestamp()
       FOR UPDATE;
    IF locked_room IS NULL THEN
        RETURN;
    END IF;
    PERFORM northstar_muc_authority_record(locked_room, 'system', NULL, NULL, NULL, NULL);
    id := locked_room;
    RETURN NEXT;
END;
$northstar_muc_room_lock_expired_configuration$;

CREATE OR REPLACE FUNCTION northstar_muc_room_lock_expired_configurations(
    batch_limit BIGINT
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_expired_configurations$
DECLARE
    locked_room UUID;
BEGIN
    IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 100 THEN
        RETURN;
    END IF;
    FOR locked_room IN
        SELECT room.id FROM muc_rooms room
         WHERE room.destroyed_at IS NULL AND room.configuration_state = 'locked'
           AND room.configuration_expires_at <= pg_catalog.clock_timestamp()
         ORDER BY room.configuration_expires_at, room.id
           FOR UPDATE SKIP LOCKED
         LIMIT batch_limit
    LOOP
        PERFORM northstar_muc_authority_record(locked_room, 'system', NULL, NULL, NULL, NULL);
        id := locked_room;
        RETURN NEXT;
    END LOOP;
END;
$northstar_muc_room_lock_expired_configurations$;

-- 0202 body; a temporary room with no live occupancy grants this transaction
-- the system authority to retire it. Joins wait on the room lock taken here.
CREATE OR REPLACE FUNCTION northstar_muc_room_lock_temporary(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_config_version BIGINT
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_temporary$
DECLARE
    locked_room UUID;
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL THEN
        RETURN;
    END IF;
    SELECT room.id INTO locked_room FROM muc_rooms room
     WHERE room.id = requested_room AND room.room_epoch = requested_room_epoch
       AND (requested_config_version IS NULL
            OR room.config_version = requested_config_version)
       AND NOT room.persistent AND room.destroyed_at IS NULL
       FOR UPDATE;
    IF locked_room IS NULL THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM cluster_muc_occupancies occupancy
         WHERE occupancy.room_id = locked_room
           AND occupancy.room_epoch = requested_room_epoch
           AND occupancy.state IN ('active', 'suspended')
           AND occupancy.lease_until > pg_catalog.clock_timestamp()
    ) THEN
        PERFORM northstar_muc_authority_record(locked_room, 'system', NULL, NULL, NULL, NULL);
    END IF;
    id := locked_room;
    RETURN NEXT;
END;
$northstar_muc_room_lock_temporary$;

-- 0202 body; the creator must be proven (local) or not hosted (federated).
CREATE OR REPLACE FUNCTION northstar_muc_room_reserve(
    requested_room UUID,
    requested_localpart TEXT,
    requested_owner UUID,
    requested_owner_jid TEXT,
    requested_secret BYTEA,
    requested_configuration_owner TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_reserve$
DECLARE
    inserted_rows BIGINT;
BEGIN
    IF requested_room IS NULL OR requested_localpart IS NULL
       OR COALESCE(pg_catalog.char_length(requested_localpart) NOT BETWEEN 1 AND 255, TRUE)
       OR (requested_owner IS NULL) = (requested_owner_jid IS NULL)
       OR (requested_owner_jid IS NOT NULL
           AND COALESCE(pg_catalog.octet_length(requested_owner_jid) NOT BETWEEN 3 AND 3071, TRUE))
       OR requested_secret IS NULL OR pg_catalog.octet_length(requested_secret) <> 32
       OR requested_configuration_owner IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_configuration_owner) NOT BETWEEN 3 AND 3071, TRUE) THEN
        RETURN NULL;
    END IF;
    -- A local creator must be the stream actor proven in this transaction; a
    -- federated creator must not name a hosted address.
    IF requested_owner IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM muc_transaction_authorities authority
             WHERE authority.transaction_id = pg_catalog.pg_current_xact_id()
               AND authority.room_id = requested_room
               AND authority.source = 'stream'
               AND authority.actor_user_id = requested_owner
               AND authority.actor_full_jid = requested_configuration_owner
        ) THEN
            RETURN FALSE;
        END IF;
    ELSIF northstar_jid_is_hosted(requested_owner_jid) IS DISTINCT FROM FALSE THEN
        RETURN FALSE;
    END IF;
    -- A federated creator's configuration lease belongs to that creator.
    IF requested_owner_jid IS NOT NULL
       AND pg_catalog.split_part(requested_configuration_owner, '/', 1) <> requested_owner_jid THEN
        RETURN FALSE;
    END IF;
    INSERT INTO muc_rooms (
        id, localpart, owner_id, occupant_id_secret,
        configuration_state, configuration_owner_jid, configuration_expires_at
    ) VALUES (
        requested_room, requested_localpart, requested_owner, requested_secret,
        'locked', requested_configuration_owner, NOW() + INTERVAL '300 seconds'
    )
    ON CONFLICT (localpart) WHERE destroyed_at IS NULL DO NOTHING;
    GET DIAGNOSTICS inserted_rows = ROW_COUNT;
    IF inserted_rows <> 1 THEN
        RETURN FALSE;
    END IF;
    IF requested_owner IS NOT NULL THEN
        INSERT INTO muc_affiliations (room_id, user_id, affiliation)
        VALUES (requested_room, requested_owner, 'owner');
    ELSE
        INSERT INTO muc_external_affiliations (room_id, jid, affiliation)
        VALUES (requested_room, requested_owner_jid, 'owner');
    END IF;
    RETURN TRUE;
END;
$northstar_muc_room_reserve$;

-- 0202 body; the subject changes only for an actor allowed to change it.
CREATE OR REPLACE FUNCTION northstar_muc_room_set_subject(
    requested_room UUID,
    requested_subject TEXT,
    requested_set_by TEXT,
    requested_stanza UUID,
    requested_room_epoch UUID,
    requested_config_version BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_set_subject$
DECLARE
    changed BIGINT;
BEGIN
    IF requested_room IS NULL OR requested_set_by IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_set_by) NOT BETWEEN 1 AND 3071, TRUE)
       OR requested_stanza IS NULL OR requested_room_epoch IS NULL THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'subject', NULL, NULL, NULL) THEN
        RAISE EXCEPTION 'the MUC actor proven in this transaction may not make this change'
            USING ERRCODE = '42501';
    END IF;
    UPDATE muc_rooms room
       SET subject = requested_subject, subject_set_by = requested_set_by,
           subject_stanza_id = requested_stanza,
           subject_changed_at = pg_catalog.clock_timestamp()
     WHERE room.id = requested_room AND room.room_epoch = requested_room_epoch
       AND (requested_config_version IS NULL
            OR room.config_version = requested_config_version)
       AND room.destroyed_at IS NULL;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$northstar_muc_room_set_subject$;

-- 0202 body; destruction needs an owner, a system lifecycle or an administrator intent.
CREATE OR REPLACE FUNCTION northstar_muc_room_destroy(
    requested_room UUID,
    requested_operation UUID,
    requested_destroyed_by TEXT,
    requested_reason TEXT,
    requested_alternate_jid TEXT,
    requested_room_epoch UUID
) RETURNS TABLE(localpart TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_destroy$
BEGIN
    IF requested_room IS NULL OR requested_operation IS NULL
       OR requested_room_epoch IS NULL
       OR (requested_destroyed_by IS NOT NULL AND pg_catalog.octet_length(requested_destroyed_by) NOT BETWEEN 1 AND 3071)
       OR (requested_alternate_jid IS NOT NULL AND pg_catalog.octet_length(requested_alternate_jid) NOT BETWEEN 1 AND 3071) THEN
        RETURN;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'destroy', NULL, NULL, NULL) THEN
        RAISE EXCEPTION 'the MUC actor proven in this transaction may not make this change'
            USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    UPDATE muc_rooms room
       SET destroyed_at = pg_catalog.clock_timestamp(),
           destroyed_operation_id = requested_operation,
           destroyed_by = requested_destroyed_by,
           destroy_reason = requested_reason,
           destroy_alternate_jid = requested_alternate_jid
     WHERE room.id = requested_room AND room.room_epoch = requested_room_epoch
       AND room.destroyed_at IS NULL
    RETURNING room.localpart::TEXT;
END;
$northstar_muc_room_destroy$;

-- 0202 body; affiliation changes follow the XEP-0045 minimum privileges.
CREATE OR REPLACE FUNCTION northstar_muc_affiliation_set(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT,
    requested_affiliation TEXT,
    requested_clear_outcast_nick BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_set$
DECLARE
    clear_nick BOOLEAN;
BEGIN
    IF requested_room IS NULL
       OR (requested_user IS NULL) = (requested_jid IS NULL)
       OR requested_affiliation IS NULL
       OR requested_affiliation NOT IN ('owner','admin','member','outcast')
       OR requested_clear_outcast_nick IS NULL THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'affiliation', requested_user, requested_jid, requested_affiliation) THEN
        RAISE EXCEPTION 'the MUC actor proven in this transaction may not make this change'
            USING ERRCODE = '42501';
    END IF;
    clear_nick := requested_clear_outcast_nick AND requested_affiliation = 'outcast';
    IF requested_user IS NOT NULL THEN
        INSERT INTO muc_affiliations AS current (room_id, user_id, affiliation, updated_at)
        VALUES (requested_room, requested_user, requested_affiliation, NOW())
        ON CONFLICT (room_id, user_id) DO UPDATE SET
            affiliation = EXCLUDED.affiliation,
            reserved_nick = CASE WHEN clear_nick THEN NULL ELSE current.reserved_nick END,
            reserved_nick_key = CASE WHEN clear_nick THEN NULL ELSE current.reserved_nick_key END,
            updated_at = NOW();
    ELSE
        INSERT INTO muc_external_affiliations AS current (room_id, jid, affiliation, updated_at)
        VALUES (requested_room, requested_jid, requested_affiliation, NOW())
        ON CONFLICT (room_id, jid) DO UPDATE SET
            affiliation = EXCLUDED.affiliation,
            reserved_nick = CASE WHEN clear_nick THEN NULL ELSE current.reserved_nick END,
            reserved_nick_key = CASE WHEN clear_nick THEN NULL ELSE current.reserved_nick_key END,
            updated_at = NOW();
    END IF;
    RETURN TRUE;
END;
$northstar_muc_affiliation_set$;

-- 0202 body; affiliation changes follow the XEP-0045 minimum privileges.
CREATE OR REPLACE FUNCTION northstar_muc_affiliation_remove(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_remove$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_room IS NULL OR (requested_user IS NULL) = (requested_jid IS NULL) THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'affiliation', requested_user, requested_jid, NULL) THEN
        RAISE EXCEPTION 'the MUC actor proven in this transaction may not make this change'
            USING ERRCODE = '42501';
    END IF;
    IF requested_user IS NOT NULL THEN
        DELETE FROM muc_affiliations local
         WHERE local.room_id = requested_room AND local.user_id = requested_user;
    ELSE
        DELETE FROM muc_external_affiliations external
         WHERE external.room_id = requested_room AND external.jid = requested_jid;
    END IF;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_muc_affiliation_remove$;

-- 0202 body; a reserved nickname changes for its holder or an owner or admin.
CREATE OR REPLACE FUNCTION northstar_muc_affiliation_clear_nick(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_clear_nick$
DECLARE
    changed BIGINT;
BEGIN
    IF requested_room IS NULL OR (requested_user IS NULL) = (requested_jid IS NULL) THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'nick', requested_user, requested_jid, NULL) THEN
        RAISE EXCEPTION 'the MUC actor proven in this transaction may not make this change'
            USING ERRCODE = '42501';
    END IF;
    IF requested_user IS NOT NULL THEN
        UPDATE muc_affiliations local
           SET reserved_nick = NULL, reserved_nick_key = NULL,
               updated_at = NOW()
         WHERE local.room_id = requested_room AND local.user_id = requested_user;
    ELSE
        UPDATE muc_external_affiliations external
           SET reserved_nick = NULL, reserved_nick_key = NULL,
               updated_at = NOW()
         WHERE external.room_id = requested_room AND external.jid = requested_jid;
    END IF;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$northstar_muc_affiliation_clear_nick$;

-- 0202 body; registration is for the proven actor or by an owner or admin.
CREATE OR REPLACE FUNCTION northstar_muc_affiliation_register_nick(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT,
    requested_nick TEXT,
    requested_nick_key BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_register_nick$
BEGIN
    IF requested_room IS NULL OR (requested_user IS NULL) = (requested_jid IS NULL)
       OR requested_nick IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 128, TRUE)
       OR requested_nick_key IS NULL
       OR pg_catalog.octet_length(requested_nick_key) <> 32 THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'register', requested_user, requested_jid, NULL) THEN
        RAISE EXCEPTION 'the MUC actor proven in this transaction may not make this change'
            USING ERRCODE = '42501';
    END IF;
    IF requested_user IS NOT NULL THEN
        IF EXISTS (
            SELECT 1 FROM muc_affiliations local
             WHERE local.room_id = requested_room AND local.user_id = requested_user
               AND local.affiliation = 'outcast'
        ) THEN
            RETURN FALSE;
        END IF;
        INSERT INTO muc_affiliations AS current
            (room_id, user_id, affiliation, reserved_nick, reserved_nick_key, updated_at)
        VALUES (requested_room, requested_user, 'member', requested_nick,
                CASE WHEN EXISTS (
                    SELECT 1 FROM muc_affiliations other
                     WHERE other.room_id = requested_room AND other.user_id <> requested_user
                       AND other.reserved_nick IS NOT NULL
                       AND other.reserved_nick_key = requested_nick_key)
                THEN NULL ELSE requested_nick_key END,
                NOW())
        ON CONFLICT (room_id, user_id) DO UPDATE SET
            affiliation = CASE WHEN current.affiliation IN ('owner','admin')
                               THEN current.affiliation ELSE 'member' END,
            reserved_nick = EXCLUDED.reserved_nick,
            reserved_nick_key = EXCLUDED.reserved_nick_key,
            updated_at = NOW();
    ELSE
        IF EXISTS (
            SELECT 1 FROM muc_external_affiliations external
             WHERE external.room_id = requested_room AND external.jid = requested_jid
               AND external.affiliation = 'outcast'
        ) THEN
            RETURN FALSE;
        END IF;
        INSERT INTO muc_external_affiliations AS current
            (room_id, jid, affiliation, reserved_nick, reserved_nick_key, updated_at)
        VALUES (requested_room, requested_jid, 'member', requested_nick,
                CASE WHEN EXISTS (
                    SELECT 1 FROM muc_external_affiliations other
                     WHERE other.room_id = requested_room AND other.jid <> requested_jid
                       AND other.reserved_nick IS NOT NULL
                       AND other.reserved_nick_key = requested_nick_key)
                THEN NULL ELSE requested_nick_key END,
                NOW())
        ON CONFLICT (room_id, jid) DO UPDATE SET
            affiliation = CASE WHEN current.affiliation IN ('owner','admin')
                               THEN current.affiliation ELSE 'member' END,
            reserved_nick = EXCLUDED.reserved_nick,
            reserved_nick_key = EXCLUDED.reserved_nick_key,
            updated_at = NOW();
    END IF;
    RETURN TRUE;
END;
$northstar_muc_affiliation_register_nick$;

-- 0202 body; only an actor allowed to invite grants membership.
CREATE OR REPLACE FUNCTION northstar_muc_affiliation_admit_member(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_admit_member$
DECLARE
    inserted_rows BIGINT;
BEGIN
    IF requested_room IS NULL OR (requested_user IS NULL) = (requested_jid IS NULL) THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'invite', NULL, NULL, NULL) THEN
        RAISE EXCEPTION 'the MUC actor proven in this transaction may not make this change'
            USING ERRCODE = '42501';
    END IF;
    IF requested_user IS NOT NULL THEN
        INSERT INTO muc_affiliations (room_id, user_id, affiliation, updated_at)
        VALUES (requested_room, requested_user, 'member', NOW())
        ON CONFLICT (room_id, user_id) DO NOTHING;
    ELSE
        INSERT INTO muc_external_affiliations (room_id, jid, affiliation, updated_at)
        VALUES (requested_room, requested_jid, 'member', NOW())
        ON CONFLICT (room_id, jid) DO NOTHING;
    END IF;
    GET DIAGNOSTICS inserted_rows = ROW_COUNT;
    RETURN inserted_rows = 1;
END;
$northstar_muc_affiliation_admit_member$;

-- 0202 body; a moderator retraction needs a proven moderator.
CREATE OR REPLACE FUNCTION northstar_muc_archive_apply_retraction(
    requested_room UUID,
    requested_target UUID,
    expected_stanza TEXT,
    requested_tombstone TEXT,
    requested_kind TEXT,
    requested_actor_scope TEXT,
    requested_reason TEXT,
    requested_action UUID,
    requested_sender TEXT,
    requested_nick TEXT,
    requested_action_stanza TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_archive_apply_retraction$
DECLARE
    locked UUID;
    current_stanza TEXT;
    current_actor TEXT;
    held BOOLEAN;
    changed BIGINT;
BEGIN
    IF requested_room IS NULL OR requested_target IS NULL OR expected_stanza IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_tombstone) NOT BETWEEN 1 AND 1048576, TRUE)
       OR requested_kind IS NULL OR requested_kind NOT IN ('author','moderator')
       OR COALESCE(pg_catalog.octet_length(requested_actor_scope) NOT BETWEEN 1 AND 3071, TRUE)
       OR pg_catalog.octet_length(requested_reason) > 4096
       OR requested_action IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_sender) NOT BETWEEN 1 AND 3071, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 128, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_action_stanza) NOT BETWEEN 1 AND 1048576, TRUE) THEN
        RETURN NULL;
    END IF;
    IF requested_kind = 'moderator' AND NOT northstar_muc_authority_require(requested_room, 'moderate', NULL, NULL, NULL) THEN
        RAISE EXCEPTION 'the MUC actor proven in this transaction may not make this change'
            USING ERRCODE = '42501';
    END IF;
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'MUC retraction writes require READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    SELECT message.id INTO locked
      FROM muc_messages message
     WHERE message.room_id = requested_room AND message.id = requested_target
       AND message.message_kind = 'discussion' AND message.retracted_at IS NULL
       FOR UPDATE;
    IF locked IS NULL THEN
        RETURN 'missing';
    END IF;
    -- A new statement takes a new snapshot.
    SELECT message.stanza, message.actor_scope,
           EXISTS (
               SELECT 1 FROM legal_hold_muc_archives link
                 JOIN legal_holds hold ON hold.id = link.hold_id
                WHERE link.message_id = message.id AND hold.released_at IS NULL
           ) OR EXISTS (
               SELECT 1 FROM legal_hold_scopes scope_link
                 JOIN legal_holds hold ON hold.id = scope_link.hold_id
                WHERE scope_link.scope_type = 'muc_archive_room'
                  AND scope_link.subject_id = message.room_id
                  AND hold.released_at IS NULL
           )
      INTO current_stanza, current_actor, held
      FROM muc_messages message
     WHERE message.id = locked
       AND NOT EXISTS (
           SELECT 1 FROM muc_archive_display_changes display
            WHERE display.message_id = message.id
       );
    IF NOT FOUND THEN
        RETURN 'missing';
    END IF;
    IF current_stanza <> expected_stanza
       OR (requested_kind = 'author'
           AND current_actor IS DISTINCT FROM requested_actor_scope) THEN
        RETURN 'mismatch';
    END IF;
    IF held THEN
        INSERT INTO muc_archive_display_changes
            (message_id, display_stanza, change_kind, actor_bare_jid, action_id, reason)
        VALUES (locked, requested_tombstone,
                CASE requested_kind WHEN 'author' THEN 'muc_retraction' ELSE 'muc_moderation' END,
                requested_actor_scope, requested_action, requested_reason);
    ELSE
        UPDATE muc_messages message
           SET stanza = requested_tombstone, encrypted = FALSE, retracted_at = NOW(),
               retracted_by = requested_actor_scope, retraction_reason = requested_reason,
               retraction_action_id = requested_action
         WHERE message.id = locked AND message.stanza = expected_stanza
           AND message.message_kind = 'discussion' AND message.retracted_at IS NULL;
        GET DIAGNOSTICS changed = ROW_COUNT;
        IF changed <> 1 THEN
            RETURN 'missing';
        END IF;
    END IF;
    INSERT INTO muc_messages
        (id, room_id, sender_jid, nick, stanza, encrypted, message_kind, actor_scope, created_at)
    VALUES (requested_action, requested_room, requested_sender, requested_nick,
            requested_action_stanza, FALSE,
            CASE requested_kind WHEN 'author' THEN 'retraction' ELSE 'moderation' END,
            requested_actor_scope, pg_catalog.clock_timestamp());
    RETURN CASE WHEN held THEN 'overlay' ELSE 'replaced' END;
END;
$northstar_muc_archive_apply_retraction$;

-- 0202 body; a locked intent grants the administrator authority for the live room.
CREATE OR REPLACE FUNCTION northstar_muc_destroy_intent_lock(
    requested_room_jid TEXT,
    requested_localpart TEXT,
    requested_operation UUID
) RETURNS TABLE(operation_id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_destroy_intent_lock$
DECLARE
    locked_operation UUID;
    live_room UUID;
BEGIN
    IF requested_room_jid IS NULL OR requested_localpart IS NULL
       OR requested_operation IS NULL THEN
        RETURN;
    END IF;
    SELECT intent.operation_id INTO locked_operation FROM api_muc_destroy_intents intent
     WHERE intent.room_jid = requested_room_jid AND intent.localpart = requested_localpart
       AND intent.operation_id = requested_operation
       FOR UPDATE;
    IF locked_operation IS NULL THEN
        RETURN;
    END IF;
    -- The administrator's recorded intent authorizes destroying the live room.
    SELECT room.id INTO live_room FROM muc_rooms room
     WHERE room.localpart = requested_localpart AND room.destroyed_at IS NULL;
    IF live_room IS NOT NULL THEN
        PERFORM northstar_muc_authority_record(live_room, 'admin_intent', NULL, NULL, NULL, NULL);
    END IF;
    operation_id := locked_operation;
    RETURN NEXT;
END;
$northstar_muc_destroy_intent_lock$;

-- 0203 body; actor-initiated operations must match this transaction's authority.
CREATE OR REPLACE FUNCTION northstar_cluster_muc_operation_record(
    requested_operation UUID,
    requested_room UUID,
    requested_room_epoch UUID,
    requested_kind TEXT,
    requested_digest BYTEA,
    requested_actor_bare_jid TEXT,
    requested_actor_full_jid TEXT,
    requested_actor_affiliation TEXT,
    requested_authorization_source TEXT,
    requested_authorization_snapshot JSONB,
    requested_target_incarnation UUID,
    requested_target_occupancy_epoch BIGINT,
    requested_target_full_jid TEXT,
    requested_target_nick TEXT,
    requested_target_connection UUID,
    requested_target_connection_epoch BIGINT,
    requested_target_snapshot JSONB,
    requested_config_version_before BIGINT,
    requested_config_version_after BIGINT,
    requested_event_sequence BIGINT,
    requested_event_id UUID,
    requested_audience_snapshot JSONB,
    requested_details JSONB
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_operation_record$
BEGIN
    IF requested_operation IS NULL OR requested_room IS NULL
       OR requested_room_epoch IS NULL OR requested_kind IS NULL
       OR requested_digest IS NULL OR requested_authorization_source IS NULL
       OR requested_authorization_snapshot IS NULL
       OR requested_config_version_before IS NULL
       OR requested_config_version_after IS NULL
       OR requested_event_sequence IS NULL OR requested_event_id IS NULL
       OR requested_audience_snapshot IS NULL OR requested_details IS NULL
       OR requested_event_id <> requested_operation
       OR requested_event_sequence < 0 THEN
        RETURN NULL;
    END IF;
    -- Operations that change permissions, configuration or the room's life
    -- need the authority they claim: the proven actor, or a system or
    -- administrator authority, in this transaction.
    IF requested_kind IN ('config', 'affiliation', 'role', 'ban', 'kick', 'destroy',
                          'locked_expiry', 'subject', 'admin_batch')
       AND NOT northstar_muc_authority_recorded(
               requested_room, requested_authorization_source,
               requested_actor_bare_jid, requested_actor_full_jid) THEN
        RETURN FALSE;
    END IF;
    -- The room incarnation must exist and must already have allocated this
    -- event sequence; a destroyed room still records its destroy operation.
    PERFORM 1 FROM muc_rooms room
      WHERE room.id = requested_room
        AND room.room_epoch = requested_room_epoch
        AND room.next_event_sequence > requested_event_sequence
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO cluster_muc_operations(
        operation_id, room_id, room_epoch, operation_kind, request_digest,
        actor_bare_jid, actor_full_jid, actor_affiliation, authorization_source,
        actor_authorization_snapshot, target_occupant_incarnation,
        target_occupancy_epoch, target_full_jid, target_nick,
        target_connection_uuid, target_connection_epoch, target_snapshot,
        config_version_before, config_version_after, event_sequence, event_id,
        audience_snapshot, details)
    VALUES (
        requested_operation, requested_room, requested_room_epoch, requested_kind,
        requested_digest, requested_actor_bare_jid, requested_actor_full_jid,
        requested_actor_affiliation, requested_authorization_source,
        requested_authorization_snapshot, requested_target_incarnation,
        requested_target_occupancy_epoch, requested_target_full_jid,
        requested_target_nick, requested_target_connection,
        requested_target_connection_epoch, requested_target_snapshot,
        requested_config_version_before, requested_config_version_after,
        requested_event_sequence, requested_event_id,
        requested_audience_snapshot, requested_details);
    RETURN TRUE;
END;
$northstar_cluster_muc_operation_record$;

-- 0205 body; a local join needs the joining stream's proof.
CREATE OR REPLACE FUNCTION northstar_cluster_muc_occupancy_join(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_config_version BIGINT,
    requested_identity_kind TEXT,
    requested_local_user UUID,
    requested_bare_jid TEXT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_nick_key BYTEA,
    requested_authenticated_domain TEXT,
    requested_node TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_sm_session UUID,
    requested_role TEXT,
    requested_affiliation TEXT,
    requested_presence TEXT,
    requested_lease_seconds INTEGER
) RETURNS SETOF cluster_muc_occupancies
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_join$
DECLARE
    room muc_rooms;
    durable TEXT;
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_config_version IS NULL OR requested_bare_jid IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_nick_key IS NULL OR pg_catalog.octet_length(requested_nick_key) <> 32
       OR COALESCE(pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 128, TRUE)
       OR COALESCE(requested_node !~ '^[A-Za-z0-9._-]{1,128}$', TRUE)
       OR requested_connection IS NULL
       OR requested_connection_epoch IS NULL OR requested_connection_epoch < 1
       OR requested_role IS NULL OR requested_affiliation IS NULL
       OR requested_presence IS NULL OR pg_catalog.octet_length(requested_presence) > 1048576
       OR COALESCE(requested_lease_seconds NOT BETWEEN 15 AND 600, TRUE)
       OR COALESCE(NOT (
              (requested_identity_kind = 'local' AND requested_local_user IS NOT NULL
               AND requested_authenticated_domain IS NULL)
           OR (requested_identity_kind = 'federated' AND requested_local_user IS NULL
               AND requested_authenticated_domain IS NOT NULL)), TRUE)
       OR pg_catalog.split_part(requested_full_jid, '/', 1) <> requested_bare_jid THEN
        RETURN;
    END IF;
    -- A local occupancy is minted only for the stream proven in this
    -- transaction; a federated one must not name a hosted address.
    IF requested_identity_kind = 'local' THEN
        IF NOT EXISTS (
            SELECT 1 FROM muc_transaction_authorities authority
             WHERE authority.transaction_id = pg_catalog.pg_current_xact_id()
               AND authority.room_id = requested_room
               AND authority.source = 'stream'
               AND authority.actor_user_id = requested_local_user
               AND authority.actor_full_jid = requested_full_jid
               AND authority.actor_connection = requested_connection
        ) THEN
            RETURN;
        END IF;
    ELSIF northstar_jid_is_hosted(requested_bare_jid) IS DISTINCT FROM FALSE THEN
        RETURN;
    END IF;
    -- The capacity count below is only sound while no other join for the room
    -- can run, so the room row is locked exclusively. The runtime already
    -- holds this lock through northstar_muc_room_lock_authority, so the
    -- admitted path gains no new wait.
    SELECT * INTO room FROM muc_rooms
     WHERE id = requested_room AND destroyed_at IS NULL
       FOR UPDATE;
    IF NOT FOUND OR room.room_epoch <> requested_room_epoch
       OR room.config_version <> requested_config_version
       OR requested_occupancy_epoch >= room.next_occupancy_epoch THEN
        RETURN;
    END IF;
    durable := northstar_cluster_muc_occupancy_durable_affiliation(
        requested_room, requested_local_user,
        CASE WHEN requested_local_user IS NULL THEN requested_bare_jid END);
    IF durable IS DISTINCT FROM requested_affiliation OR durable = 'outcast'
       OR (room.members_only AND durable = 'none') THEN
        RETURN;
    END IF;
    IF requested_role IS DISTINCT FROM
       (CASE WHEN durable IN ('owner', 'admin') THEN 'moderator'
             WHEN room.moderated AND durable = 'none' THEN 'visitor'
             ELSE 'participant' END) THEN
        RETURN;
    END IF;
    IF NOT (room.configuration_state = 'active'
            OR (room.configuration_state = 'locked'
                AND COALESCE(room.configuration_expires_at > pg_catalog.clock_timestamp(), TRUE)
                AND room.configuration_owner_jid = requested_full_jid
                AND durable = 'owner')) THEN
        RETURN;
    END IF;
    IF (SELECT pg_catalog.count(*) FROM cluster_muc_occupancies occupancy
         WHERE occupancy.room_id = requested_room
           AND occupancy.state IN ('active', 'suspended'))
       >= room.max_occupants + (CASE WHEN durable IN ('owner', 'admin') THEN 10 ELSE 0 END) THEN
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM cluster_muc_occupancies occupancy
                WHERE occupancy.room_id = requested_room
                  AND occupancy.full_jid = requested_full_jid
                  AND occupancy.state IN ('active', 'suspended')) THEN
        RETURN;
    END IF;
    RETURN QUERY
    INSERT INTO cluster_muc_occupancies(
        room_id, room_epoch, occupant_incarnation, occupancy_epoch, config_version,
        identity_kind, local_user_id, bare_jid, full_jid, nick, authenticated_domain,
        owner_node_id, connection_uuid, connection_epoch, sm_session_id, state, role,
        affiliation, presence_payload, lease_until, nick_key)
    VALUES (
        requested_room, requested_room_epoch, requested_incarnation,
        requested_occupancy_epoch, requested_config_version,
        requested_identity_kind, requested_local_user, requested_bare_jid,
        requested_full_jid, requested_nick, requested_authenticated_domain,
        requested_node, requested_connection, requested_connection_epoch,
        requested_sm_session, 'active', requested_role, durable,
        requested_presence, pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => requested_lease_seconds), requested_nick_key)
    RETURNING *;
END;
$northstar_cluster_muc_occupancy_join$;

-- 0204 body; roles change only for a moderator or an owner or admin.
CREATE OR REPLACE FUNCTION northstar_cluster_muc_occupancy_set_role(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_role TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_set_role$
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_connection IS NULL OR requested_connection_epoch IS NULL
       OR requested_role IS NULL
       OR requested_role NOT IN ('moderator', 'participant', 'visitor', 'none') THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'role', NULL, NULL, NULL) THEN
        RAISE EXCEPTION 'the MUC actor proven in this transaction may not make this change'
            USING ERRCODE = '42501';
    END IF;
    -- Taking the role away ends the occupancy.
    UPDATE cluster_muc_occupancies occupancy
       SET role = requested_role,
           state = CASE WHEN requested_role = 'none' THEN 'revoked' ELSE occupancy.state END,
           lease_until = CASE WHEN requested_role = 'none' THEN pg_catalog.clock_timestamp()
                              ELSE occupancy.lease_until END,
           ended_at = CASE WHEN requested_role = 'none' THEN pg_catalog.clock_timestamp()
                           ELSE occupancy.ended_at END,
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.state IN ('active', 'suspended');
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_set_role$;

-- 0204 body; the projected affiliation follows an authorized change.
CREATE OR REPLACE FUNCTION northstar_cluster_muc_occupancy_set_target_affiliation(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_affiliation TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_set_target_affiliation$
DECLARE
    target_user UUID;
    target_bare TEXT;
    room_moderated BOOLEAN;
    room_members_only BOOLEAN;
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_connection IS NULL OR requested_connection_epoch IS NULL
       OR requested_affiliation IS NULL
       OR requested_affiliation NOT IN ('owner', 'admin', 'member', 'outcast', 'none') THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_muc_authority_require(requested_room, 'role', NULL, NULL, NULL) THEN
        RAISE EXCEPTION 'the MUC actor proven in this transaction may not make this change'
            USING ERRCODE = '42501';
    END IF;
    -- The room's own flags decide the role and whether the occupancy ends.
    SELECT room.moderated, room.members_only
      INTO room_moderated, room_members_only
      FROM muc_rooms room
     WHERE room.id = requested_room AND room.destroyed_at IS NULL;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT occupancy.local_user_id, occupancy.bare_jid
      INTO target_user, target_bare
      FROM cluster_muc_occupancies occupancy
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.state IN ('active', 'suspended')
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- The occupancy copies the principal's durable affiliation.
    IF northstar_cluster_muc_occupancy_durable_affiliation(
           requested_room, target_user,
           CASE WHEN target_user IS NULL THEN target_bare END)
       IS DISTINCT FROM requested_affiliation THEN
        RETURN FALSE;
    END IF;
    UPDATE cluster_muc_occupancies occupancy
       SET affiliation = requested_affiliation,
           role = CASE WHEN requested_affiliation = 'outcast'
                            OR (room_members_only AND requested_affiliation = 'none') THEN 'none'
                       WHEN requested_affiliation IN ('owner', 'admin') THEN 'moderator'
                       WHEN room_moderated AND requested_affiliation = 'none' THEN 'visitor'
                       ELSE 'participant' END,
           state = CASE WHEN requested_affiliation = 'outcast'
                             OR (room_members_only AND requested_affiliation = 'none')
                        THEN 'revoked' ELSE occupancy.state END,
           lease_until = CASE WHEN requested_affiliation = 'outcast'
                                   OR (room_members_only AND requested_affiliation = 'none')
                              THEN pg_catalog.clock_timestamp() ELSE occupancy.lease_until END,
           ended_at = CASE WHEN requested_affiliation = 'outcast'
                                OR (room_members_only AND requested_affiliation = 'none')
                           THEN pg_catalog.clock_timestamp() ELSE occupancy.ended_at END,
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.state IN ('active', 'suspended');
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_set_target_affiliation$;

DO $pin_muc_actor_binding$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MUC actor binding requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_muc_transaction_authority_forget()',
        'northstar_hosted_domain()',
        'northstar_jid_is_hosted(text)',
        'northstar_stream_credential_actor(text)',
        'northstar_muc_authority_record(uuid,text,uuid,text,text,uuid)',
        'northstar_muc_actor_authorize(uuid,text,text)',
        'northstar_muc_authority_require(uuid,text,uuid,text,text)',
        'northstar_muc_authority_recorded(uuid,text,text,text)',
        'northstar_stream_credential_bind_actor(text,uuid,text,int8)',
        'northstar_admin_command_lock_claim(text,uuid,text,int8,text,bytea)',
        'northstar_muc_room_configure(uuid,text,bool,bool,bool,bool,bool,int4,text,text,bool,bool,bool,bool,bool,text)',
        'northstar_muc_room_configure_incarnation(uuid,text,bool,bool,bool,bool,bool,int4,text,text,bool,bool,bool,bool,bool,uuid,int8)',
        'northstar_muc_room_lock_configuration_owner(uuid,text)',
        'northstar_muc_room_lock_expired_configuration(uuid)',
        'northstar_muc_room_lock_expired_configurations(int8)',
        'northstar_muc_room_lock_temporary(uuid,uuid,int8)',
        'northstar_muc_room_reserve(uuid,text,uuid,text,bytea,text)',
        'northstar_muc_room_set_subject(uuid,text,text,uuid,uuid,int8)',
        'northstar_muc_room_destroy(uuid,uuid,text,text,text,uuid)',
        'northstar_muc_affiliation_set(uuid,uuid,text,text,bool)',
        'northstar_muc_affiliation_remove(uuid,uuid,text)',
        'northstar_muc_affiliation_clear_nick(uuid,uuid,text)',
        'northstar_muc_affiliation_register_nick(uuid,uuid,text,text,bytea)',
        'northstar_muc_affiliation_admit_member(uuid,uuid,text)',
        'northstar_muc_archive_apply_retraction(uuid,uuid,text,text,text,text,text,uuid,text,text,text)',
        'northstar_muc_destroy_intent_lock(text,text,uuid)',
        'northstar_cluster_muc_operation_record(uuid,uuid,uuid,text,bytea,text,text,text,text,jsonb,uuid,int8,text,text,uuid,int8,jsonb,int8,int8,int8,uuid,jsonb,jsonb)',
        'northstar_cluster_muc_occupancy_join(uuid,uuid,uuid,int8,int8,text,uuid,text,text,text,bytea,text,text,uuid,int8,uuid,text,text,text,int4)',
        'northstar_cluster_muc_occupancy_set_role(uuid,uuid,uuid,int8,text,text,uuid,int8,text)',
        'northstar_cluster_muc_occupancy_set_target_affiliation(uuid,uuid,uuid,int8,text,text,uuid,int8,text)'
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
$pin_muc_actor_binding$;
