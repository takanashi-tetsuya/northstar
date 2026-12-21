-- Peer-domain credentials for S2S and component connections, and the MUC
-- remote-actor branches that require them (ARCH-DB-ROLE; design in
-- docs/architecture/auth-authority.zh-TW.md, chapter 12, slice 6).
--
-- Until now a remote actor (a JID of another domain, arriving over S2S or
-- from an XEP-0114 component) presented nothing: the database only checked
-- that its domain was not the hosted one (0243, folded since 0247), so
-- runtime SQL could act as any remote JID, for example as the remote owner
-- of a room, a remote room creator or a federated occupant.
--
-- Inbound S2S and component connections had no database row. Two new
-- tables, owned by the migrator and closed to every workload, hold them:
--
-- * federation_peer_leases: one lease per peer connection, with its kind
--   (s2s or component), the node that holds it, the SHA-256 of a random
--   credential that stays in that node's memory, and lease_until;
-- * federation_peer_domains: the domains the connection authenticated
--   (dialback, SASL EXTERNAL, the component handshake or an XEP-0225 bind).
--
-- Only the northstar_auth login issues a lease and adds a domain, after the
-- server authenticated the peer; it never records the hosted domain or a
-- domain that is not canonical. The runtime may renew its own node's live
-- leases, release a lease or a domain and reap expired leases, so it can
-- only keep alive or end what the authentication login recorded. A
-- credential proves its domains while its lease is live.
--
-- northstar_muc_actor_authorize now requires a remote actor's peer
-- credential (in the same credential argument a hosted actor uses for its
-- stream credential) and records the proven connection with the 'remote'
-- authority. A federated room creator (northstar_muc_room_reserve) and a
-- federated occupancy (northstar_cluster_muc_occupancy_join) need that
-- authority in the same transaction, the occupancy on the same connection
-- and with the actor's own domain as the authenticated domain. Signatures
-- do not change. PubSub, PEP and MIX follow in the next slice.

CREATE TABLE federation_peer_leases (
    lease_id UUID PRIMARY KEY,
    connection_id UUID NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('s2s', 'component')),
    node_id TEXT NOT NULL CHECK (octet_length(node_id) BETWEEN 1 AND 255),
    credential_digest BYTEA NOT NULL UNIQUE
        CHECK (octet_length(credential_digest) = 32),
    lease_until TIMESTAMPTZ NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX federation_peer_leases_expiry_idx
    ON federation_peer_leases(lease_until, lease_id);
REVOKE ALL ON TABLE federation_peer_leases FROM PUBLIC;

CREATE TABLE federation_peer_domains (
    lease_id UUID NOT NULL
        REFERENCES federation_peer_leases(lease_id) ON DELETE CASCADE,
    domain TEXT NOT NULL CHECK (octet_length(domain) BETWEEN 1 AND 1023),
    method TEXT NOT NULL CHECK (method IN (
        'dialback', 'sasl_external', 'component_handshake', 'component_bind')),
    verified_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (lease_id, domain)
);
REVOKE ALL ON TABLE federation_peer_domains FROM PUBLIC;

-- Private: the domain part of a JID, split as RFC 7622 does.
CREATE FUNCTION northstar_jid_domain(
    requested_jid TEXT
) RETURNS TEXT
LANGUAGE sql IMMUTABLE
AS $northstar_jid_domain$
    SELECT CASE
        WHEN pg_catalog.strpos(pg_catalog.split_part(requested_jid, '/', 1), '@') > 0
        THEN pg_catalog.substr(pg_catalog.split_part(requested_jid, '/', 1),
                               pg_catalog.strpos(pg_catalog.split_part(requested_jid, '/', 1), '@') + 1)
        ELSE pg_catalog.split_part(requested_jid, '/', 1)
    END;
$northstar_jid_domain$;

-- Private: whether a peer may be recorded as authenticated for a domain:
-- canonical and not the hosted domain (0247).
CREATE FUNCTION northstar_peer_domain_admissible(
    requested_domain TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql STABLE
AS $northstar_peer_domain_admissible$
BEGIN
    IF requested_domain IS NULL OR requested_domain = ''
       OR pg_catalog.strpos(requested_domain, '@') > 0
       OR pg_catalog.strpos(requested_domain, '/') > 0 THEN
        RETURN FALSE;
    END IF;
    RETURN COALESCE(northstar_jid_is_hosted(requested_domain) = FALSE, FALSE);
END;
$northstar_peer_domain_admissible$;

-- auth: record a peer connection's credential and its first authenticated
-- domain. For a connection that already holds a live lease, only the
-- digest changes, and kind, node and domain must match; an expired lease of
-- the connection is replaced. Returns the lease or NULL.
CREATE FUNCTION northstar_peer_credential_issue(
    requested_connection UUID,
    requested_kind TEXT,
    requested_node TEXT,
    requested_domain TEXT,
    requested_method TEXT,
    requested_digest BYTEA,
    requested_lease_seconds INTEGER
) RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_peer_credential_issue$
DECLARE
    existing federation_peer_leases;
    issued UUID;
    live BOOLEAN;
BEGIN
    IF requested_connection IS NULL
       OR requested_kind IS NULL OR requested_kind NOT IN ('s2s', 'component')
       OR requested_node IS NULL
       OR pg_catalog.octet_length(requested_node) NOT BETWEEN 1 AND 255
       OR requested_method IS NULL
       OR requested_method NOT IN ('dialback', 'sasl_external',
                                   'component_handshake', 'component_bind')
       OR (requested_kind = 's2s') <> (requested_method IN ('dialback', 'sasl_external'))
       OR requested_digest IS NULL
       OR pg_catalog.octet_length(requested_digest) <> 32
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 30 AND 600
       OR NOT northstar_peer_domain_admissible(requested_domain) THEN
        RETURN NULL;
    END IF;
    SELECT lease.* INTO existing
      FROM federation_peer_leases lease
     WHERE lease.connection_id = requested_connection
       FOR UPDATE;
    live := FOUND AND existing.lease_until > pg_catalog.clock_timestamp();
    IF FOUND AND NOT live THEN
        -- An expired lease is replaced, so a node can re-issue after a
        -- renewal it missed.
        DELETE FROM federation_peer_leases lease
         WHERE lease.lease_id = existing.lease_id;
    END IF;
    IF live THEN
        IF existing.kind <> requested_kind
           OR existing.node_id <> requested_node
           OR NOT EXISTS (
               SELECT 1 FROM federation_peer_domains peer
                WHERE peer.lease_id = existing.lease_id
                  AND peer.domain = requested_domain) THEN
            RETURN NULL;
        END IF;
        UPDATE federation_peer_leases lease
           SET credential_digest = requested_digest,
               lease_until = pg_catalog.clock_timestamp()
                   + pg_catalog.make_interval(secs => requested_lease_seconds),
               updated_at = pg_catalog.clock_timestamp()
         WHERE lease.lease_id = existing.lease_id;
        RETURN existing.lease_id;
    END IF;
    issued := pg_catalog.gen_random_uuid();
    INSERT INTO federation_peer_leases (
        lease_id, connection_id, kind, node_id, credential_digest, lease_until)
    VALUES (issued, requested_connection, requested_kind, requested_node,
            requested_digest,
            pg_catalog.clock_timestamp()
                + pg_catalog.make_interval(secs => requested_lease_seconds));
    INSERT INTO federation_peer_domains (lease_id, domain, method)
    VALUES (issued, requested_domain, requested_method);
    RETURN issued;
END;
$northstar_peer_credential_issue$;

-- auth: record one more authenticated domain under a live lease (an
-- XEP-0225 bind). FALSE refuses.
CREATE FUNCTION northstar_peer_credential_add_domain(
    requested_connection UUID,
    requested_domain TEXT,
    requested_method TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_peer_credential_add_domain$
DECLARE
    existing federation_peer_leases;
BEGIN
    IF requested_connection IS NULL
       OR requested_method IS NULL
       OR requested_method NOT IN ('dialback', 'sasl_external',
                                   'component_handshake', 'component_bind')
       OR NOT northstar_peer_domain_admissible(requested_domain) THEN
        RETURN FALSE;
    END IF;
    SELECT lease.* INTO existing
      FROM federation_peer_leases lease
     WHERE lease.connection_id = requested_connection
       FOR KEY SHARE;
    IF NOT FOUND OR existing.lease_until <= pg_catalog.clock_timestamp()
       OR (existing.kind = 's2s') <> (requested_method IN ('dialback', 'sasl_external')) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO federation_peer_domains (lease_id, domain, method)
    VALUES (existing.lease_id, requested_domain, requested_method)
    ON CONFLICT (lease_id, domain) DO NOTHING;
    RETURN TRUE;
END;
$northstar_peer_credential_add_domain$;

-- runtime: extend the live leases of this node's connections; returns the
-- connections it extended.
CREATE FUNCTION northstar_peer_leases_renew(
    requested_node TEXT,
    requested_connections UUID[],
    requested_lease_seconds INTEGER
) RETURNS TABLE(connection_id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_peer_leases_renew$
#variable_conflict use_column
BEGIN
    IF requested_node IS NULL OR requested_connections IS NULL
       OR pg_catalog.cardinality(requested_connections) > 100000
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 30 AND 600 THEN
        RETURN;
    END IF;
    RETURN QUERY
    UPDATE federation_peer_leases lease
       SET lease_until = pg_catalog.clock_timestamp()
               + pg_catalog.make_interval(secs => requested_lease_seconds),
           updated_at = pg_catalog.clock_timestamp()
     WHERE lease.connection_id = ANY(requested_connections)
       AND lease.node_id = requested_node
       AND lease.lease_until > pg_catalog.clock_timestamp()
    RETURNING lease.connection_id;
END;
$northstar_peer_leases_renew$;

-- runtime: forget a peer connection that closed.
CREATE FUNCTION northstar_peer_credential_release(
    requested_connection UUID
) RETURNS BOOLEAN
LANGUAGE sql VOLATILE SECURITY DEFINER
AS $northstar_peer_credential_release$
    WITH released AS (
        DELETE FROM federation_peer_leases lease
         WHERE lease.connection_id = requested_connection
        RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM released);
$northstar_peer_credential_release$;

-- runtime: forget one domain of a peer connection (an XEP-0225 unbind).
CREATE FUNCTION northstar_peer_domain_release(
    requested_connection UUID,
    requested_domain TEXT
) RETURNS BOOLEAN
LANGUAGE sql VOLATILE SECURITY DEFINER
AS $northstar_peer_domain_release$
    WITH released AS (
        DELETE FROM federation_peer_domains peer
         USING federation_peer_leases lease
         WHERE lease.lease_id = peer.lease_id
           AND lease.connection_id = requested_connection
           AND peer.domain = requested_domain
        RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM released);
$northstar_peer_domain_release$;

-- runtime: delete expired peer leases (their domains cascade).
CREATE FUNCTION northstar_peer_leases_reap(
    requested_limit INTEGER
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_peer_leases_reap$
DECLARE
    removed BIGINT;
BEGIN
    DELETE FROM federation_peer_leases lease
     WHERE lease.lease_id IN (
         SELECT candidate.lease_id FROM federation_peer_leases candidate
          WHERE candidate.lease_until <= pg_catalog.clock_timestamp()
          ORDER BY candidate.lease_until, candidate.lease_id
          LIMIT LEAST(GREATEST(COALESCE(requested_limit, 1), 1), 10000)
          FOR UPDATE SKIP LOCKED);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_peer_leases_reap$;

-- Private: what a presented peer credential proves. The lease and domain
-- rows stay locked FOR KEY SHARE until the transaction ends, so a release,
-- a re-issue or a domain release waits; a renewal does not. A domain that
-- is the hosted one by now (the migrator changed it) proves nothing.
CREATE FUNCTION northstar_peer_credential_domains(
    presented_credential TEXT
) RETURNS TABLE(lease_id UUID, connection_id UUID, kind TEXT, domain TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_peer_credential_domains$
#variable_conflict use_column
BEGIN
    IF presented_credential IS NULL
       OR presented_credential !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT lease.lease_id, lease.connection_id, lease.kind, peer.domain
      FROM federation_peer_leases lease
      JOIN federation_peer_domains peer ON peer.lease_id = lease.lease_id
     WHERE lease.credential_digest = pg_catalog.sha256(
               pg_catalog.convert_to(presented_credential, 'UTF8'))
       AND lease.lease_until > pg_catalog.clock_timestamp()
       AND northstar_peer_domain_admissible(peer.domain)
     FOR KEY SHARE OF lease, peer;
END;
$northstar_peer_credential_domains$;

-- Private: the peer connection whose credential proves the remote actor's
-- domain, or NULL. A hosted or non-canonical actor is never remote.
CREATE FUNCTION northstar_remote_actor_connection(
    requested_actor_jid TEXT,
    presented_credential TEXT
) RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_remote_actor_connection$
DECLARE
    proven UUID;
BEGIN
    IF northstar_jid_is_hosted(requested_actor_jid) IS DISTINCT FROM FALSE THEN
        RETURN NULL;
    END IF;
    SELECT proof.connection_id INTO proven
      FROM northstar_peer_credential_domains(presented_credential) proof
     WHERE proof.domain = northstar_jid_domain(requested_actor_jid)
     LIMIT 1;
    RETURN proven;
END;
$northstar_remote_actor_connection$;

-- runtime: authorize the actor of this transaction's MUC change. A hosted
-- actor presents its own stream's credential and the actor full JID must be
-- the one it proves; a remote actor presents its peer connection's
-- credential, which must prove the actor's domain (0248).
CREATE OR REPLACE FUNCTION northstar_muc_actor_authorize(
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
        proved_connection := northstar_remote_actor_connection(
            requested_actor_full_jid, presented_credential);
        IF proved_connection IS NULL THEN
            RETURN FALSE;
        END IF;
        RETURN northstar_muc_authority_record(
            requested_room, 'remote', NULL,
            pg_catalog.split_part(requested_actor_full_jid, '/', 1),
            requested_actor_full_jid, proved_connection);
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

-- 0243 body; a federated creator must be the proven remote actor (0248).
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
    -- A local creator must be the stream actor proven in this transaction, a
    -- federated creator the remote actor proven by a peer credential.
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
    ELSIF NOT EXISTS (
        SELECT 1 FROM muc_transaction_authorities authority
         WHERE authority.transaction_id = pg_catalog.pg_current_xact_id()
           AND authority.room_id = requested_room
           AND authority.source = 'remote'
           AND authority.actor_bare_jid = requested_owner_jid
           AND authority.actor_full_jid = requested_configuration_owner
    ) THEN
        -- 0248: a federated creator is the remote actor proven by its peer
        -- connection's credential in this transaction.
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


-- 0243 body; a federated occupancy needs the proven remote actor (0248).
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
    -- transaction, a federated one for the proven remote actor.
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
    ELSIF NOT EXISTS (
        SELECT 1 FROM muc_transaction_authorities authority
         WHERE authority.transaction_id = pg_catalog.pg_current_xact_id()
           AND authority.room_id = requested_room
           AND authority.source = 'remote'
           AND authority.actor_full_jid = requested_full_jid
           AND authority.actor_connection = requested_connection
    ) OR requested_authenticated_domain IS DISTINCT FROM
         northstar_jid_domain(requested_bare_jid) THEN
        -- 0248: a federated occupancy is minted only for the remote actor
        -- proven by the credential of the peer connection it arrives on.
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


DO $pin_federation_peer_credentials$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'peer credentials require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_jid_domain(text)',
        'northstar_peer_domain_admissible(text)',
        'northstar_peer_credential_issue(uuid,text,text,text,text,bytea,int4)',
        'northstar_peer_credential_add_domain(uuid,text,text)',
        'northstar_peer_leases_renew(text,uuid[],int4)',
        'northstar_peer_credential_release(uuid)',
        'northstar_peer_domain_release(uuid,text)',
        'northstar_peer_leases_reap(int4)',
        'northstar_peer_credential_domains(text)',
        'northstar_remote_actor_connection(text,text)',
        'northstar_muc_actor_authorize(uuid,text,text)',
        'northstar_muc_room_reserve(uuid,text,uuid,text,bytea,text)',
        'northstar_cluster_muc_occupancy_join(uuid,uuid,uuid,int8,int8,text,uuid,text,text,text,bytea,text,text,uuid,int8,uuid,text,text,text,int4)'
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
$pin_federation_peer_credentials$;
