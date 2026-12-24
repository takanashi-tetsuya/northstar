-- Bound the rooms that users of other servers can create.
--
-- MAX_MUC_ROOMS_PER_OWNER counts rooms by muc_rooms.owner_id, which only a
-- local creator has. A remote creator is an external owner affiliation, so
-- nothing but MAX_MUC_ROOMS_TOTAL limited it: one remote domain could take
-- every room of the deployment, and then nobody could create one.
--
-- A room now records the remote user who created it, and the reservation
-- applies three limits to a remote creator, taken from the deployment limits:
--
-- * one remote user: MAX_MUC_ROOMS_PER_OWNER live rooms, like an account;
-- * all users of one remote domain: a tenth of MAX_MUC_ROOMS_TOTAL, but at
--   least MAX_MUC_ROOMS_PER_OWNER;
-- * all remote users: half of MAX_MUC_ROOMS_TOTAL, so that local users can
--   always create the other half.
--
-- The creator is recorded instead of read from the owner affiliations because
-- an owner can give the room to any address and leave: that must not make
-- place for another room. It is what owner_id is for a local creator, which
-- does not follow later owners either. Consequently a remote user who becomes
-- an owner of somebody else's room is not charged for it.
--
-- Only the creation of a room is limited. Rooms above a limit, for example in
-- a database that was already full, stay as they are and keep working.
--
-- The rooms are counted from muc_rooms through a small partial index and not
-- in a further ledger: nothing can drift from the rooms, and startup
-- reconciliation stays as it is.

ALTER TABLE muc_rooms ADD COLUMN remote_creator_jid TEXT;
COMMENT ON COLUMN muc_rooms.remote_creator_jid IS
    'Bare JID of the user of another server who created the room; NULL for a room created here. Later owners do not change it.';

-- The key is the domain only: a long JID would not fit into an index row.
CREATE INDEX muc_rooms_remote_creator_idx
    ON muc_rooms ((pg_catalog.split_part(remote_creator_jid, '@', 2)))
    WHERE destroyed_at IS NULL AND remote_creator_jid IS NOT NULL;

-- Live rooms without a local creator count for their first remote owner. A
-- room whose local creator's account was deleted can be among them if it has
-- a remote owner; that is close enough for a limit on new rooms.
UPDATE muc_rooms room
   SET remote_creator_jid = (
           SELECT affiliation.jid
             FROM muc_external_affiliations affiliation
            WHERE affiliation.room_id = room.id
              AND affiliation.affiliation = 'owner'
            ORDER BY affiliation.updated_at, affiliation.jid
            LIMIT 1)
 WHERE room.owner_id IS NULL
   AND room.destroyed_at IS NULL
   AND EXISTS (SELECT 1 FROM muc_external_affiliations affiliation
                WHERE affiliation.room_id = room.id
                  AND affiliation.affiliation = 'owner');

-- 0248 body; a remote creator is recorded and limited.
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
    creator_domain TEXT;
    owner_limit BIGINT;
    domain_limit BIGINT;
    remote_limit BIGINT;
    owner_rooms BIGINT;
    domain_rooms BIGINT;
    remote_rooms BIGINT;
    exhausted TEXT;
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
    IF requested_owner_jid IS NOT NULL THEN
        -- Every first join of a remote user calls this function: a room that
        -- exists needs neither the lock nor the limits.
        IF EXISTS (SELECT 1 FROM muc_rooms room
                    WHERE room.localpart = requested_localpart
                      AND room.destroyed_at IS NULL) THEN
            RETURN FALSE;
        END IF;
        IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'a remote MUC room reservation requires READ COMMITTED'
                USING ERRCODE = '25000';
        END IF;
        -- Only remote creations take this lock, and they take it before any
        -- capacity shard: while they wait for each other they hold nothing
        -- that a local creation needs. The counts below see every remote room
        -- committed before; a room whose destruction is not committed counts.
        PERFORM pg_catalog.pg_advisory_xact_lock(1314079572, 5);
        SELECT limits.muc_rooms_per_owner_limit,
               GREATEST(limits.muc_rooms_per_owner_limit, limits.muc_room_limit / 10),
               limits.muc_room_limit / 2
          INTO STRICT owner_limit, domain_limit, remote_limit
          FROM deployment_capacity_limits limits
         WHERE limits.singleton;
        creator_domain := pg_catalog.split_part(requested_owner_jid, '@', 2);
        SELECT pg_catalog.count(*) FILTER (WHERE room.remote_creator_jid = requested_owner_jid),
               pg_catalog.count(*)
          INTO owner_rooms, domain_rooms
          FROM muc_rooms room
         WHERE room.destroyed_at IS NULL
           AND room.remote_creator_jid IS NOT NULL
           AND pg_catalog.split_part(room.remote_creator_jid, '@', 2) = creator_domain;
        SELECT pg_catalog.count(*) INTO remote_rooms
          FROM muc_rooms room
         WHERE room.destroyed_at IS NULL
           AND room.remote_creator_jid IS NOT NULL;
        exhausted := CASE
            WHEN owner_rooms >= owner_limit THEN 'account'
            WHEN domain_rooms >= domain_limit THEN 'remote domain'
            WHEN remote_rooms >= remote_limit THEN 'remote deployment'
        END;
        IF exhausted IS NOT NULL THEN
            -- The server recognizes a full capacity by this code and wording,
            -- as for the 0090 triggers, and gives the same answer.
            RAISE EXCEPTION '% capacity exhausted for muc_room', exhausted
                USING ERRCODE = 'P0001',
                      HINT = 'raise MAX_MUC_ROOMS_PER_OWNER or MAX_MUC_ROOMS_TOTAL with a higher DEPLOYMENT_CAPACITY_EPOCH or destroy a room';
        END IF;
    END IF;
    INSERT INTO muc_rooms (
        id, localpart, owner_id, occupant_id_secret,
        configuration_state, configuration_owner_jid, configuration_expires_at,
        remote_creator_jid
    ) VALUES (
        requested_room, requested_localpart, requested_owner, requested_secret,
        'locked', requested_configuration_owner, NOW() + INTERVAL '300 seconds',
        requested_owner_jid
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

DO $pin_remote_muc_room_limits$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'remote MUC room limits require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_muc_room_reserve(uuid,text,uuid,text,bytea,text)'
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
$pin_remote_muc_room_limits$;
