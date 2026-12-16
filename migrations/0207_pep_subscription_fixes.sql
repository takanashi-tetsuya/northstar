-- Fixes forward one PEP capability of migration 0206.
--
-- northstar_pep_subscription_insert counted a node's subscriptions under only
-- a FOR KEY SHARE lock on pep_nodes, so two transactions that called it
-- without first taking the node's audience advisory lock could both count
-- 9,999 and both insert.  It now takes that advisory lock
-- (hashtextextended('<owner>:<node>', 5)) after validating its input and
-- before any row lock.  It does not lock the node FOR UPDATE: publishing holds
-- the node FOR SHARE before taking the audience lock, and upgrading the node
-- lock here would deadlock with it.
--
-- The callable identity, result and grant are unchanged; the hardening loop
-- re-pins it because CREATE OR REPLACE resets its settings.

CREATE OR REPLACE FUNCTION northstar_pep_subscription_insert(
    requested_owner UUID,
    requested_node TEXT,
    requested_subscriber_jid TEXT,
    requested_subid TEXT,
    requested_subscriber_user UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscription_insert$
DECLARE
    node_subscriptions BIGINT;
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_subscriber_jid IS NULL
       OR pg_catalog.octet_length(requested_subscriber_jid) NOT BETWEEN 1 AND 3071
       OR requested_subid IS NULL
       OR pg_catalog.octet_length(requested_subid) NOT BETWEEN 1 AND 128 THEN
        RETURN NULL;
    END IF;
    -- Serialize every insert into one node before any row lock, with the
    -- advisory lock the runtime's audience path already holds (it is
    -- reentrant, so the runtime path neither waits longer nor changes its
    -- lock order).  The 10,000-subscription count below then cannot race.
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        requested_owner::pg_catalog.text || ':' || requested_node, 5));
    -- Data is created or changed only for an existing, enabled owner.
    PERFORM 1 FROM users account
      WHERE account.id = requested_owner AND NOT account.is_disabled
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF requested_subscriber_user IS NOT NULL THEN
        -- A subscription is bound only to the enabled local account whose
        -- username is the subscriber JID's localpart.
        PERFORM 1 FROM users account
          WHERE account.id = requested_subscriber_user
            AND NOT account.is_disabled
            AND account.username = pg_catalog.split_part(
                    pg_catalog.split_part(requested_subscriber_jid, '/', 1), '@', 1)
          FOR KEY SHARE;
        IF NOT FOUND THEN
            RETURN FALSE;
        END IF;
    END IF;
    PERFORM 1 FROM pep_nodes pep_node
      WHERE pep_node.owner_id = requested_owner AND pep_node.node = requested_node
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- A node holds at most 10,000 subscriptions.
    SELECT pg_catalog.count(*) INTO node_subscriptions
      FROM pep_subscriptions sub
     WHERE sub.owner_id = requested_owner AND sub.node = requested_node;
    IF node_subscriptions >= 10000 THEN
        RETURN FALSE;
    END IF;
    INSERT INTO pep_subscriptions(owner_id, node, subscriber_jid, subid, subscriber_user_id)
    VALUES (requested_owner, requested_node, requested_subscriber_jid,
            requested_subid, requested_subscriber_user);
    RETURN TRUE;
END;
$northstar_pep_subscription_insert$;

DO $pin_pep_subscription_fixes$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'PEP capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_pep_subscription_insert(uuid,text,text,text,uuid)'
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
$pin_pep_subscription_fixes$;
