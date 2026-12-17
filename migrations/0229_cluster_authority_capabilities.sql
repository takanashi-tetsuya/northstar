-- Move cluster signing-key authority and node-instance leases behind
-- capabilities (database role split, deployment control slice two).
--
-- Runtime wrote cluster_key_deployments, cluster_node_instances and
-- cluster_node_instance_history with arbitrary SQL and took FOR SHARE and FOR
-- UPDATE locks on the first two. The key-generation rules (prepare, activate,
-- retire, peer allowlists) and the single-live-process lease rule lived only in
-- Rust, so a caller with arbitrary runtime SQL could install any signing-key
-- fingerprint, take over a node slot whose lease is still live, or skip the
-- instance history.
--
-- Every write and locked read now goes through the SECURITY DEFINER
-- capabilities below, owned by the migration role, with search_path pinned and
-- EXECUTE granted only to runtime by the capability manifest. Runtime keeps
-- SELECT on the four tables and loses INSERT, UPDATE and DELETE. The history
-- tables stay append-only: the 0088 guards reject UPDATE and DELETE for every
-- role, cluster_key_deployment_history is written by its 0088 trigger inside
-- the reconcile capability, and cluster_node_instance_history is written only
-- by the claim and release capabilities.
--
-- Conventions, as in the earlier slices: invalid input (including key IDs and
-- fingerprints the 0088 checks would reject) returns NULL or the empty set; an authority or precondition failure returns FALSE or the empty
-- set.
--
-- Invariants the capabilities keep or add over the statements they replace:
--   * reconciliation and instance claims take the same transaction advisory
--     lock as before (CLUSTER_KEY_AUTHORITY_LOCK, which direct commits take
--     shared), then the key row FOR UPDATE, then the instance row FOR UPDATE;
--   * the key-generation transition rules run in the database: an epoch
--     advances by exactly one and only by consuming the staged-next key and
--     keeping the current key as previous, a peer allowlist may only bootstrap
--     or prepare, and the previous key retires only once the current key owns
--     a live instance beyond the 20 second rotation grace;
--   * an instance lease is 90..3600 seconds by the database clock, a live
--     lease of a different process is never taken over, and every claim and
--     release appends its history row in the same call;
--   * the direct-commit fence (FOR SHARE) and the recovery barrier (FOR
--     UPDATE) lock exactly the rows the runtime locked before.

CREATE FUNCTION northstar_cluster_key_authority_lock(
    requested_domain TEXT,
    requested_node TEXT,
    requested_epoch BIGINT,
    requested_key_id TEXT,
    requested_public_key_sha256 TEXT,
    requested_exclusive BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $function$
BEGIN
    IF requested_domain IS NULL OR requested_node IS NULL
       OR requested_epoch IS NULL OR requested_key_id IS NULL
       OR requested_public_key_sha256 IS NULL OR requested_exclusive IS NULL THEN
        RETURN NULL;
    END IF;
    IF requested_exclusive THEN
        PERFORM 1 FROM cluster_key_deployments AS authority
         WHERE authority.xmpp_domain = requested_domain
           AND authority.node_id = requested_node
           AND authority.epoch = requested_epoch
           AND authority.current_key_id = requested_key_id
           AND authority.current_public_key_sha256 = requested_public_key_sha256
           FOR UPDATE;
    ELSE
        PERFORM 1 FROM cluster_key_deployments AS authority
         WHERE authority.xmpp_domain = requested_domain
           AND authority.node_id = requested_node
           AND authority.epoch = requested_epoch
           AND authority.current_key_id = requested_key_id
           AND authority.current_public_key_sha256 = requested_public_key_sha256
           FOR SHARE;
    END IF;
    RETURN FOUND;
END;
$function$;

CREATE FUNCTION northstar_cluster_node_instance_lock(
    requested_domain TEXT,
    requested_node TEXT,
    requested_instance_uuid UUID,
    requested_instance_epoch BIGINT,
    requested_signing_key_id TEXT,
    requested_signing_key_epoch BIGINT,
    requested_exclusive BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $function$
BEGIN
    IF requested_domain IS NULL OR requested_node IS NULL
       OR requested_instance_uuid IS NULL OR requested_instance_epoch IS NULL
       OR requested_signing_key_id IS NULL OR requested_signing_key_epoch IS NULL
       OR requested_exclusive IS NULL THEN
        RETURN NULL;
    END IF;
    IF requested_exclusive THEN
        PERFORM 1 FROM cluster_node_instances AS instance
         WHERE instance.xmpp_domain = requested_domain
           AND instance.node_id = requested_node
           AND instance.instance_uuid = requested_instance_uuid
           AND instance.instance_epoch = requested_instance_epoch
           AND instance.signing_key_id = requested_signing_key_id
           AND instance.signing_key_epoch = requested_signing_key_epoch
           AND instance.lease_until > pg_catalog.clock_timestamp()
           FOR UPDATE;
    ELSE
        PERFORM 1 FROM cluster_node_instances AS instance
         WHERE instance.xmpp_domain = requested_domain
           AND instance.node_id = requested_node
           AND instance.instance_uuid = requested_instance_uuid
           AND instance.instance_epoch = requested_instance_epoch
           AND instance.signing_key_id = requested_signing_key_id
           AND instance.signing_key_epoch = requested_signing_key_epoch
           AND instance.lease_until > pg_catalog.clock_timestamp()
           FOR SHARE;
    END IF;
    RETURN FOUND;
END;
$function$;

CREATE FUNCTION northstar_cluster_key_deployment_reconcile(
    requested_domain TEXT,
    requested_node TEXT,
    requested_epoch BIGINT,
    requested_current_key_id TEXT,
    requested_current_public_key_sha256 TEXT,
    requested_previous_key_id TEXT,
    requested_previous_public_key_sha256 TEXT,
    requested_staged_next_key_id TEXT,
    requested_staged_next_public_key_sha256 TEXT,
    requested_owns_node BOOLEAN,
    requested_permit_retire BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $function$
DECLARE
    record cluster_key_deployments%ROWTYPE;
    current_matches BOOLEAN;
    previous_matches BOOLEAN;
    staged_matches BOOLEAN;
    configuration_compatible BOOLEAN;
    transition TEXT;
BEGIN
    IF requested_domain IS NULL OR requested_node IS NULL
       OR requested_epoch IS NULL OR requested_epoch < 1
       OR requested_current_key_id IS NULL
       OR requested_current_public_key_sha256 IS NULL
       OR requested_owns_node IS NULL OR requested_permit_retire IS NULL
       OR requested_node !~ '^[A-Za-z0-9._-]{1,128}$'
       OR (requested_previous_key_id IS NULL)
          <> (requested_previous_public_key_sha256 IS NULL)
       OR (requested_staged_next_key_id IS NULL)
          <> (requested_staged_next_public_key_sha256 IS NULL)
       OR requested_current_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR requested_current_public_key_sha256 !~ '^[A-Za-z0-9_-]{43}$'
       OR requested_previous_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR requested_previous_public_key_sha256 !~ '^[A-Za-z0-9_-]{43}$'
       OR requested_staged_next_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR requested_staged_next_public_key_sha256 !~ '^[A-Za-z0-9_-]{43}$'
       OR requested_previous_key_id = requested_current_key_id
       OR requested_previous_public_key_sha256 = requested_current_public_key_sha256
       OR requested_staged_next_key_id = requested_current_key_id
       OR requested_staged_next_key_id = requested_previous_key_id
       OR requested_staged_next_public_key_sha256 = requested_current_public_key_sha256
       OR requested_staged_next_public_key_sha256
          = requested_previous_public_key_sha256 THEN
        RETURN NULL;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(4741070036074865762);
    SELECT * INTO record FROM cluster_key_deployments AS authority
     WHERE authority.xmpp_domain = requested_domain
       AND authority.node_id = requested_node
       FOR UPDATE;
    IF NOT FOUND THEN
        INSERT INTO cluster_key_deployments(
            xmpp_domain, node_id, epoch, current_key_id,
            current_public_key_sha256, previous_key_id,
            previous_public_key_sha256, staged_next_key_id,
            staged_next_public_key_sha256)
        VALUES (
            requested_domain, requested_node, requested_epoch,
            requested_current_key_id, requested_current_public_key_sha256,
            requested_previous_key_id, requested_previous_public_key_sha256,
            requested_staged_next_key_id,
            requested_staged_next_public_key_sha256);
        RETURN TRUE;
    END IF;

    current_matches := record.current_key_id = requested_current_key_id
        AND record.current_public_key_sha256 = requested_current_public_key_sha256;
    previous_matches := record.previous_key_id IS NOT DISTINCT FROM requested_previous_key_id
        AND record.previous_public_key_sha256
            IS NOT DISTINCT FROM requested_previous_public_key_sha256;
    staged_matches := record.staged_next_key_id
            IS NOT DISTINCT FROM requested_staged_next_key_id
        AND record.staged_next_public_key_sha256
            IS NOT DISTINCT FROM requested_staged_next_public_key_sha256;

    -- The transition the configured identity asks for, or NULL when the
    -- configuration contradicts the recorded generation.
    IF record.epoch = requested_epoch THEN
        IF current_matches AND previous_matches AND staged_matches THEN
            transition := 'compatible';
        ELSIF current_matches AND previous_matches
              AND record.staged_next_key_id IS NULL
              AND requested_staged_next_key_id IS NOT NULL THEN
            transition := 'prepare';
        ELSIF current_matches AND staged_matches
              AND record.previous_key_id IS NOT NULL
              AND requested_previous_key_id IS NULL THEN
            transition := 'retire';
        END IF;
    ELSIF requested_epoch - 1 = record.epoch
          AND record.staged_next_key_id IS NOT DISTINCT FROM requested_current_key_id
          AND record.staged_next_public_key_sha256
              IS NOT DISTINCT FROM requested_current_public_key_sha256
          AND requested_previous_key_id IS NOT DISTINCT FROM record.current_key_id
          AND requested_previous_public_key_sha256
              IS NOT DISTINCT FROM record.current_public_key_sha256 THEN
        transition := 'activate';
    END IF;

    IF NOT requested_owns_node AND transition IS DISTINCT FROM 'prepare'
       AND transition IS DISTINCT FROM 'compatible' THEN
        -- A peer allowlist accepts a generation it cannot change when the
        -- recorded generation is the configured one, one step ahead of it,
        -- or one step behind it.
        configuration_compatible :=
            (record.epoch = requested_epoch AND current_matches
             AND (record.previous_key_id IS NULL OR requested_previous_key_id IS NULL
                  OR (record.previous_key_id = requested_previous_key_id
                      AND record.previous_public_key_sha256
                          IS NOT DISTINCT FROM requested_previous_public_key_sha256))
             AND (record.staged_next_key_id IS NULL
                  OR requested_staged_next_key_id IS NULL
                  OR (record.staged_next_key_id = requested_staged_next_key_id
                      AND record.staged_next_public_key_sha256
                          IS NOT DISTINCT FROM requested_staged_next_public_key_sha256)))
            OR (record.epoch - 1 = requested_epoch
                AND record.previous_key_id IS NOT DISTINCT FROM requested_current_key_id
                AND record.previous_public_key_sha256
                    IS NOT DISTINCT FROM requested_current_public_key_sha256
                AND requested_staged_next_key_id IS NOT DISTINCT FROM record.current_key_id
                AND requested_staged_next_public_key_sha256
                    IS NOT DISTINCT FROM record.current_public_key_sha256)
            OR (requested_epoch - 1 = record.epoch
                AND requested_previous_key_id IS NOT DISTINCT FROM record.current_key_id
                AND requested_previous_public_key_sha256
                    IS NOT DISTINCT FROM record.current_public_key_sha256
                AND record.staged_next_key_id IS NOT DISTINCT FROM requested_current_key_id
                AND record.staged_next_public_key_sha256
                    IS NOT DISTINCT FROM requested_current_public_key_sha256);
        IF COALESCE(configuration_compatible, FALSE) THEN
            transition := 'compatible';
        ELSE
            RETURN FALSE;
        END IF;
    END IF;

    IF transition IS NULL THEN
        RETURN FALSE;
    END IF;
    IF transition = 'compatible'
       OR (transition = 'retire' AND NOT requested_permit_retire) THEN
        RETURN TRUE;
    END IF;
    IF transition = 'retire' AND NOT EXISTS (
        SELECT 1 FROM cluster_node_instances AS instance
         WHERE instance.xmpp_domain = requested_domain
           AND instance.node_id = requested_node
           AND instance.lease_until > pg_catalog.clock_timestamp()
           AND instance.signing_key_id = record.current_key_id
           AND instance.signing_key_epoch = record.epoch
           AND record.updated_at
               <= pg_catalog.clock_timestamp() - INTERVAL '20 seconds'
    ) THEN
        RETURN FALSE;
    END IF;

    UPDATE cluster_key_deployments AS authority
       SET epoch = requested_epoch,
           current_key_id = requested_current_key_id,
           current_public_key_sha256 = requested_current_public_key_sha256,
           previous_key_id = requested_previous_key_id,
           previous_public_key_sha256 = requested_previous_public_key_sha256,
           staged_next_key_id = requested_staged_next_key_id,
           staged_next_public_key_sha256 = requested_staged_next_public_key_sha256,
           updated_at = pg_catalog.clock_timestamp()
     WHERE authority.xmpp_domain = requested_domain
       AND authority.node_id = requested_node;
    RETURN TRUE;
END;
$function$;

CREATE FUNCTION northstar_cluster_node_instance_claim(
    requested_domain TEXT,
    requested_node TEXT,
    requested_instance_uuid UUID,
    requested_signing_key_id TEXT,
    requested_signing_key_epoch BIGINT,
    requested_lease_seconds BIGINT
) RETURNS TABLE(instance_epoch BIGINT)
LANGUAGE plpgsql
AS $function$
DECLARE
    now_at TIMESTAMPTZ;
    current_epoch BIGINT;
    current_key TEXT;
    existing cluster_node_instances%ROWTYPE;
    claimed_epoch BIGINT;
    claimed_until TIMESTAMPTZ;
BEGIN
    IF requested_domain IS NULL OR requested_node IS NULL
       OR requested_instance_uuid IS NULL
       OR requested_instance_uuid = '00000000-0000-0000-0000-000000000000'::uuid
       OR requested_signing_key_id IS NULL OR requested_signing_key_epoch IS NULL
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 90 AND 3600 THEN
        RETURN;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(4741070036074865762);
    now_at := pg_catalog.clock_timestamp();
    SELECT authority.epoch, authority.current_key_id
      INTO current_epoch, current_key
      FROM cluster_key_deployments AS authority
     WHERE authority.xmpp_domain = requested_domain
       AND authority.node_id = requested_node
       FOR UPDATE;
    IF NOT FOUND OR current_epoch <> requested_signing_key_epoch
       OR current_key <> requested_signing_key_id THEN
        RETURN;
    END IF;

    SELECT * INTO existing FROM cluster_node_instances AS instance
     WHERE instance.xmpp_domain = requested_domain
       AND instance.node_id = requested_node
       FOR UPDATE;
    IF NOT FOUND THEN
        claimed_epoch := 1;
    ELSIF existing.instance_uuid = requested_instance_uuid
          AND existing.signing_key_id = requested_signing_key_id
          AND existing.signing_key_epoch = requested_signing_key_epoch THEN
        claimed_epoch := existing.instance_epoch;
    ELSIF existing.lease_until <= now_at
          AND existing.instance_epoch < 9223372036854775807 THEN
        claimed_epoch := existing.instance_epoch + 1;
    ELSE
        RETURN;
    END IF;

    claimed_until := now_at + requested_lease_seconds * INTERVAL '1 second';
    INSERT INTO cluster_node_instances AS instance(
        xmpp_domain, node_id, instance_uuid, instance_epoch,
        signing_key_id, signing_key_epoch, lease_until, updated_at)
    VALUES (
        requested_domain, requested_node, requested_instance_uuid, claimed_epoch,
        requested_signing_key_id, requested_signing_key_epoch, claimed_until, now_at)
    ON CONFLICT (xmpp_domain, node_id) DO UPDATE
       SET instance_uuid = EXCLUDED.instance_uuid,
           instance_epoch = EXCLUDED.instance_epoch,
           signing_key_id = EXCLUDED.signing_key_id,
           signing_key_epoch = EXCLUDED.signing_key_epoch,
           lease_until = EXCLUDED.lease_until,
           updated_at = EXCLUDED.updated_at;
    INSERT INTO cluster_node_instance_history(
        xmpp_domain, node_id, instance_uuid, instance_epoch,
        signing_key_id, signing_key_epoch, lease_until, operation)
    VALUES (
        requested_domain, requested_node, requested_instance_uuid, claimed_epoch,
        requested_signing_key_id, requested_signing_key_epoch, claimed_until,
        'claim');
    instance_epoch := claimed_epoch;
    RETURN NEXT;
END;
$function$;

CREATE FUNCTION northstar_cluster_node_instance_heartbeat(
    requested_domain TEXT,
    requested_node TEXT,
    requested_instance_uuid UUID,
    requested_instance_epoch BIGINT,
    requested_signing_key_id TEXT,
    requested_signing_key_epoch BIGINT,
    requested_lease_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $function$
BEGIN
    IF requested_domain IS NULL OR requested_node IS NULL
       OR requested_instance_uuid IS NULL OR requested_instance_epoch IS NULL
       OR requested_signing_key_id IS NULL OR requested_signing_key_epoch IS NULL
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 90 AND 3600 THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_node_instances AS instance
       SET lease_until = pg_catalog.clock_timestamp()
               + requested_lease_seconds * INTERVAL '1 second',
           updated_at = pg_catalog.clock_timestamp()
     WHERE instance.xmpp_domain = requested_domain
       AND instance.node_id = requested_node
       AND instance.instance_uuid = requested_instance_uuid
       AND instance.instance_epoch = requested_instance_epoch
       AND instance.signing_key_id = requested_signing_key_id
       AND instance.signing_key_epoch = requested_signing_key_epoch
       AND instance.lease_until > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$function$;

CREATE FUNCTION northstar_cluster_node_instance_release(
    requested_domain TEXT,
    requested_node TEXT,
    requested_instance_uuid UUID,
    requested_instance_epoch BIGINT,
    requested_signing_key_id TEXT,
    requested_signing_key_epoch BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $function$
DECLARE
    released_until TIMESTAMPTZ;
BEGIN
    IF requested_domain IS NULL OR requested_node IS NULL
       OR requested_instance_uuid IS NULL OR requested_instance_epoch IS NULL
       OR requested_signing_key_id IS NULL OR requested_signing_key_epoch IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_node_instances AS instance
       SET lease_until = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE instance.xmpp_domain = requested_domain
       AND instance.node_id = requested_node
       AND instance.instance_uuid = requested_instance_uuid
       AND instance.instance_epoch = requested_instance_epoch
       AND instance.signing_key_id = requested_signing_key_id
       AND instance.signing_key_epoch = requested_signing_key_epoch
    RETURNING instance.lease_until INTO released_until;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO cluster_node_instance_history(
        xmpp_domain, node_id, instance_uuid, instance_epoch,
        signing_key_id, signing_key_epoch, lease_until, operation)
    VALUES (
        requested_domain, requested_node, requested_instance_uuid,
        requested_instance_epoch, requested_signing_key_id,
        requested_signing_key_epoch, released_until, 'release');
    RETURN TRUE;
END;
$function$;

DO $pin_cluster_authority_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'cluster authority capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_cluster_key_authority_lock(text,text,int8,text,text,bool)',
        'northstar_cluster_node_instance_lock(text,text,uuid,int8,text,int8,bool)',
        'northstar_cluster_key_deployment_reconcile(text,text,int8,text,text,text,text,text,text,bool,bool)',
        'northstar_cluster_node_instance_claim(text,text,uuid,text,int8,int8)',
        'northstar_cluster_node_instance_heartbeat(text,text,uuid,int8,text,int8,int8)',
        'northstar_cluster_node_instance_release(text,text,uuid,int8,text,int8)'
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
$pin_cluster_authority_capabilities$;
