-- Move deployment capacity reconciliation behind one capability (database
-- role split, deployment control slice three).
--
-- Runtime rewrote deployment_capacity_limits, deployment_capacity_shards,
-- deployment_capacity_allocations and deployment_account_capacity with
-- arbitrary SQL during startup reconciliation and took FOR UPDATE on the
-- limits row. A caller with arbitrary runtime SQL could therefore raise any
-- shard budget, drop an allocation or zero an account counter outside the
-- reconciliation rules, and so lift every deployment-wide and per-account
-- ceiling the 0090 triggers enforce.
--
-- The whole startup reconciliation now runs inside the SECURITY DEFINER
-- capability below, owned by the migration role, with search_path pinned and
-- EXECUTE granted only to runtime by the capability manifest. Runtime keeps
-- SELECT on the four tables and loses INSERT, UPDATE and DELETE. Ordinary
-- creates and deletes keep using the 0090 triggers and the 0114 session
-- capabilities, which already run as the table owner.
--
-- Conventions, as in the earlier slices: invalid input (a NULL, an epoch below
-- one or a limit below one, which the 0090 checks would reject) returns the
-- empty set. A precondition failure (an epoch that does not advance by exactly
-- one, a limit below authoritative usage, a persisted shard the new budget
-- cannot hold, a full shard during backfill or a corrupt protected charge)
-- returns one 'refused' row carrying the reason, and every write the call made
-- is rolled back first. On success the call returns the live-session
-- allocations it added and removed and the expired leases it deleted, so the
-- caller can check the protected SM retention projection, and then one
-- 'consistent' or 'reconciled' row.
--
-- Invariants the capability keeps:
--   * it takes the startup advisory lock (1314079572,3) and the 0114
--     reconcile table lock (SHARE ROW EXCLUSIVE on the authoritative and ledger
--     tables) before it reads or counts anything, so every usage count and
--     per-account maximum is checked under the same lock that blocks every
--     runtime create and delete;
--   * the epoch rules run in the database: bootstrap adopts epoch 1, an epoch
--     never moves backwards, the same epoch must carry the same values, and a
--     change advances the epoch by exactly one;
--   * a healthy peer that finds the committed epoch and consistent ledgers
--     writes nothing beyond the expired-lease cleanup it always did;
--   * shards and owners charged by a protected SM binding (one whose expired
--     lease is still held for resume) are never recomputed from aggregates,
--     only adjusted by exact known removals, and a protected lease is never
--     deleted or re-acquired;
--   * existing allocation placement is never re-hashed.
--
-- Residual, recorded in KNOWN_ISSUES ARCH-DB-ROLE: the requested epoch and
-- limits come from runtime configuration, as the 0209 retention limits do, so
-- a compromised runtime can install the next epoch with larger limits. It
-- cannot skip the epoch rules or set a limit below authoritative usage.

CREATE FUNCTION northstar_deployment_capacity_reconcile(
    requested_epoch BIGINT,requested_accounts BIGINT,requested_muc_rooms BIGINT,
    requested_muc_rooms_per_owner BIGINT,requested_live_sessions BIGINT,
    requested_sessions_per_account BIGINT,requested_resumable_sessions BIGINT
) RETURNS TABLE(
    change_kind TEXT,change_entity UUID,change_owner UUID,change_shard SMALLINT,
    change_allocated_at TIMESTAMPTZ,change_detail TEXT
)
LANGUAGE plpgsql
AS $function$
DECLARE
    current_limits deployment_capacity_limits%ROWTYPE;
    protected_ids UUID[] := ARRAY[]::UUID[];
    protected_shards SMALLINT[] := ARRAY[]::SMALLINT[];
    protected_owners UUID[] := ARRAY[]::UUID[];
    added_ids UUID[] := ARRAY[]::UUID[];
    added_shards SMALLINT[] := ARRAY[]::SMALLINT[];
    added_at TIMESTAMPTZ[] := ARRAY[]::TIMESTAMPTZ[];
    removed_ids UUID[] := ARRAY[]::UUID[];
    removed_shards SMALLINT[] := ARRAY[]::SMALLINT[];
    removed_at TIMESTAMPTZ[] := ARRAY[]::TIMESTAMPTZ[];
    deleted_ids UUID[] := ARRAY[]::UUID[];
    deleted_owners UUID[] := ARRAY[]::UUID[];
    outcome TEXT;
    refusal TEXT;
    missing_ids UUID[];
    entity UUID;
    allocation_shard SMALLINT;
    allocation_created TIMESTAMPTZ;
    deleted_count BIGINT;
    affected BIGINT;
    next_epoch BIGINT;
    reconciliation_required BOOLEAN;
    consistent BOOLEAN;
    usage_accounts BIGINT;
    usage_rooms BIGINT;
    usage_live BIGINT;
    usage_sm BIGINT;
    owner_max BIGINT;
    live_account_max BIGINT;
    sm_account_max BIGINT;
    removal RECORD;
    bad_shard RECORD;
    backfill_kind TEXT;
BEGIN
    IF requested_epoch IS NULL OR requested_accounts IS NULL
       OR requested_muc_rooms IS NULL OR requested_muc_rooms_per_owner IS NULL
       OR requested_live_sessions IS NULL OR requested_sessions_per_account IS NULL
       OR requested_resumable_sessions IS NULL
       OR requested_epoch < 1 OR requested_accounts < 1 OR requested_muc_rooms < 1
       OR requested_muc_rooms_per_owner < 1 OR requested_live_sessions < 1
       OR requested_sessions_per_account < 1 OR requested_resumable_sessions < 1 THEN
        RETURN;
    END IF;

    -- Same gate and table lock as every earlier startup reconciliation and as
    -- the expired-lease reaper; runtime creates and deletes wait on it.
    PERFORM pg_catalog.pg_advisory_xact_lock(1314079572,3);
    PERFORM northstar_session_capacity_reconcile_lock();

    BEGIN
        SELECT COALESCE(pg_catalog.array_agg(lease.lease_id ORDER BY lease.lease_id),
                        ARRAY[]::UUID[])
          INTO protected_ids
          FROM deployment_session_leases lease
         WHERE lease.lease_until<=pg_catalog.transaction_timestamp()
           AND northstar_session_recovery_retention(
                 lease.lease_id,pg_catalog.transaction_timestamp())
               IN ('opportunity','resume_claim');
        IF EXISTS(
            SELECT 1 FROM deployment_session_leases lease
             WHERE lease.lease_id=ANY(protected_ids)
               AND NOT EXISTS(
                   SELECT 1 FROM deployment_capacity_allocations allocation
                    WHERE allocation.resource_kind='live_session'
                      AND allocation.entity_id=lease.lease_id)
        ) THEN
            RAISE EXCEPTION 'protected SM binding is missing its existing allocation'
                USING ERRCODE='NSC01';
        END IF;
        SELECT COALESCE(pg_catalog.array_agg(DISTINCT allocation.shard),ARRAY[]::SMALLINT[])
          INTO protected_shards
          FROM deployment_capacity_allocations allocation
         WHERE allocation.resource_kind='live_session'
           AND allocation.entity_id=ANY(protected_ids);
        SELECT COALESCE(pg_catalog.array_agg(DISTINCT lease.user_id),ARRAY[]::UUID[])
          INTO protected_owners
          FROM deployment_session_leases lease
         WHERE lease.lease_id=ANY(protected_ids);

        -- Expired, unprotected leases are removed below. Their DELETE trigger
        -- needs an exact allocation and owner counter, so repair only that
        -- doomed subset first. The temporary headroom is replaced by the hard
        -- budgets later in this call, or rolled back with every other write.
        UPDATE deployment_capacity_shards s
           SET used=q.used,capacity=GREATEST(s.capacity,q.used)
          FROM (
              SELECT s2.shard,pg_catalog.count(a.entity_id)::BIGINT AS used
                FROM deployment_capacity_shards s2
                LEFT JOIN deployment_capacity_allocations a
                  ON a.resource_kind='live_session' AND a.shard=s2.shard
               WHERE s2.resource_kind='live_session'
               GROUP BY s2.shard
          ) q
         WHERE s.resource_kind='live_session' AND s.shard=q.shard
           AND NOT (s.shard=ANY(protected_shards));
        SELECT COALESCE(pg_catalog.array_agg(lease.lease_id ORDER BY lease.lease_id),
                        ARRAY[]::UUID[])
          INTO missing_ids
          FROM deployment_session_leases lease
         WHERE lease.lease_until<=pg_catalog.transaction_timestamp()
           AND northstar_session_recovery_retention(
                 lease.lease_id,pg_catalog.transaction_timestamp())='none'
           AND NOT EXISTS(
               SELECT 1 FROM deployment_capacity_allocations allocation
                WHERE allocation.resource_kind='live_session'
                  AND allocation.entity_id=lease.lease_id);
        IF pg_catalog.cardinality(missing_ids) > 0 THEN
            UPDATE deployment_capacity_shards
               SET capacity=used+pg_catalog.cardinality(missing_ids)
             WHERE resource_kind='live_session';
            FOREACH entity IN ARRAY missing_ids LOOP
                IF entity=ANY(protected_ids) THEN
                    RAISE EXCEPTION 'protected SM allocation cannot be repaired before cleanup'
                        USING ERRCODE='NSC01';
                END IF;
                IF northstar_capacity_acquire('live_session',entity) IS NULL THEN
                    RAISE EXCEPTION 'could not restore expired live-session allocation % before cleanup',
                        entity USING ERRCODE='NSC01';
                END IF;
                SELECT allocation.shard,allocation.created_at
                  INTO allocation_shard,allocation_created
                  FROM deployment_capacity_allocations allocation
                 WHERE allocation.resource_kind='live_session' AND allocation.entity_id=entity;
                added_ids := added_ids || entity;
                added_shards := added_shards || allocation_shard;
                added_at := added_at || allocation_created;
            END LOOP;
        END IF;
        DELETE FROM deployment_account_capacity
         WHERE resource_kind='live_session' AND NOT (owner_id=ANY(protected_owners));
        INSERT INTO deployment_account_capacity(resource_kind,owner_id,used)
        SELECT 'live_session',lease.user_id,pg_catalog.count(*)
          FROM deployment_session_leases lease
         WHERE NOT (lease.user_id=ANY(protected_owners))
         GROUP BY lease.user_id;

        -- Record the exact doomed set, then delete it with the 0157 reaper,
        -- which uses the same transaction timestamp and classifier.
        FOR removal IN
            SELECT lease.lease_id,lease.user_id,allocation.shard,allocation.created_at
              FROM deployment_session_leases lease
              JOIN deployment_capacity_allocations allocation
                ON allocation.resource_kind='live_session'
               AND allocation.entity_id=lease.lease_id
             WHERE lease.lease_until<=pg_catalog.transaction_timestamp()
               AND northstar_session_recovery_retention(
                     lease.lease_id,pg_catalog.transaction_timestamp())='none'
             ORDER BY lease.lease_id
        LOOP
            IF removal.lease_id=ANY(protected_ids) THEN
                RAISE EXCEPTION 'protected SM lease entered D' USING ERRCODE='NSC01';
            END IF;
            deleted_ids := deleted_ids || removal.lease_id;
            deleted_owners := deleted_owners || removal.user_id;
            removed_ids := removed_ids || removal.lease_id;
            removed_shards := removed_shards || removal.shard;
            removed_at := removed_at || removal.created_at;
        END LOOP;
        deleted_count := northstar_session_delete_expired_live_leases();
        IF deleted_count <> pg_catalog.cardinality(deleted_ids)
           OR EXISTS(SELECT 1 FROM deployment_session_leases lease
                      WHERE lease.lease_id=ANY(deleted_ids)) THEN
            RAISE EXCEPTION 'startup reaper deleted a different exact doomed set'
                USING ERRCODE='NSC01';
        END IF;

        SELECT limits.* INTO current_limits
          FROM deployment_capacity_limits limits WHERE limits.singleton FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'deployment capacity limits row is missing' USING ERRCODE='NSC01';
        END IF;
        IF current_limits.configuration_epoch=0 THEN
            IF requested_epoch<>1 THEN
                RAISE EXCEPTION 'DEPLOYMENT_CAPACITY_EPOCH must adopt bootstrap authority at epoch 1 (configured=%)',
                    requested_epoch USING ERRCODE='NSC01';
            END IF;
        ELSIF requested_epoch<current_limits.configuration_epoch THEN
            RAISE EXCEPTION 'DEPLOYMENT_CAPACITY_EPOCH % is older than PostgreSQL authority epoch %',
                requested_epoch,current_limits.configuration_epoch USING ERRCODE='NSC01';
        ELSIF requested_epoch=current_limits.configuration_epoch THEN
            IF (requested_accounts,requested_muc_rooms,requested_muc_rooms_per_owner,
                requested_live_sessions,requested_sessions_per_account,
                requested_resumable_sessions)
               IS DISTINCT FROM
               (current_limits.account_limit,current_limits.muc_room_limit,
                current_limits.muc_rooms_per_owner_limit,current_limits.live_session_limit,
                current_limits.sessions_per_account_limit,
                current_limits.resumable_session_limit) THEN
                RAISE EXCEPTION 'deployment capacity values differ at PostgreSQL authority epoch %; use the authority values on every node or increment DEPLOYMENT_CAPACITY_EPOCH once',
                    requested_epoch USING ERRCODE='NSC01';
            END IF;
        ELSE
            IF current_limits.configuration_epoch=9223372036854775807 THEN
                RAISE EXCEPTION 'PostgreSQL deployment capacity authority epoch is exhausted'
                    USING ERRCODE='NSC01';
            END IF;
            next_epoch := current_limits.configuration_epoch+1;
            IF requested_epoch<>next_epoch THEN
                RAISE EXCEPTION 'DEPLOYMENT_CAPACITY_EPOCH must advance by exactly one (database=%, configured=%)',
                    current_limits.configuration_epoch,requested_epoch USING ERRCODE='NSC01';
            END IF;
        END IF;
        reconciliation_required :=
            (requested_epoch,requested_accounts,requested_muc_rooms,
             requested_muc_rooms_per_owner,requested_live_sessions,
             requested_sessions_per_account,requested_resumable_sessions)
            IS DISTINCT FROM
            (current_limits.configuration_epoch,current_limits.account_limit,
             current_limits.muc_room_limit,current_limits.muc_rooms_per_owner_limit,
             current_limits.live_session_limit,current_limits.sessions_per_account_limit,
             current_limits.resumable_session_limit);

        IF NOT reconciliation_required THEN
            -- Side-effect-free audit of the ledgers that runtime mutations keep
            -- atomic. A healthy peer stops here without a repair write.
            WITH requested_limits(resource_kind,requested_limit) AS (
                VALUES ('account'::TEXT,requested_accounts),
                       ('muc_room'::TEXT,requested_muc_rooms),
                       ('live_session'::TEXT,requested_live_sessions),
                       ('sm_session'::TEXT,requested_resumable_sessions)
            ), expected_shards AS (
                SELECT requested_limits.resource_kind,shards.shard::SMALLINT AS shard,
                       (requested_limits.requested_limit/64)
                         + CASE WHEN shards.shard<(requested_limits.requested_limit%64)
                                THEN 1 ELSE 0 END AS capacity
                  FROM requested_limits
                  CROSS JOIN pg_catalog.generate_series(0,63) AS shards(shard)
            ), expected_entities(resource_kind,entity_id) AS (
                SELECT 'account'::TEXT,id FROM users
                UNION ALL
                SELECT 'muc_room'::TEXT,id FROM muc_rooms WHERE destroyed_at IS NULL
                UNION ALL
                SELECT 'live_session'::TEXT,lease_id FROM deployment_session_leases
                UNION ALL
                SELECT 'sm_session'::TEXT,id FROM sm_resume_sessions
            ), actual_entities(resource_kind,entity_id) AS (
                SELECT resource_kind,entity_id FROM deployment_capacity_allocations
            ), expected_counters(resource_kind,owner_id,used) AS (
                SELECT 'muc_room'::TEXT,owner_id,pg_catalog.count(*)::BIGINT FROM muc_rooms
                 WHERE destroyed_at IS NULL AND owner_id IS NOT NULL GROUP BY owner_id
                UNION ALL
                SELECT 'live_session'::TEXT,user_id,pg_catalog.count(*)::BIGINT
                  FROM deployment_session_leases GROUP BY user_id
                UNION ALL
                SELECT 'sm_session'::TEXT,user_id,pg_catalog.count(*)::BIGINT
                  FROM sm_resume_sessions GROUP BY user_id
            ), actual_counters(resource_kind,owner_id,used) AS (
                SELECT resource_kind,owner_id,used FROM deployment_account_capacity
                 WHERE resource_kind IN ('muc_room','live_session','sm_session')
            )
            SELECT (SELECT pg_catalog.count(*)=256 FROM deployment_capacity_shards)
               AND NOT EXISTS(
                   SELECT 1 FROM expected_shards expected
                    FULL OUTER JOIN deployment_capacity_shards actual
                      ON actual.resource_kind=expected.resource_kind
                     AND actual.shard=expected.shard
                    WHERE actual.resource_kind IS NULL OR expected.resource_kind IS NULL
                       OR actual.capacity<>expected.capacity)
               AND NOT EXISTS(
                   SELECT 1 FROM deployment_capacity_shards shard_row
                    WHERE shard_row.used<>(
                       SELECT pg_catalog.count(*) FROM deployment_capacity_allocations allocation
                        WHERE allocation.resource_kind=shard_row.resource_kind
                          AND allocation.shard=shard_row.shard))
               AND NOT EXISTS(
                   SELECT resource_kind,entity_id FROM expected_entities
                   EXCEPT SELECT resource_kind,entity_id FROM actual_entities)
               AND NOT EXISTS(
                   SELECT resource_kind,entity_id FROM actual_entities
                   EXCEPT SELECT resource_kind,entity_id FROM expected_entities)
               AND NOT EXISTS(
                   SELECT 1 FROM deployment_session_leases lease
                    WHERE lease.lease_until<=pg_catalog.transaction_timestamp()
                      AND northstar_session_recovery_retention(
                            lease.lease_id,pg_catalog.transaction_timestamp())='none')
               AND NOT EXISTS(
                   SELECT resource_kind,owner_id,used FROM expected_counters
                   EXCEPT SELECT resource_kind,owner_id,used FROM actual_counters)
               AND NOT EXISTS(
                   SELECT resource_kind,owner_id,used FROM actual_counters
                   EXCEPT SELECT resource_kind,owner_id,used FROM expected_counters)
              INTO consistent;
        ELSE
            consistent := FALSE;
        END IF;

        IF consistent THEN
            outcome := 'consistent';
        ELSE
            -- Every count below runs under the reconcile table lock taken above.
            SELECT (SELECT pg_catalog.count(*) FROM users),
                   (SELECT pg_catalog.count(*) FROM muc_rooms WHERE destroyed_at IS NULL),
                   (SELECT pg_catalog.count(*) FROM deployment_session_leases),
                   (SELECT pg_catalog.count(*) FROM sm_resume_sessions)
              INTO usage_accounts,usage_rooms,usage_live,usage_sm;
            IF usage_accounts>requested_accounts OR usage_rooms>requested_muc_rooms
               OR usage_live>requested_live_sessions
               OR usage_sm>requested_resumable_sessions THEN
                RAISE EXCEPTION 'configured deployment capacity is below authoritative usage (accounts %/%, rooms %/%, live sessions %/%, SM sessions %/%)',
                    usage_accounts,requested_accounts,usage_rooms,requested_muc_rooms,
                    usage_live,requested_live_sessions,usage_sm,requested_resumable_sessions
                    USING ERRCODE='NSC01';
            END IF;
            SELECT COALESCE(pg_catalog.max(n),0) INTO owner_max FROM (
                SELECT pg_catalog.count(*) AS n FROM muc_rooms
                 WHERE destroyed_at IS NULL AND owner_id IS NOT NULL GROUP BY owner_id) q;
            SELECT COALESCE(pg_catalog.max(n),0) INTO live_account_max FROM (
                SELECT pg_catalog.count(*) AS n FROM deployment_session_leases
                 GROUP BY user_id) q;
            SELECT COALESCE(pg_catalog.max(n),0) INTO sm_account_max FROM (
                SELECT pg_catalog.count(*) AS n FROM sm_resume_sessions
                 GROUP BY user_id) q;
            IF owner_max>requested_muc_rooms_per_owner
               OR live_account_max>requested_sessions_per_account
               OR sm_account_max>requested_sessions_per_account THEN
                RAISE EXCEPTION 'configured per-account capacity is below authoritative usage (rooms %/%, live sessions %/%, SM sessions %/%)',
                    owner_max,requested_muc_rooms_per_owner,
                    live_account_max,requested_sessions_per_account,
                    sm_account_max,requested_sessions_per_account
                    USING ERRCODE='NSC01';
            END IF;

            -- Remove only allocations whose authoritative object is gone.
            -- Raw allocation deletes have no release trigger, so protected
            -- shards take the exact known removals and nothing else.
            FOR removal IN
                DELETE FROM deployment_capacity_allocations a WHERE
                     (a.resource_kind='account' AND NOT EXISTS(
                         SELECT 1 FROM users u WHERE u.id=a.entity_id))
                  OR (a.resource_kind='muc_room' AND NOT EXISTS(
                         SELECT 1 FROM muc_rooms r
                          WHERE r.id=a.entity_id AND r.destroyed_at IS NULL))
                  OR (a.resource_kind='live_session' AND NOT EXISTS(
                         SELECT 1 FROM deployment_session_leases s
                          WHERE s.lease_id=a.entity_id))
                  OR (a.resource_kind='sm_session' AND NOT EXISTS(
                         SELECT 1 FROM sm_resume_sessions s WHERE s.id=a.entity_id))
                RETURNING a.resource_kind,a.entity_id,a.shard,a.created_at
            LOOP
                IF removal.resource_kind='live_session' THEN
                    IF removal.entity_id=ANY(protected_ids)
                       OR removal.entity_id=ANY(removed_ids) THEN
                        RAISE EXCEPTION 'protected or already removed SM allocation entered orphan cleanup'
                            USING ERRCODE='NSC01';
                    END IF;
                    removed_ids := removed_ids || removal.entity_id;
                    removed_shards := removed_shards || removal.shard;
                    removed_at := removed_at || removal.created_at;
                    IF removal.shard=ANY(protected_shards) THEN
                        UPDATE deployment_capacity_shards SET used=used-1
                         WHERE resource_kind='live_session' AND shard=removal.shard
                           AND used>=1;
                        IF NOT FOUND THEN
                            RAISE EXCEPTION 'protected SM orphan-release charge is corrupt'
                                USING ERRCODE='NSC01';
                        END IF;
                    END IF;
                END IF;
            END LOOP;
            UPDATE deployment_capacity_shards s
               SET used=COALESCE(q.used,0),capacity=GREATEST(s.capacity,COALESCE(q.used,0))
              FROM (
                  SELECT kinds.resource_kind,kinds.shard,
                         pg_catalog.count(a.entity_id)::BIGINT AS used
                    FROM deployment_capacity_shards kinds
                    LEFT JOIN deployment_capacity_allocations a
                      ON a.resource_kind=kinds.resource_kind AND a.shard=kinds.shard
                   GROUP BY kinds.resource_kind,kinds.shard
              ) q
             WHERE s.resource_kind=q.resource_kind AND s.shard=q.shard
               AND NOT (s.resource_kind='live_session' AND s.shard=ANY(protected_shards));

            -- Install the exact hard budgets before backfilling, after
            -- refusing the first persisted placement they cannot hold.
            WITH requested_limits(resource_kind,requested_limit) AS (
                VALUES ('account'::TEXT,requested_accounts),
                       ('muc_room'::TEXT,requested_muc_rooms),
                       ('live_session'::TEXT,requested_live_sessions),
                       ('sm_session'::TEXT,requested_resumable_sessions)
            ), desired AS (
                SELECT requested_limits.resource_kind,shards.shard::SMALLINT AS shard,
                       (requested_limits.requested_limit/64)
                         + CASE WHEN shards.shard<(requested_limits.requested_limit%64)
                                THEN 1 ELSE 0 END AS hard_budget
                  FROM requested_limits
                  CROSS JOIN pg_catalog.generate_series(0,63) AS shards(shard)
            )
            SELECT existing.resource_kind,existing.shard,existing.used,desired.hard_budget
              INTO bad_shard
              FROM deployment_capacity_shards existing
              JOIN desired ON desired.resource_kind=existing.resource_kind
                          AND desired.shard=existing.shard
             WHERE existing.used>desired.hard_budget
             ORDER BY existing.resource_kind,existing.shard
             LIMIT 1;
            IF FOUND THEN
                RAISE EXCEPTION 'configured % capacity cannot represent persisted shard %: usage %, hard budget %; raise the limit/epoch or perform a staged offline rebalance',
                    bad_shard.resource_kind,bad_shard.shard,bad_shard.used,bad_shard.hard_budget
                    USING ERRCODE='NSC01';
            END IF;
            WITH requested_limits(resource_kind,requested_limit) AS (
                VALUES ('account'::TEXT,requested_accounts),
                       ('muc_room'::TEXT,requested_muc_rooms),
                       ('live_session'::TEXT,requested_live_sessions),
                       ('sm_session'::TEXT,requested_resumable_sessions)
            ), desired AS (
                SELECT requested_limits.resource_kind,shards.shard::SMALLINT AS shard,
                       (requested_limits.requested_limit/64)
                         + CASE WHEN shards.shard<(requested_limits.requested_limit%64)
                                THEN 1 ELSE 0 END AS hard_budget
                  FROM requested_limits
                  CROSS JOIN pg_catalog.generate_series(0,63) AS shards(shard)
            )
            UPDATE deployment_capacity_shards existing
               SET capacity=desired.hard_budget
              FROM desired
             WHERE existing.resource_kind=desired.resource_kind
               AND existing.shard=desired.shard;
            GET DIAGNOSTICS affected = ROW_COUNT;
            IF affected<>256 THEN
                RAISE EXCEPTION 'deployment capacity shard matrix is incomplete during reconciliation (updated=%, expected=256)',
                    affected USING ERRCODE='NSC01';
            END IF;

            IF EXISTS(
                SELECT 1 FROM deployment_session_leases lease
                 WHERE lease.lease_until<=pg_catalog.transaction_timestamp()
                   AND northstar_session_recovery_retention(
                         lease.lease_id,pg_catalog.transaction_timestamp())<>'none'
                   AND NOT EXISTS(
                       SELECT 1 FROM deployment_capacity_allocations allocation
                        WHERE allocation.resource_kind='live_session'
                          AND allocation.entity_id=lease.lease_id)
            ) THEN
                RAISE EXCEPTION 'protected SM allocation cannot enter general backfill'
                    USING ERRCODE='NSC01';
            END IF;

            FOREACH backfill_kind IN ARRAY '{account,muc_room,live_session,sm_session}'::TEXT[]
            LOOP
                IF backfill_kind='account' THEN
                    SELECT COALESCE(pg_catalog.array_agg(u.id ORDER BY u.id),ARRAY[]::UUID[])
                      INTO missing_ids FROM users u
                     WHERE NOT EXISTS(SELECT 1 FROM deployment_capacity_allocations a
                                       WHERE a.resource_kind='account' AND a.entity_id=u.id);
                ELSIF backfill_kind='muc_room' THEN
                    SELECT COALESCE(pg_catalog.array_agg(r.id ORDER BY r.id),ARRAY[]::UUID[])
                      INTO missing_ids FROM muc_rooms r
                     WHERE r.destroyed_at IS NULL
                       AND NOT EXISTS(SELECT 1 FROM deployment_capacity_allocations a
                                       WHERE a.resource_kind='muc_room' AND a.entity_id=r.id);
                ELSIF backfill_kind='live_session' THEN
                    SELECT COALESCE(pg_catalog.array_agg(s.lease_id ORDER BY s.lease_id),
                                    ARRAY[]::UUID[])
                      INTO missing_ids FROM deployment_session_leases s
                     WHERE NOT EXISTS(SELECT 1 FROM deployment_capacity_allocations a
                                       WHERE a.resource_kind='live_session'
                                         AND a.entity_id=s.lease_id);
                ELSE
                    SELECT COALESCE(pg_catalog.array_agg(s.id ORDER BY s.id),ARRAY[]::UUID[])
                      INTO missing_ids FROM sm_resume_sessions s
                     WHERE NOT EXISTS(SELECT 1 FROM deployment_capacity_allocations a
                                       WHERE a.resource_kind='sm_session' AND a.entity_id=s.id);
                END IF;
                FOREACH entity IN ARRAY missing_ids LOOP
                    IF backfill_kind='live_session' AND entity=ANY(protected_ids) THEN
                        RAISE EXCEPTION 'protected SM allocation cannot be reacquired'
                            USING ERRCODE='NSC01';
                    END IF;
                    IF northstar_capacity_acquire(backfill_kind,entity) IS NULL THEN
                        RAISE EXCEPTION 'deployment % capacity is full while backfilling authoritative entity %',
                            backfill_kind,entity USING ERRCODE='NSC01';
                    END IF;
                    IF backfill_kind='live_session' THEN
                        IF entity=ANY(added_ids) THEN
                            RAISE EXCEPTION 'live-session allocation was acquired twice during startup'
                                USING ERRCODE='NSC01';
                        END IF;
                        SELECT allocation.shard,allocation.created_at
                          INTO allocation_shard,allocation_created
                          FROM deployment_capacity_allocations allocation
                         WHERE allocation.resource_kind='live_session'
                           AND allocation.entity_id=entity;
                        added_ids := added_ids || entity;
                        added_shards := added_shards || allocation_shard;
                        added_at := added_at || allocation_created;
                    END IF;
                END LOOP;
            END LOOP;
            IF EXISTS(
                SELECT 1 FROM deployment_capacity_shards s
                 WHERE s.used<>(
                     SELECT pg_catalog.count(*) FROM deployment_capacity_allocations a
                      WHERE a.resource_kind=s.resource_kind AND a.shard=s.shard)
            ) THEN
                RAISE EXCEPTION 'deployment capacity shard accounting diverged during reconciliation'
                    USING ERRCODE='NSC01';
            END IF;

            -- Rebuild per-account counters; protected live-session owners keep
            -- their prevalidated counters.
            DELETE FROM deployment_account_capacity
             WHERE NOT (resource_kind='live_session' AND owner_id=ANY(protected_owners));
            INSERT INTO deployment_account_capacity(resource_kind,owner_id,used)
            SELECT 'muc_room',owner_id,pg_catalog.count(*) FROM muc_rooms
             WHERE destroyed_at IS NULL AND owner_id IS NOT NULL GROUP BY owner_id;
            INSERT INTO deployment_account_capacity(resource_kind,owner_id,used)
            SELECT 'live_session',user_id,pg_catalog.count(*) FROM deployment_session_leases
             WHERE NOT (user_id=ANY(protected_owners)) GROUP BY user_id;
            INSERT INTO deployment_account_capacity(resource_kind,owner_id,used)
            SELECT 'sm_session',user_id,pg_catalog.count(*) FROM sm_resume_sessions
             GROUP BY user_id;

            UPDATE deployment_capacity_limits SET
                configuration_epoch=requested_epoch,account_limit=requested_accounts,
                muc_room_limit=requested_muc_rooms,
                muc_rooms_per_owner_limit=requested_muc_rooms_per_owner,
                live_session_limit=requested_live_sessions,
                sessions_per_account_limit=requested_sessions_per_account,
                resumable_session_limit=requested_resumable_sessions,
                configured_at=pg_catalog.clock_timestamp()
             WHERE singleton;
            outcome := 'reconciled';
        END IF;
    EXCEPTION WHEN SQLSTATE 'NSC01' THEN
        -- The block's subtransaction has already undone every write above.
        GET STACKED DIAGNOSTICS refusal = MESSAGE_TEXT;
        change_kind := 'refused';
        change_entity := NULL;
        change_owner := NULL;
        change_shard := NULL;
        change_allocated_at := NULL;
        change_detail := refusal;
        RETURN NEXT;
        RETURN;
    END;

    RETURN QUERY
        SELECT 'added'::TEXT,a.id,NULL::UUID,a.shard,a.created,NULL::TEXT
          FROM unnest(added_ids,added_shards,added_at) AS a(id,shard,created);
    RETURN QUERY
        SELECT 'removed'::TEXT,r.id,NULL::UUID,r.shard,r.created,NULL::TEXT
          FROM unnest(removed_ids,removed_shards,removed_at) AS r(id,shard,created);
    RETURN QUERY
        SELECT 'deleted'::TEXT,d.id,d.owner,NULL::SMALLINT,NULL::TIMESTAMPTZ,NULL::TEXT
          FROM unnest(deleted_ids,deleted_owners) AS d(id,owner);
    change_kind := outcome;
    change_entity := NULL;
    change_owner := NULL;
    change_shard := NULL;
    change_allocated_at := NULL;
    change_detail := NULL;
    RETURN NEXT;
END;
$function$;

DO $pin_deployment_capacity_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'deployment capacity capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_deployment_capacity_reconcile(int8,int8,int8,int8,int8,int8,int8)'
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
$pin_deployment_capacity_capabilities$;
