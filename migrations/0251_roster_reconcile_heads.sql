-- Roster and subscription reconcile: one bounded read that lets a node
-- notice a lost cross-node roster push or subscription request for its
-- local resources (ARCH-CLU-VOLATILE; design in
-- docs/architecture/cluster-reliability.zh-TW.md, 4.2, slice 2).
--
-- A roster push or a subscription request to a resource on another node
-- is a request/ACK Redis envelope. The roster journal and the pending
-- request rows are already durable, but a resource only noticed a lost
-- roster push when the next push arrived, and a lost request only showed
-- up at its next login.
--
-- The node's roster-reconcile worker reads, every 30 seconds and for at
-- most 512 local accounts per call, each account's roster version and a
-- summary of its pending subscription requests that are at least 60
-- seconds old (by the database clock). A cluster envelope expires 10
-- seconds after it is issued and is accepted for 5 more seconds of clock
-- skew, so a live copy of such a request has either arrived or is gone;
-- replaying it then cannot race a late live copy. The worker repairs a
-- roster cursor that stays behind and replays aged requests through the
-- existing pending replay, which deduplicates per resource.
--
-- No table or grant changes. The function returns nothing for an account
-- whose authentication generation changed or that is disabled.

CREATE FUNCTION northstar_roster_reconcile_heads(
    requested_accounts UUID[],
    requested_generations BIGINT[]
) RETURNS TABLE (
    account_id UUID,
    auth_generation BIGINT,
    roster_version BIGINT,
    aged_pending INTEGER,
    aged_newest TIMESTAMPTZ,
    aged_before TIMESTAMPTZ
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
AS $northstar_roster_reconcile_heads$
DECLARE
    cutoff TIMESTAMPTZ := pg_catalog.statement_timestamp()
        - pg_catalog.make_interval(secs => 60);
BEGIN
    IF requested_accounts IS NULL OR requested_generations IS NULL
       OR pg_catalog.cardinality(requested_accounts) > 512
       OR pg_catalog.cardinality(requested_accounts)
          <> pg_catalog.cardinality(requested_generations) THEN
        RAISE EXCEPTION 'roster reconcile heads take at most 512 accounts with their generations'
            USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    WITH requested AS (
        SELECT DISTINCT request.account_id, request.generation
          FROM ROWS FROM (
                   pg_catalog.unnest(requested_accounts),
                   pg_catalog.unnest(requested_generations)
               ) AS request(account_id, generation)
         WHERE request.account_id IS NOT NULL
           AND request.generation IS NOT NULL
    ),
    pending AS (
        SELECT hosted.recipient_id, hosted.created_at
          FROM pending_presence_subscriptions hosted
          JOIN requested ON requested.account_id = hosted.recipient_id
         WHERE hosted.created_at <= cutoff
        UNION ALL
        SELECT federated.recipient_id, federated.created_at
          FROM federated_presence_pending federated
          JOIN requested ON requested.account_id = federated.recipient_id
         WHERE federated.created_at <= cutoff
    )
    SELECT account.id,
           account.auth_generation,
           account.roster_version,
           (SELECT pg_catalog.count(*)::INTEGER
              FROM pending WHERE pending.recipient_id = account.id),
           (SELECT pg_catalog.max(pending.created_at)
              FROM pending WHERE pending.recipient_id = account.id),
           cutoff
      FROM users account
      JOIN requested
        ON requested.account_id = account.id
       AND requested.generation = account.auth_generation
     WHERE NOT account.is_disabled;
END;
$northstar_roster_reconcile_heads$;

DO $pin_roster_reconcile_heads$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'roster reconcile heads require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_roster_reconcile_heads(uuid[],int8[])'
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
$pin_roster_reconcile_heads$;
