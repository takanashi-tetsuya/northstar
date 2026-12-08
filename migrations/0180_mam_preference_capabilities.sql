-- XEP-0313 archiving preferences move behind a typed capability. Runtime
-- keeps SELECT on mam_preferences and mam_preference_jids for the archive
-- admission and the preference query, and loses INSERT, UPDATE and DELETE:
-- an account's default policy and its always and never lists are replaced
-- together only through the function below. The function enforces, even
-- against arbitrary runtime SQL, that the replacement comes from the
-- account's current name and authorization generation while it is enabled,
-- that the default policy is always, never or roster, that the two lists
-- hold at most 500 distinct JIDs of 1 to 3071 characters between them, and
-- that the preference row and both lists change in one statement.
--
-- The adapter took the account's FOR SHARE lock directly, which runtime
-- cannot hold: it lacks UPDATE on users, so the replacement failed with
-- SQLSTATE 42501 under the reconciled grants. The function takes the same
-- lock as the migration owner, so an account change still waits for an
-- admitted replacement and a replacement still waits for an account change.

CREATE FUNCTION northstar_mam_preferences_replace(
    requested_user UUID,
    requested_username TEXT,
    expected_generation BIGINT,
    requested_default TEXT,
    requested_always TEXT[],
    requested_never TEXT[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mam_preferences_replace$
DECLARE
    listed BIGINT;
    distinct_listed BIGINT;
    malformed BIGINT;
BEGIN
    IF requested_user IS NULL OR requested_username IS NULL
       OR expected_generation IS NULL OR expected_generation < 0
       OR requested_default IS NULL
       OR requested_default NOT IN ('always', 'never', 'roster')
       OR requested_always IS NULL OR requested_never IS NULL
       OR pg_catalog.array_ndims(requested_always) > 1
       OR pg_catalog.array_ndims(requested_never) > 1
       OR pg_catalog.cardinality(requested_always)
          + pg_catalog.cardinality(requested_never) > 500 THEN
        RETURN NULL;
    END IF;
    SELECT pg_catalog.count(*),
           pg_catalog.count(DISTINCT listed_jid.jid),
           pg_catalog.count(*) FILTER (
             WHERE listed_jid.jid IS NULL
                OR pg_catalog.char_length(listed_jid.jid) NOT BETWEEN 1 AND 3071
           )
      INTO listed, distinct_listed, malformed
      FROM (
        SELECT always_jid.jid FROM pg_catalog.unnest(requested_always) AS always_jid(jid)
        UNION ALL
        SELECT never_jid.jid FROM pg_catalog.unnest(requested_never) AS never_jid(jid)
      ) AS listed_jid;
    -- One JID has one policy: a duplicate within or across the lists is
    -- refused, never resolved by order.
    IF malformed <> 0 OR distinct_listed <> listed THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=requested_user
       AND account.username=requested_username
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO mam_preferences AS preference (user_id, default_policy)
    VALUES (requested_user, requested_default)
    ON CONFLICT (user_id) DO UPDATE SET
        default_policy = EXCLUDED.default_policy,
        updated_at = pg_catalog.now();
    DELETE FROM mam_preference_jids AS preference_jid
     WHERE preference_jid.user_id=requested_user;
    INSERT INTO mam_preference_jids AS preference_jid (user_id, jid, policy)
    SELECT requested_user, always_jid.jid, 'always'
      FROM pg_catalog.unnest(requested_always) AS always_jid(jid)
    UNION ALL
    SELECT requested_user, never_jid.jid, 'never'
      FROM pg_catalog.unnest(requested_never) AS never_jid(jid);
    RETURN TRUE;
END;
$northstar_mam_preferences_replace$;

DO $pin_mam_preference_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mam_preferences_replace(uuid,text,int8,text,text[],text[])'
    ] LOOP
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s RESET ALL',migration_schema,routine_signature
        );
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp',
            migration_schema,routine_signature,migration_schema
        );
        EXECUTE pg_catalog.format(
            'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC',migration_schema,routine_signature
        );
    END LOOP;
END;
$pin_mam_preference_capabilities$;
