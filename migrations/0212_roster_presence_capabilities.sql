-- Move roster items, the roster change journal and pending presence
-- subscriptions behind capabilities (database role split, roster slice one).
--
-- Runtime wrote roster_items, roster_change_log,
-- pending_presence_subscriptions and federated_presence_pending with
-- arbitrary SQL and row-locked them with FOR UPDATE and FOR SHARE. A caller
-- with arbitrary runtime SQL could change a roster item without bumping the
-- roster version or writing its journal entry, write a journal entry that
-- does not match the item, add items past the roster limit, store a pending
-- subscription request without its presence envelope or for a disabled
-- account, or fill one account's pending inbound requests past the
-- per-recipient and per-domain caps.
--
-- Every write and every row lock on those tables now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted by the capability manifest. Runtime
-- keeps SELECT on the four tables and loses INSERT, UPDATE and DELETE. The
-- PIE import and the RFC 7622 identity migration connect with the migration
-- role and use the private capabilities at the end of this file.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE (an empty set for a table result).
--
-- Invariants the capabilities add over the statements they replace:
--   * every roster item change bumps the owner's roster version once and
--     writes exactly one journal entry copied from the stored item (or a
--     removal entry), and the journal keeps its last 10,000 versions;
--   * a change that adds a new item counts the owner's items under the
--     owner's users row lock, taken FOR UPDATE: the same lock the runtime
--     roster paths take through northstar_lock_user_rows_update and that the
--     roster version bump conflicts with, so concurrent additions cannot
--     overshoot the limit;
--   * a local pending subscription request keeps its presence envelope
--     (1 to 65536 octets) and is stored only between two enabled accounts;
--   * a federated pending request keeps its envelope, is stored only for an
--     enabled recipient, and the recipient's users row is locked FOR UPDATE
--     before the per-domain (50) and per-recipient (500) caps are counted,
--     with the same eviction rule as before.
--
-- Runtime still decides the RFC 6121 subscription state machine, the roster
-- item limit value it passes (from configuration), credential generations,
-- blocking and privacy policy, and the remote peer's domain before it calls
-- these capabilities.

CREATE FUNCTION northstar_roster_item_set_client(
    requested_owner UUID,
    requested_contact TEXT,
    requested_display_name TEXT,
    requested_groups JSONB,
    requested_item_limit BIGINT
) RETURNS TABLE(
    version BIGINT,
    contact_jid TEXT,
    display_name TEXT,
    subscription TEXT,
    ask TEXT,
    groups JSONB,
    approved BOOLEAN,
    removed BOOLEAN,
    auth_generation BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_roster_item_set_client$
DECLARE
    next_version BIGINT;
BEGIN
    -- A client roster set changes the name and groups and keeps the
    -- subscription state. A new item is refused once the roster holds
    -- requested_item_limit items.
    IF requested_owner IS NULL OR requested_contact IS NULL
       OR pg_catalog.length(requested_contact) NOT BETWEEN 1 AND 3071
       OR pg_catalog.length(requested_display_name) > 128
       OR requested_groups IS NULL
       OR pg_catalog.jsonb_typeof(requested_groups) <> 'array'
       OR requested_item_limit IS NULL OR requested_item_limit < 1 THEN
        RETURN;
    END IF;
    PERFORM 1 FROM users owner WHERE owner.id = requested_owner FOR UPDATE OF owner;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM roster_items item
                    WHERE item.owner_id = requested_owner
                      AND item.contact_jid = requested_contact)
       AND (SELECT pg_catalog.count(*) FROM roster_items item
             WHERE item.owner_id = requested_owner) >= requested_item_limit THEN
        RETURN;
    END IF;
    INSERT INTO roster_items AS item (owner_id, contact_jid, display_name, groups)
    VALUES (requested_owner, requested_contact, requested_display_name, requested_groups)
    ON CONFLICT ON CONSTRAINT roster_items_pkey DO UPDATE
       SET display_name = EXCLUDED.display_name,
           groups = EXCLUDED.groups,
           updated_at = pg_catalog.now();
    next_version := northstar_user_bump_roster_version(requested_owner);
    INSERT INTO roster_change_log (owner_id, version, contact_jid, display_name,
                                   subscription, ask, groups, approved, removed)
    SELECT item.owner_id, next_version, item.contact_jid, item.display_name,
           item.subscription, item.ask, item.groups, item.approved, FALSE
      FROM roster_items item
     WHERE item.owner_id = requested_owner AND item.contact_jid = requested_contact;
    DELETE FROM roster_change_log entry
     WHERE entry.owner_id = requested_owner AND entry.version <= next_version - 10000;
    RETURN QUERY
    SELECT entry.version, entry.contact_jid::TEXT, entry.display_name::TEXT,
           entry.subscription::TEXT, entry.ask::TEXT, entry.groups, entry.approved,
           entry.removed, owner.auth_generation
      FROM roster_change_log entry JOIN users owner ON owner.id = entry.owner_id
     WHERE entry.owner_id = requested_owner AND entry.version = next_version;
END;
$northstar_roster_item_set_client$;

CREATE FUNCTION northstar_roster_item_set_subscription(
    requested_owner UUID,
    requested_contact TEXT,
    requested_subscription TEXT,
    requested_ask TEXT,
    requested_approved BOOLEAN,
    requested_item_limit BIGINT
) RETURNS TABLE(
    version BIGINT,
    contact_jid TEXT,
    display_name TEXT,
    subscription TEXT,
    ask TEXT,
    groups JSONB,
    approved BOOLEAN,
    removed BOOLEAN,
    auth_generation BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_roster_item_set_subscription$
DECLARE
    next_version BIGINT;
BEGIN
    -- A NULL requested_approved keeps the stored pre-approval (FALSE for a
    -- new item). A new item is refused once the roster holds
    -- requested_item_limit items.
    IF requested_owner IS NULL OR requested_contact IS NULL
       OR pg_catalog.length(requested_contact) NOT BETWEEN 1 AND 3071
       OR requested_subscription IS NULL
       OR requested_subscription NOT IN ('none', 'to', 'from', 'both')
       OR pg_catalog.length(requested_ask) NOT BETWEEN 1 AND 16
       OR requested_item_limit IS NULL OR requested_item_limit < 1 THEN
        RETURN;
    END IF;
    PERFORM 1 FROM users owner WHERE owner.id = requested_owner FOR UPDATE OF owner;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM roster_items item
                    WHERE item.owner_id = requested_owner
                      AND item.contact_jid = requested_contact)
       AND (SELECT pg_catalog.count(*) FROM roster_items item
             WHERE item.owner_id = requested_owner) >= requested_item_limit THEN
        RETURN;
    END IF;
    INSERT INTO roster_items AS item (owner_id, contact_jid, subscription, ask, approved)
    VALUES (requested_owner, requested_contact, requested_subscription, requested_ask,
            COALESCE(requested_approved, FALSE))
    ON CONFLICT ON CONSTRAINT roster_items_pkey DO UPDATE
       SET subscription = EXCLUDED.subscription,
           ask = EXCLUDED.ask,
           approved = COALESCE(requested_approved, item.approved),
           updated_at = pg_catalog.now();
    next_version := northstar_user_bump_roster_version(requested_owner);
    INSERT INTO roster_change_log (owner_id, version, contact_jid, display_name,
                                   subscription, ask, groups, approved, removed)
    SELECT item.owner_id, next_version, item.contact_jid, item.display_name,
           item.subscription, item.ask, item.groups, item.approved, FALSE
      FROM roster_items item
     WHERE item.owner_id = requested_owner AND item.contact_jid = requested_contact;
    DELETE FROM roster_change_log entry
     WHERE entry.owner_id = requested_owner AND entry.version <= next_version - 10000;
    RETURN QUERY
    SELECT entry.version, entry.contact_jid::TEXT, entry.display_name::TEXT,
           entry.subscription::TEXT, entry.ask::TEXT, entry.groups, entry.approved,
           entry.removed, owner.auth_generation
      FROM roster_change_log entry JOIN users owner ON owner.id = entry.owner_id
     WHERE entry.owner_id = requested_owner AND entry.version = next_version;
END;
$northstar_roster_item_set_subscription$;

CREATE FUNCTION northstar_roster_item_set_mix(
    requested_owner UUID,
    requested_channel TEXT,
    requested_display_name TEXT,
    requested_share_presence BOOLEAN
) RETURNS TABLE(
    version BIGINT,
    contact_jid TEXT,
    display_name TEXT,
    subscription TEXT,
    ask TEXT,
    groups JSONB,
    approved BOOLEAN,
    removed BOOLEAN,
    auth_generation BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_roster_item_set_mix$
DECLARE
    next_version BIGINT;
BEGIN
    -- A MIX-PAM channel item: subscription 'to' when the participant shares
    -- presence, 'none' otherwise, never a pending ask. Channel joins are not
    -- held to the client roster limit, as before.
    IF requested_owner IS NULL OR requested_channel IS NULL
       OR pg_catalog.length(requested_channel) NOT BETWEEN 1 AND 3071
       OR pg_catalog.length(requested_display_name) > 128
       OR requested_share_presence IS NULL THEN
        RETURN;
    END IF;
    PERFORM 1 FROM users owner WHERE owner.id = requested_owner FOR UPDATE OF owner;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    INSERT INTO roster_items AS item (owner_id, contact_jid, display_name, subscription, ask)
    VALUES (requested_owner, requested_channel, requested_display_name,
            CASE WHEN requested_share_presence THEN 'to' ELSE 'none' END, NULL)
    ON CONFLICT ON CONSTRAINT roster_items_pkey DO UPDATE
       SET display_name = EXCLUDED.display_name,
           subscription = EXCLUDED.subscription,
           ask = NULL,
           updated_at = pg_catalog.now();
    next_version := northstar_user_bump_roster_version(requested_owner);
    INSERT INTO roster_change_log (owner_id, version, contact_jid, display_name,
                                   subscription, ask, groups, approved, removed)
    SELECT item.owner_id, next_version, item.contact_jid, item.display_name,
           item.subscription, item.ask, item.groups, item.approved, FALSE
      FROM roster_items item
     WHERE item.owner_id = requested_owner AND item.contact_jid = requested_channel;
    DELETE FROM roster_change_log entry
     WHERE entry.owner_id = requested_owner AND entry.version <= next_version - 10000;
    RETURN QUERY
    SELECT entry.version, entry.contact_jid::TEXT, entry.display_name::TEXT,
           entry.subscription::TEXT, entry.ask::TEXT, entry.groups, entry.approved,
           entry.removed, owner.auth_generation
      FROM roster_change_log entry JOIN users owner ON owner.id = entry.owner_id
     WHERE entry.owner_id = requested_owner AND entry.version = next_version;
END;
$northstar_roster_item_set_mix$;

CREATE FUNCTION northstar_roster_item_remove(
    requested_owner UUID,
    requested_contact TEXT,
    requested_record_absent BOOLEAN
) RETURNS TABLE(
    version BIGINT,
    contact_jid TEXT,
    display_name TEXT,
    subscription TEXT,
    ask TEXT,
    groups JSONB,
    approved BOOLEAN,
    removed BOOLEAN,
    auth_generation BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_roster_item_remove$
DECLARE
    next_version BIGINT;
BEGIN
    -- Removes the item and journals the removal. With
    -- requested_record_absent a removal entry is journalled even when no item
    -- was stored (a MIX-PAM tombstone); otherwise an absent item returns an
    -- empty set and changes nothing.
    IF requested_owner IS NULL OR requested_contact IS NULL
       OR pg_catalog.length(requested_contact) NOT BETWEEN 1 AND 3071
       OR requested_record_absent IS NULL THEN
        RETURN;
    END IF;
    PERFORM 1 FROM users owner WHERE owner.id = requested_owner FOR UPDATE OF owner;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    DELETE FROM roster_items item
     WHERE item.owner_id = requested_owner AND item.contact_jid = requested_contact;
    IF NOT FOUND AND NOT requested_record_absent THEN
        RETURN;
    END IF;
    next_version := northstar_user_bump_roster_version(requested_owner);
    INSERT INTO roster_change_log (owner_id, version, contact_jid, removed)
    VALUES (requested_owner, next_version, requested_contact, TRUE);
    DELETE FROM roster_change_log entry
     WHERE entry.owner_id = requested_owner AND entry.version <= next_version - 10000;
    RETURN QUERY
    SELECT entry.version, entry.contact_jid::TEXT, entry.display_name::TEXT,
           entry.subscription::TEXT, entry.ask::TEXT, entry.groups, entry.approved,
           entry.removed, owner.auth_generation
      FROM roster_change_log entry JOIN users owner ON owner.id = entry.owner_id
     WHERE entry.owner_id = requested_owner AND entry.version = next_version;
END;
$northstar_roster_item_remove$;

CREATE FUNCTION northstar_roster_items_lock(
    requested_owners UUID[],
    requested_contacts TEXT[],
    requested_exclusive BOOLEAN
) RETURNS TABLE(
    owner_id UUID,
    contact_jid TEXT,
    display_name TEXT,
    subscription TEXT,
    ask TEXT,
    groups JSONB,
    approved BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_roster_items_lock$
BEGIN
    -- Locks the stored items named by the (owner, contact) pairs, in owner
    -- then contact order, FOR UPDATE or FOR SHARE. Absent pairs are skipped.
    IF requested_owners IS NULL OR requested_contacts IS NULL
       OR requested_exclusive IS NULL
       OR pg_catalog.array_ndims(requested_owners) <> 1
       OR pg_catalog.array_ndims(requested_contacts) <> 1
       OR pg_catalog.cardinality(requested_owners) <> pg_catalog.cardinality(requested_contacts)
       OR pg_catalog.array_position(requested_owners, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_contacts, NULL) IS NOT NULL THEN
        RETURN;
    END IF;
    IF requested_exclusive THEN
        RETURN QUERY
        SELECT item.owner_id, item.contact_jid::TEXT, item.display_name::TEXT,
               item.subscription::TEXT, item.ask::TEXT, item.groups, item.approved
          FROM roster_items item
         WHERE (item.owner_id, item.contact_jid::TEXT) IN (
                   SELECT pair.requested_owner, pair.requested_contact
                     FROM unnest(requested_owners, requested_contacts)
                          AS pair(requested_owner, requested_contact))
         ORDER BY item.owner_id, item.contact_jid
         FOR UPDATE OF item;
    ELSE
        RETURN QUERY
        SELECT item.owner_id, item.contact_jid::TEXT, item.display_name::TEXT,
               item.subscription::TEXT, item.ask::TEXT, item.groups, item.approved
          FROM roster_items item
         WHERE (item.owner_id, item.contact_jid::TEXT) IN (
                   SELECT pair.requested_owner, pair.requested_contact
                     FROM unnest(requested_owners, requested_contacts)
                          AS pair(requested_owner, requested_contact))
         ORDER BY item.owner_id, item.contact_jid
         FOR SHARE OF item;
    END IF;
END;
$northstar_roster_items_lock$;

CREATE FUNCTION northstar_roster_owner_items_lock(
    requested_owner UUID,
    requested_exclusive BOOLEAN
) RETURNS TABLE(
    contact_jid TEXT,
    display_name TEXT,
    subscription TEXT,
    ask TEXT,
    groups JSONB,
    approved BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_roster_owner_items_lock$
BEGIN
    -- Locks every item of one roster in contact order.
    IF requested_owner IS NULL OR requested_exclusive IS NULL THEN
        RETURN;
    END IF;
    IF requested_exclusive THEN
        RETURN QUERY
        SELECT item.contact_jid::TEXT, item.display_name::TEXT, item.subscription::TEXT,
               item.ask::TEXT, item.groups, item.approved
          FROM roster_items item
         WHERE item.owner_id = requested_owner
         ORDER BY item.contact_jid
         FOR UPDATE OF item;
    ELSE
        RETURN QUERY
        SELECT item.contact_jid::TEXT, item.display_name::TEXT, item.subscription::TEXT,
               item.ask::TEXT, item.groups, item.approved
          FROM roster_items item
         WHERE item.owner_id = requested_owner
         ORDER BY item.contact_jid
         FOR SHARE OF item;
    END IF;
END;
$northstar_roster_owner_items_lock$;

CREATE FUNCTION northstar_pending_presence_request(
    requested_requester UUID,
    requested_recipient UUID,
    requested_stanza TEXT
) RETURNS TABLE(created_at_micros BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pending_presence_request$
BEGIN
    -- Stores a local subscription request with its stamped presence
    -- envelope. Returns its creation time in microseconds, or an empty set
    -- when a request is already pending or either account is missing or
    -- disabled.
    IF requested_requester IS NULL OR requested_recipient IS NULL
       OR requested_requester = requested_recipient
       OR requested_stanza IS NULL
       OR pg_catalog.octet_length(requested_stanza) NOT BETWEEN 1 AND 65536 THEN
        RETURN;
    END IF;
    IF (SELECT pg_catalog.count(*) FROM users account
         WHERE account.id IN (requested_requester, requested_recipient)
           AND NOT account.is_disabled) <> 2 THEN
        RETURN;
    END IF;
    RETURN QUERY
    INSERT INTO pending_presence_subscriptions AS pending (requester_id, recipient_id, stanza)
    VALUES (requested_requester, requested_recipient, requested_stanza)
    ON CONFLICT ON CONSTRAINT pending_presence_subscriptions_pkey DO NOTHING
    RETURNING (EXTRACT(EPOCH FROM pending.created_at) * 1000000)::BIGINT;
END;
$northstar_pending_presence_request$;

CREATE FUNCTION northstar_pending_presence_lock(
    requested_requester UUID,
    requested_recipient UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pending_presence_lock$
BEGIN
    -- TRUE when the request is pending; its row stays locked FOR UPDATE.
    IF requested_requester IS NULL OR requested_recipient IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM pending_presence_subscriptions pending
     WHERE pending.requester_id = requested_requester
       AND pending.recipient_id = requested_recipient
     FOR UPDATE OF pending;
    RETURN FOUND;
END;
$northstar_pending_presence_lock$;

CREATE FUNCTION northstar_pending_presence_delete(
    requested_requester UUID,
    requested_recipient UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pending_presence_delete$
BEGIN
    IF requested_requester IS NULL OR requested_recipient IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM pending_presence_subscriptions pending
     WHERE pending.requester_id = requested_requester
       AND pending.recipient_id = requested_recipient;
    RETURN FOUND;
END;
$northstar_pending_presence_delete$;

CREATE FUNCTION northstar_federated_presence_admit(
    requested_recipient UUID,
    requested_from_jid TEXT,
    requested_stanza TEXT
) RETURNS TABLE(created_at_micros BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_federated_presence_admit$
DECLARE
    sender_domain TEXT;
    pending_total BIGINT;
    pending_from_domain BIGINT;
BEGIN
    -- Stores an inbound federated subscription request with its stamped
    -- presence envelope, within the caps: at most 50 pending requests from
    -- one remote domain and 500 per recipient. A full recipient evicts the
    -- oldest request of the domain holding the most, only when that domain
    -- would still hold more than the sender's domain after the insert.
    -- Returns the creation time in microseconds, or an empty set when the
    -- request is already pending, over a cap, or the recipient is missing or
    -- disabled.
    IF requested_recipient IS NULL OR requested_from_jid IS NULL
       OR pg_catalog.length(requested_from_jid) NOT BETWEEN 1 AND 3071
       OR requested_stanza IS NULL
       OR pg_catalog.octet_length(requested_stanza) NOT BETWEEN 1 AND 65536 THEN
        RETURN;
    END IF;
    -- The caps are counted under the recipient's users row lock, the same
    -- FOR UPDATE lock the runtime inbound presence path takes.
    PERFORM 1 FROM users recipient
     WHERE recipient.id = requested_recipient AND NOT recipient.is_disabled
     FOR UPDATE OF recipient;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM federated_presence_pending pending
                WHERE pending.recipient_id = requested_recipient
                  AND pending.from_jid = requested_from_jid) THEN
        RETURN;
    END IF;
    sender_domain := pg_catalog.substr(
        requested_from_jid, pg_catalog.strpos(requested_from_jid, '@') + 1);
    SELECT pg_catalog.count(*),
           pg_catalog.count(*) FILTER (
               WHERE pg_catalog.substr(pending.from_jid,
                                       pg_catalog.strpos(pending.from_jid, '@') + 1)
                     = sender_domain)
      INTO pending_total, pending_from_domain
      FROM federated_presence_pending pending
     WHERE pending.recipient_id = requested_recipient;
    IF pending_from_domain >= 50 THEN
        RETURN;
    END IF;
    IF pending_total >= 500 THEN
        WITH pending AS (
            SELECT stored.from_jid, stored.created_at,
                   pg_catalog.substr(stored.from_jid,
                                     pg_catalog.strpos(stored.from_jid, '@') + 1) AS domain
              FROM federated_presence_pending stored
             WHERE stored.recipient_id = requested_recipient
        ), heaviest AS (
            SELECT pending.domain
              FROM pending
             GROUP BY pending.domain
            HAVING pg_catalog.count(*) > pending_from_domain + 1
             ORDER BY pg_catalog.count(*) DESC, pending.domain
             LIMIT 1
        ), victim AS (
            SELECT pending.from_jid
              FROM pending JOIN heaviest ON heaviest.domain = pending.domain
             ORDER BY pending.created_at, pending.from_jid
             LIMIT 1
        )
        DELETE FROM federated_presence_pending target
         USING victim
         WHERE target.recipient_id = requested_recipient
           AND target.from_jid = victim.from_jid;
        IF NOT FOUND THEN
            RETURN;
        END IF;
    END IF;
    RETURN QUERY
    INSERT INTO federated_presence_pending AS pending (recipient_id, from_jid, stanza)
    VALUES (requested_recipient, requested_from_jid, requested_stanza)
    ON CONFLICT ON CONSTRAINT federated_presence_pending_pkey DO NOTHING
    RETURNING (EXTRACT(EPOCH FROM pending.created_at) * 1000000)::BIGINT;
END;
$northstar_federated_presence_admit$;

CREATE FUNCTION northstar_federated_presence_lock(
    requested_recipient UUID,
    requested_from_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_federated_presence_lock$
BEGIN
    -- TRUE when the request is pending; its row stays locked FOR UPDATE.
    IF requested_recipient IS NULL OR requested_from_jid IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM federated_presence_pending pending
     WHERE pending.recipient_id = requested_recipient
       AND pending.from_jid = requested_from_jid
     FOR UPDATE OF pending;
    RETURN FOUND;
END;
$northstar_federated_presence_lock$;

CREATE FUNCTION northstar_federated_presence_delete(
    requested_recipient UUID,
    requested_from_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_federated_presence_delete$
BEGIN
    IF requested_recipient IS NULL OR requested_from_jid IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM federated_presence_pending pending
     WHERE pending.recipient_id = requested_recipient
       AND pending.from_jid = requested_from_jid;
    RETURN FOUND;
END;
$northstar_federated_presence_delete$;

-- Private capabilities: no workload login may execute them. The PIE import
-- and the identity migration connect with the migration role, which owns
-- them.

CREATE FUNCTION northstar_pie_import_roster_item(
    requested_owner UUID,
    requested_contact TEXT,
    requested_display_name TEXT,
    requested_subscription TEXT,
    requested_ask TEXT,
    requested_groups JSONB,
    requested_approved BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pie_import_roster_item$
BEGIN
    -- Imported rows keep their stored values; a duplicate item fails the
    -- import as before.
    IF requested_owner IS NULL OR requested_contact IS NULL
       OR requested_subscription IS NULL OR requested_groups IS NULL
       OR pg_catalog.jsonb_typeof(requested_groups) <> 'array'
       OR requested_approved IS NULL THEN
        RETURN NULL;
    END IF;
    INSERT INTO roster_items (owner_id, contact_jid, display_name, subscription,
                              ask, groups, approved)
    VALUES (requested_owner, requested_contact, requested_display_name,
            requested_subscription, requested_ask, requested_groups, requested_approved);
    RETURN TRUE;
END;
$northstar_pie_import_roster_item$;

CREATE FUNCTION northstar_pie_import_pending_presence(
    requested_requester UUID,
    requested_recipient UUID,
    requested_stanza TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pie_import_pending_presence$
BEGIN
    IF requested_requester IS NULL OR requested_recipient IS NULL THEN
        RETURN NULL;
    END IF;
    INSERT INTO pending_presence_subscriptions AS pending (requester_id, recipient_id, stanza)
    VALUES (requested_requester, requested_recipient, requested_stanza)
    ON CONFLICT ON CONSTRAINT pending_presence_subscriptions_pkey
    DO UPDATE SET stanza = EXCLUDED.stanza;
    RETURN TRUE;
END;
$northstar_pie_import_pending_presence$;

CREATE FUNCTION northstar_pie_import_federated_presence(
    requested_recipient UUID,
    requested_from_jid TEXT,
    requested_stanza TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pie_import_federated_presence$
BEGIN
    IF requested_recipient IS NULL OR requested_from_jid IS NULL THEN
        RETURN NULL;
    END IF;
    INSERT INTO federated_presence_pending AS pending (recipient_id, from_jid, stanza)
    VALUES (requested_recipient, requested_from_jid, requested_stanza)
    ON CONFLICT ON CONSTRAINT federated_presence_pending_pkey
    DO UPDATE SET stanza = EXCLUDED.stanza;
    RETURN TRUE;
END;
$northstar_pie_import_federated_presence$;

CREATE FUNCTION northstar_identity_lock_authorization_tables()
RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_identity_lock_authorization_tables$
BEGIN
    -- The first four tables of the authorization identity migration's lock
    -- list, in the same order; the caller's lock_timeout applies.
    LOCK TABLE roster_items, roster_change_log, blocked_jids, federated_presence_pending
        IN ACCESS EXCLUSIVE MODE;
    RETURN TRUE;
END;
$northstar_identity_lock_authorization_tables$;

CREATE FUNCTION northstar_identity_rewrite_roster_change(
    requested_owner UUID,
    requested_version BIGINT,
    requested_original TEXT,
    requested_canonical TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_identity_rewrite_roster_change$
BEGIN
    -- TRUE when the journal entry held requested_original and now holds
    -- requested_canonical.
    IF requested_owner IS NULL OR requested_version IS NULL
       OR requested_original IS NULL OR requested_canonical IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE roster_change_log entry
       SET contact_jid = requested_canonical
     WHERE entry.owner_id = requested_owner AND entry.version = requested_version
       AND entry.contact_jid = requested_original
       AND entry.contact_jid IS DISTINCT FROM requested_canonical;
    RETURN FOUND;
END;
$northstar_identity_rewrite_roster_change$;

DO $pin_roster_presence_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'roster and presence capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_roster_item_set_client(uuid,text,text,jsonb,int8)',
        'northstar_roster_item_set_subscription(uuid,text,text,text,bool,int8)',
        'northstar_roster_item_set_mix(uuid,text,text,bool)',
        'northstar_roster_item_remove(uuid,text,bool)',
        'northstar_roster_items_lock(uuid[],text[],bool)',
        'northstar_roster_owner_items_lock(uuid,bool)',
        'northstar_pending_presence_request(uuid,uuid,text)',
        'northstar_pending_presence_lock(uuid,uuid)',
        'northstar_pending_presence_delete(uuid,uuid)',
        'northstar_federated_presence_admit(uuid,text,text)',
        'northstar_federated_presence_lock(uuid,text)',
        'northstar_federated_presence_delete(uuid,text)',
        'northstar_pie_import_roster_item(uuid,text,text,text,text,jsonb,bool)',
        'northstar_pie_import_pending_presence(uuid,uuid,text)',
        'northstar_pie_import_federated_presence(uuid,text,text)',
        'northstar_identity_lock_authorization_tables()',
        'northstar_identity_rewrite_roster_change(uuid,int8,text,text)'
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
$pin_roster_presence_capabilities$;
