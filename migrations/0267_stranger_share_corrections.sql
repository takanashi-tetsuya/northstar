-- Corrections of the shares of 0266.
--
-- 1. northstar_jid_is_hosted answers NULL for a domain with characters newer
--    than those the database knows. Such a sender got the whole offline queue
--    of an account; now it is a stranger like others.
-- 2. Rooms of this server share a quarter of the queue. Other names below the
--    hosted domain, such as that of a gateway, shared it with them; they are
--    the operator's own and use the whole queue again.
-- 3. The invitations of somebody who is banned from a MIX channel are void
--    since 0266, but still counted against everybody else until they expired.

-- 0266 body.
CREATE OR REPLACE FUNCTION northstar_offline_queue_share(
    requested_recipient UUID,
    requested_address TEXT
) RETURNS TEXT
LANGUAGE plpgsql STABLE
AS $northstar_offline_queue_share$
DECLARE
    hosted TEXT := northstar_hosted_domain();
    address_domain TEXT := northstar_jid_domain(requested_address);
BEGIN
    IF hosted IS NULL OR northstar_jid_is_hosted(requested_address) IS TRUE OR EXISTS (
        SELECT 1 FROM roster_items contact
         WHERE contact.owner_id = requested_recipient
           AND contact.contact_jid = requested_address
           AND contact.subscription IN ('to', 'from', 'both')
    ) THEN
        RETURN NULL;
    END IF;
    IF address_domain IN ('conference.' || hosted, 'mix.' || hosted, 'pubsub.' || hosted) THEN
        RETURN 'service';
    END IF;
    -- Any other name below the hosted domain belongs to its operator, for
    -- example that of a gateway.
    IF pg_catalog.right(address_domain, pg_catalog.length(hosted) + 1) = '.' || hosted THEN
        RETURN NULL;
    END IF;
    RETURN 'stranger';
END;
$northstar_offline_queue_share$;

-- 0266 body; the void invitations of the channel are deleted as well.
CREATE OR REPLACE FUNCTION northstar_mix_invitation_issue(
    requested_invitation UUID,
    requested_channel UUID,
    requested_inviter TEXT,
    requested_invitee TEXT,
    requested_token_hash BYTEA,
    requested_lifetime_seconds BIGINT,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_invitation_issue$
DECLARE
    invites_allowed BOOLEAN;
    manages BOOLEAN;
BEGIN
    IF requested_invitation IS NULL OR requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_inviter)
       OR NOT northstar_mix_bare_jid_valid(requested_invitee)
       OR requested_token_hash IS NULL
       OR pg_catalog.octet_length(requested_token_hash) <> 32
       OR requested_lifetime_seconds IS NULL THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_inviter, presented_credential);
    SELECT channel.allow_participant_invites INTO invites_allowed
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    manages := EXISTS (SELECT 1 FROM mix_channel_roles role
                        WHERE role.channel_id = requested_channel
                          AND role.jid = requested_inviter
                          AND role.role IN ('owner', 'administrator'));
    IF NOT (
        manages
        OR (invites_allowed AND EXISTS (
            SELECT 1 FROM mix_participants participant
             WHERE participant.channel_id = requested_channel
               AND participant.jid = requested_inviter))
    ) THEN
        RETURN FALSE;
    END IF;
    DELETE FROM mix_invitations invitation
     WHERE invitation.expires_at <= pg_catalog.now()
        OR invitation.consumed_at IS NOT NULL
        OR (invitation.channel_id = requested_channel AND EXISTS (
            SELECT 1 FROM mix_banned entry
             WHERE entry.channel_id = requested_channel
               AND entry.jid_pattern IN (invitation.inviter_jid,
                                         pg_catalog.split_part(invitation.inviter_jid, '@', 2))));
    IF (SELECT pg_catalog.count(*) FROM mix_invitations invitation
         WHERE invitation.channel_id = requested_channel
           AND invitation.consumed_at IS NULL) >= 1000 THEN
        RETURN FALSE;
    END IF;
    IF NOT manages AND (
        (SELECT pg_catalog.count(*) FROM mix_invitations invitation
          WHERE invitation.channel_id = requested_channel
            AND invitation.inviter_jid = requested_inviter
            AND invitation.consumed_at IS NULL) >= 50
        OR (SELECT pg_catalog.count(*) FROM mix_invitations invitation
             WHERE invitation.channel_id = requested_channel
               AND invitation.consumed_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM mix_channel_roles role
                    WHERE role.channel_id = invitation.channel_id
                      AND role.jid = invitation.inviter_jid
                      AND role.role IN ('owner', 'administrator'))) >= 750
    ) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO mix_invitations (id, channel_id, inviter_jid, invitee_jid, token_hash, expires_at)
    VALUES (requested_invitation, requested_channel, requested_inviter, requested_invitee,
            requested_token_hash,
            pg_catalog.now() + pg_catalog.make_interval(
                secs => GREATEST(60, LEAST(86400, requested_lifetime_seconds))::DOUBLE PRECISION));
    RETURN TRUE;
END;
$northstar_mix_invitation_issue$;

DO $pin_stranger_share_corrections$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'The stranger share corrections require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_offline_queue_share(uuid,text)',
        'northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8,text)'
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
$pin_stranger_share_corrections$;
