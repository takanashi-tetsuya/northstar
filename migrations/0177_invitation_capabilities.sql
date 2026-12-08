-- Registration invitations move behind typed capabilities. Runtime keeps
-- SELECT on invitation_tokens for listings, metrics and replay expiry, and
-- loses INSERT, UPDATE and DELETE: administrators create and revoke
-- invitations, and idempotent replay share-locks one, only through the
-- functions below. Registration already consumes invitations through its
-- own definers. The functions enforce, even against arbitrary runtime SQL,
-- that only an enabled administrator creates or revokes an invitation, that
-- a new invitation carries a 32-byte token hash, a bounded printable label,
-- a use limit of 1 to 100000 and an expiry of 1 to 8760 hours from the
-- database clock, that a revocation is never undone, and that every creation
-- and revocation writes its audit row in the same transaction. A function
-- cannot verify the administrator's bearer: the caller does.
--
-- Creation and revocation hold the administrator's account row at SHARE
-- strength before they touch an invitation, the users -> invitation_tokens
-- order of every administrator mutation, whose authorization already holds
-- that lock.

CREATE FUNCTION northstar_invitation_create(
    requested_actor UUID,
    requested_id UUID,
    requested_token_hash BYTEA,
    requested_label TEXT,
    requested_max_uses INTEGER,
    expires_in_hours INTEGER,
    audit_request_id UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_invitation_create$
BEGIN
    IF requested_actor IS NULL OR requested_id IS NULL
       OR requested_token_hash IS NULL
       OR pg_catalog.octet_length(requested_token_hash) <> 32
       OR requested_label IS NULL
       OR pg_catalog.char_length(requested_label) NOT BETWEEN 1 AND 128
       OR pg_catalog.octet_length(requested_label) > 512
       OR requested_label ~ '[\u0001-\u001f\u007f-\u009f‪-‮]'
       OR requested_max_uses IS NULL
       OR requested_max_uses NOT BETWEEN 1 AND 100000
       OR (expires_in_hours IS NOT NULL
           AND expires_in_hours NOT BETWEEN 1 AND 8760) THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM users AS actor
     WHERE actor.id=requested_actor
       AND actor.is_admin
       AND NOT actor.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO invitation_tokens AS invitation
        (id, token_hash, label, created_by, max_uses, expires_at)
    VALUES (requested_id, requested_token_hash, requested_label,
            requested_actor, requested_max_uses,
            CASE WHEN expires_in_hours IS NULL THEN NULL
                 ELSE pg_catalog.clock_timestamp()
                     + pg_catalog.make_interval(hours => expires_in_hours)
            END);
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (requested_actor, 'admin.invitation.create', requested_id::TEXT,
            pg_catalog.jsonb_build_object(
                'label', requested_label,
                'max_uses', requested_max_uses),
            audit_request_id);
    RETURN TRUE;
END;
$northstar_invitation_create$;

-- Revoke one invitation and audit the outcome: 'revoked', 'already_revoked'
-- or 'not_found'. NULL means the actor is not an enabled administrator and
-- nothing was written.
CREATE FUNCTION northstar_invitation_revoke(
    requested_actor UUID,
    requested_id UUID,
    audit_request_id UUID
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_invitation_revoke$
DECLARE
    found_invitation BOOLEAN;
    previously_revoked TIMESTAMPTZ;
    outcome TEXT;
BEGIN
    IF requested_actor IS NULL OR requested_id IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users AS actor
     WHERE actor.id=requested_actor
       AND actor.is_admin
       AND NOT actor.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT invitation.revoked_at
      INTO previously_revoked
      FROM invitation_tokens AS invitation
     WHERE invitation.id=requested_id
     FOR UPDATE;
    found_invitation := FOUND;
    IF NOT found_invitation THEN
        outcome := 'not_found';
    ELSIF previously_revoked IS NOT NULL THEN
        outcome := 'already_revoked';
    ELSE
        UPDATE invitation_tokens AS invitation
           SET revoked_at=pg_catalog.clock_timestamp()
         WHERE invitation.id=requested_id;
        outcome := 'revoked';
    END IF;
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (requested_actor, 'admin.invitation.revoke', requested_id::TEXT,
            pg_catalog.jsonb_build_object('outcome', outcome),
            audit_request_id);
    RETURN outcome;
END;
$northstar_invitation_revoke$;

-- Share-lock one invitation until commit while it can still admit a
-- registration, so a replayed creation response never returns a token
-- that a concurrent revocation already invalidated.
CREATE FUNCTION northstar_invitation_hold_active(requested_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_invitation_hold_active$
BEGIN
    IF requested_id IS NULL THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM invitation_tokens AS invitation
     WHERE invitation.id=requested_id
       AND invitation.revoked_at IS NULL
       AND (invitation.expires_at IS NULL
            OR invitation.expires_at > pg_catalog.clock_timestamp())
       AND invitation.use_count < invitation.max_uses
     FOR SHARE;
    RETURN FOUND;
END;
$northstar_invitation_hold_active$;

DO $pin_invitation_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_invitation_create(uuid,uuid,bytea,text,int4,int4,uuid)',
        'northstar_invitation_revoke(uuid,uuid,uuid)',
        'northstar_invitation_hold_active(uuid)'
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
$pin_invitation_capabilities$;
