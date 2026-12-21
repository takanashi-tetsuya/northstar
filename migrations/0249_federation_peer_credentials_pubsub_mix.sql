-- Bind remote PubSub, PEP and MIX actors to peer-domain credentials
-- (ARCH-DB-ROLE, design docs/architecture/auth-authority.zh-TW.md chapter
-- 12, second slice).
--
-- 0244 and 0245 prove a hosted actor by its own stream credential (0240)
-- but let an actor of another domain through with no credential at all, so
-- a runtime with only SQL access could subscribe to, publish to or change a
-- PubSub node, a PEP node or a MIX channel as any remote JID. 0248 records
-- the peer-domain credential the authentication login issues for each
-- verified S2S or component connection and binds remote MUC actors to it.
--
-- This migration replaces the four private proofs every PubSub, PEP and
-- MIX capability goes through, keeping their signatures and the capability
-- signatures: the credential argument is the stream credential for a hosted
-- actor and the peer credential of the connection the request arrived on
-- for a remote one.
--
-- * northstar_stream_jid_require (14 PubSub capabilities, PEP ownership,
--   13 MIX capabilities and MIX-PAM removal for destroy): a remote actor's
--   domain must be one the presented peer credential's live connection
--   verified (northstar_remote_actor_connection, 0248);
-- * northstar_mix_participant_require: as above for a known participant;
--   for an unknown one a presented credential must still prove a stream or
--   a live peer connection;
-- * northstar_pep_subscriber_require: a subscriber without a local account
--   is proven by the peer credential;
-- * northstar_pep_subscription_actor_require: the owner or a hosted
--   subscriber by its stream credential, a remote subscriber by the peer
--   credential; a missing credential proves nothing.
--
-- The hosted domain can never be a peer domain (0248), so no hosted account
-- can be proven by a peer credential. Grants do not change. An older node
-- sends no credential for remote actors, so its federated PubSub, PEP and
-- MIX changes are refused: upgrade every node together.

-- Private: a hosted actor JID is proven by a live stream of that bare JID;
-- an actor of another domain by the peer credential of a live connection
-- that verified its domain.
CREATE OR REPLACE FUNCTION northstar_stream_jid_require(
    requested_actor_jid TEXT,
    presented_credential TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_stream_jid_require$
DECLARE
    hosted BOOLEAN := northstar_jid_is_hosted(requested_actor_jid);
BEGIN
    IF hosted IS NULL THEN
        RAISE EXCEPTION 'the hosted domain is unknown or the actor is malformed'
            USING ERRCODE = '42501';
    ELSIF hosted THEN
        IF NOT EXISTS (
            SELECT 1 FROM northstar_stream_credential_actor(presented_credential) proven
             WHERE pg_catalog.split_part(proven.full_jid, '/', 1)
                   = pg_catalog.split_part(requested_actor_jid, '/', 1)
        ) THEN
            RAISE EXCEPTION 'the stream credential does not prove the actor'
                USING ERRCODE = '42501';
        END IF;
    ELSIF northstar_remote_actor_connection(requested_actor_jid, presented_credential) IS NULL THEN
        -- 0249: a remote actor is proven by its connection's peer credential.
        RAISE EXCEPTION 'the peer credential does not prove the remote actor'
            USING ERRCODE = '42501';
    END IF;
END;
$northstar_stream_jid_require$;

-- Private: a change keyed by a participant id is made by that participant's
-- own stream or peer connection; an unknown participant is left for the
-- capability to refuse.
CREATE OR REPLACE FUNCTION northstar_mix_participant_require(
    requested_channel UUID,
    requested_participant UUID,
    presented_credential TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_participant_require$
DECLARE
    participant_jid TEXT;
BEGIN
    SELECT participant.jid INTO participant_jid
      FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.participant_id = requested_participant;
    IF NOT FOUND THEN
        IF presented_credential IS NOT NULL
           AND NOT EXISTS (
               SELECT 1 FROM northstar_stream_credential_actor(presented_credential))
           AND NOT EXISTS (
               SELECT 1 FROM northstar_peer_credential_domains(presented_credential)) THEN
            RAISE EXCEPTION 'the credential proves neither a stream nor a peer connection'
                USING ERRCODE = '42501';
        END IF;
        RETURN;
    END IF;
    PERFORM northstar_stream_jid_require(participant_jid, presented_credential);
END;
$northstar_mix_participant_require$;

-- Private: a local subscriber is proven by its own stream (account and bare
-- JID); a subscriber without a local account by the peer credential of a
-- live connection that verified its domain.
CREATE OR REPLACE FUNCTION northstar_pep_subscriber_require(
    requested_subscriber_jid TEXT,
    requested_subscriber_user UUID,
    presented_credential TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscriber_require$
BEGIN
    IF requested_subscriber_user IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM northstar_stream_credential_actor(presented_credential) proven
             WHERE proven.user_id = requested_subscriber_user
               AND pg_catalog.split_part(proven.full_jid, '/', 1)
                   = pg_catalog.split_part(requested_subscriber_jid, '/', 1)
        ) THEN
            RAISE EXCEPTION 'the stream credential does not prove the PEP subscriber'
                USING ERRCODE = '42501';
        END IF;
    ELSIF northstar_remote_actor_connection(requested_subscriber_jid, presented_credential) IS NULL THEN
        -- 0249: northstar_remote_actor_connection also refuses a hosted JID.
        RAISE EXCEPTION 'the peer credential does not prove the remote PEP subscriber'
            USING ERRCODE = '42501';
    END IF;
END;
$northstar_pep_subscriber_require$;

-- Private: the owner or a hosted subscriber removes a subscription with its
-- stream credential, a remote subscriber with its connection's peer
-- credential.
CREATE OR REPLACE FUNCTION northstar_pep_subscription_actor_require(
    requested_owner UUID,
    requested_subscriber_jid TEXT,
    presented_credential TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscription_actor_require$
BEGIN
    IF presented_credential IS NOT NULL AND (
        EXISTS (
            SELECT 1 FROM northstar_stream_credential_actor(presented_credential) proven
             WHERE proven.user_id = requested_owner
                OR pg_catalog.split_part(proven.full_jid, '/', 1)
                   = pg_catalog.split_part(requested_subscriber_jid, '/', 1))
        OR northstar_remote_actor_connection(requested_subscriber_jid, presented_credential)
           IS NOT NULL
    ) THEN
        RETURN;
    END IF;
    RAISE EXCEPTION 'neither the PEP owner nor the subscriber is proven'
        USING ERRCODE = '42501';
END;
$northstar_pep_subscription_actor_require$;

DO $pin_federation_peer_credentials_pubsub_mix$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'peer credential proofs require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_stream_jid_require(text,text)',
        'northstar_mix_participant_require(uuid,uuid,text)',
        'northstar_pep_subscriber_require(text,uuid,text)',
        'northstar_pep_subscription_actor_require(uuid,text,text)'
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
$pin_federation_peer_credentials_pubsub_mix$;
