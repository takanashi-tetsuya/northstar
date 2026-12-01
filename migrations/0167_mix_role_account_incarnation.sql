-- S52 C9-03: hosted MIX roles of local accounts belong to one account
-- incarnation.
--
-- Owner and administrator rows were keyed by bare JID only, so an account
-- recreated at a deleted account's address inherited every channel role of
-- its predecessor. A role held by a local address now references the exact
-- account (local_user_id, ON DELETE CASCADE): deleting the account removes
-- its roles in the deletion transaction, and a later account at the same
-- address starts with none. Federated principals keep address-scoped roles
-- (local_user_id NULL), and ban and allow-list patterns stay address-scoped.
-- A local address is one whose domain hosts the channel's service, the same
-- `mix.<domain>` rule as migration 0163.
--
-- A channel whose last owner is removed by an account deletion is frozen
-- (owner_frozen_at). It admits no new participant, message, allowance or
-- information change until it has owners again; participants can still
-- leave and read, and administrators can still ban. An enabled local server
-- administrator assigns owners through the channel's configuration form,
-- which clears the freeze.
--
-- Existing local grants migrate only when verifiable: the account at that
-- address exists and was created no later than the grant's last change.
-- Other local role rows belonged to an earlier incarnation or to no account
-- and are dropped. A channel left without an owner by that cleanup is frozen
-- first, and participant role projections are recomputed.
--
-- No routine, grant or owner changes: the runtime role already reads users
-- and writes every MIX table involved.

ALTER TABLE mix_channels ADD COLUMN owner_frozen_at TIMESTAMPTZ NULL;

ALTER TABLE mix_channel_roles
    ADD COLUMN local_user_id UUID NULL REFERENCES users(id) ON DELETE CASCADE;

CREATE INDEX mix_channel_roles_local_user_idx
    ON mix_channel_roles(local_user_id)
    WHERE local_user_id IS NOT NULL;

UPDATE mix_channel_roles AS role
   SET local_user_id = account.id
  FROM mix_channels AS channel, users AS account
 WHERE channel.id = role.channel_id
   AND channel.service_domain = 'mix.' || split_part(role.jid, '@', 2)
   AND account.username = split_part(role.jid, '@', 1)
   AND account.created_at <= role.updated_at;

UPDATE mix_channels AS channel
   SET owner_frozen_at = now()
 WHERE EXISTS (
           SELECT 1 FROM mix_channel_roles AS role
            WHERE role.channel_id = channel.id AND role.role = 'owner'
       )
   AND NOT EXISTS (
           SELECT 1 FROM mix_channel_roles AS role
            WHERE role.channel_id = channel.id
              AND role.role = 'owner'
              AND (role.local_user_id IS NOT NULL
                   OR channel.service_domain <> 'mix.' || split_part(role.jid, '@', 2))
       );

DELETE FROM mix_channel_roles AS role
 USING mix_channels AS channel
 WHERE channel.id = role.channel_id
   AND channel.service_domain = 'mix.' || split_part(role.jid, '@', 2)
   AND role.local_user_id IS NULL;

UPDATE mix_participants AS participant
   SET role = 'participant', updated_at = now()
 WHERE participant.role <> 'participant'
   AND NOT EXISTS (
           SELECT 1 FROM mix_channel_roles AS role
            WHERE role.channel_id = participant.channel_id
              AND role.jid = participant.jid
       );
