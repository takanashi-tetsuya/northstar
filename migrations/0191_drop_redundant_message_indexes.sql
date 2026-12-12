-- Drop indexes on the message tables that another index already serves.
-- Every message insert, retraction and retention delete maintained these
-- btrees without any query needing them:
--
--   message_archive_owner_retention_v2_idx (owner_id, created_at, id) is the
--     same index as message_archive_owner_time_id_idx.
--   message_archive_owner_time_idx (owner_id, created_at DESC) is a prefix of
--     message_archive_owner_time_id_idx, read backwards.
--   message_archive_owner_peer_idx (owner_id, peer_jid, created_at DESC) is a
--     prefix of message_archive_owner_peer_bare_time_id_idx, read backwards.
--   idx_muc_messages_room_sender_created_id is the same index as
--     muc_messages_room_sender_full_time_id_idx.
--   offline_messages_recipient_idx (recipient_id, created_at) and
--     offline_messages_recipient_retention_v2_idx (recipient_id, created_at,
--     id) are prefixes of offline_messages_replay_claim_idx.
--
-- Each DROP takes a brief exclusive lock on its table and does no other
-- work, so it waits for running statements on that table and then returns.

DROP INDEX IF EXISTS message_archive_owner_retention_v2_idx;
DROP INDEX IF EXISTS message_archive_owner_time_idx;
DROP INDEX IF EXISTS message_archive_owner_peer_idx;
DROP INDEX IF EXISTS idx_muc_messages_room_sender_created_id;
DROP INDEX IF EXISTS offline_messages_recipient_idx;
DROP INDEX IF EXISTS offline_messages_recipient_retention_v2_idx;
