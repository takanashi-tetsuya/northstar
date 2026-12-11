-- Index the referencing side of foreign keys that had no usable index. A
-- delete or key change on the referenced row (an s2s_outbox row, an account,
-- a push subscription) otherwise scans the whole referencing table to apply
-- ON DELETE CASCADE or SET NULL. Each table below had no index whose leading
-- columns are the foreign key's columns.
--
-- These are ordinary index builds in one transaction. SQLx runs a
-- no-transaction migration as a single statement, so a concurrent build
-- would need one migration per index.

CREATE INDEX IF NOT EXISTS personal_retraction_intents_s2s_outbox_idx
    ON personal_retraction_intents (s2s_outbox_id)
    WHERE s2s_outbox_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS admin_service_message_deliveries_user_idx
    ON admin_service_message_deliveries (user_id);

CREATE INDEX IF NOT EXISTS deployment_session_binding_claims_user_idx
    ON deployment_session_binding_claims (user_id);

CREATE INDEX IF NOT EXISTS direct_spool_wake_outbox_recipient_idx
    ON direct_spool_wake_outbox (recipient_id);

-- Every attempt references an existing subscription, whose primary key
-- already indexes these same values, so no attempt exceeds the btree row size.
CREATE INDEX IF NOT EXISTS push_delivery_attempts_subscription_idx
    ON push_delivery_attempts (user_id, service_jid, node);
