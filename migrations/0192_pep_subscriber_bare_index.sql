-- Index the bare subscriber JID of PEP subscriptions.
--
-- Every new explicit PEP subscription, local or remote, counts the
-- subscriber's existing subscriptions with
-- split_part(subscriber_jid, '/', 1) = $1. No index matched that
-- expression, so the count read every row of pep_subscriptions and its cost
-- grew with the whole deployment.
--
-- The index builds inside the migration transaction, which blocks writes to
-- pep_subscriptions while it builds. The table holds one row per explicit
-- subscription, so the build is short.

CREATE INDEX IF NOT EXISTS pep_subscriptions_subscriber_bare_idx
    ON pep_subscriptions (split_part(subscriber_jid, '/', 1));
