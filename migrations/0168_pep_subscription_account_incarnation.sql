-- S52 C9-06: explicit PEP subscriptions of local accounts belong to one
-- account incarnation.
--
-- pep_subscriptions was keyed by subscriber JID only, and account deletion
-- does not sweep other owners' nodes, so an account recreated at a deleted
-- account's address inherited its predecessor's explicit subscriptions,
-- subids and last-item replay. A subscription a local account makes now
-- references that account (subscriber_user_id, ON DELETE CASCADE): deleting
-- the account removes them in the deletion transaction, and a later account
-- at the same address starts with none. Federated subscribers keep
-- address-scoped rows (subscriber_user_id NULL).
--
-- The database does not record the local XMPP domain, so existing rows
-- cannot be classified here and are left unbound. The runtime counts an
-- unbound row of a local address only while the account holding that
-- address was created no later than the subscription; an earlier
-- incarnation's row is ignored and is replaced when the new account
-- subscribes. Node access, roster and block checks are unchanged.
--
-- No routine, grant or owner changes: the runtime role already reads users
-- and writes pep_subscriptions, and the foreign key is checked and cascaded
-- by the table owner.

ALTER TABLE pep_subscriptions
    ADD COLUMN subscriber_user_id UUID NULL
        REFERENCES users(id) ON DELETE CASCADE;

CREATE INDEX pep_subscriptions_subscriber_user_idx
    ON pep_subscriptions(subscriber_user_id)
    WHERE subscriber_user_id IS NOT NULL;
