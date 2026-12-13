-- Store the RFC 8266 nickname comparison key of MUC reservations and live
-- occupancies, and make it unique per room.
--
-- Nicknames are stored in their displayed form, so a conflict check had to
-- read every reserved nickname and every live occupancy of the room and
-- compare PRECIS keys in Rust, under the room lock. The unique indexes still
-- compared the displayed strings, so "Alice" and "alice" were only kept apart
-- by callers holding the right lock.
--
-- PostgreSQL has no PRECIS, so the server computes each key: SHA-256 over the
-- Nickname-profile key, or over the exact string when the nickname has none.
-- A NULL key on a row that has a nickname means the row is not keyed yet; the
-- server still compares those rows in Rust and fills their keys after
-- migrating. Two legacy rows whose nicknames already collide keep one key and
-- one NULL.
--
-- The columns start empty. The indexes build inside the migration
-- transaction and block writes to the three tables while they build.

ALTER TABLE muc_affiliations
    ADD COLUMN reserved_nick_key BYTEA,
    ADD CONSTRAINT muc_affiliations_reserved_nick_key_shape CHECK (
        reserved_nick_key IS NULL
        OR (reserved_nick IS NOT NULL AND octet_length(reserved_nick_key) = 32)
    );

ALTER TABLE muc_external_affiliations
    ADD COLUMN reserved_nick_key BYTEA,
    ADD CONSTRAINT muc_external_affiliations_reserved_nick_key_shape CHECK (
        reserved_nick_key IS NULL
        OR (reserved_nick IS NOT NULL AND octet_length(reserved_nick_key) = 32)
    );

ALTER TABLE cluster_muc_occupancies
    ADD COLUMN nick_key BYTEA,
    ADD CONSTRAINT cluster_muc_occupancies_nick_key_shape CHECK (
        nick_key IS NULL OR octet_length(nick_key) = 32
    );

CREATE UNIQUE INDEX muc_affiliations_reserved_nick_key_idx
    ON muc_affiliations (room_id, reserved_nick_key)
    WHERE reserved_nick IS NOT NULL;

CREATE UNIQUE INDEX muc_external_affiliations_reserved_nick_key_idx
    ON muc_external_affiliations (room_id, reserved_nick_key)
    WHERE reserved_nick IS NOT NULL;

CREATE UNIQUE INDEX cluster_muc_live_nick_key_unique
    ON cluster_muc_occupancies (room_id, nick_key)
    WHERE state IN ('active', 'suspended');
