#!/usr/bin/env python3
"""Reject row locks and writes the runtime PostgreSQL role is not privileged to take.

PostgreSQL requires UPDATE on a relation (or one of its columns) for every
SELECT ... FOR KEY SHARE / FOR SHARE / FOR NO KEY UPDATE / FOR UPDATE that
locks it.  The runtime relation manifest deliberately leaves some relations
without UPDATE (users above all), so a direct locking SELECT on one of them
fails with SQLSTATE 42501 in production while every development fixture that
runs as the schema owner still passes.  Such locks must go through a reviewed
SECURITY DEFINER capability (for users: northstar_lock_auth_generation,
northstar_lock_enabled_user_name or northstar_lock_user_rows_*).

This gate scans the SQL string literals of every production Rust module
(test modules and test/test-support-only items excluded) and fails when a
locking clause targets a relation whose runtime manifest row has no UPDATE.
A `{NAME}` placeholder of a format string is replaced by the body of the
`const NAME: &str` it names, declared in the same module or, when the name is
unique there, anywhere in the same crate; so `format!("{SQL} FOR SHARE")`
is judged by the relations SQL reads.  The literal arguments of one
`concat!` are joined and judged as one statement, so a locking clause split
from its FROM list is attributed too.  A locking clause that still resolves
to no relation, or names a relation the runtime manifest does not list, fails
too: a lock the gate cannot attribute is never assumed to be allowed.
Code that never runs as the runtime role is listed explicitly below with the
exact relations it locks, so the exemption cannot silently grow.

The same scan rejects every INSERT, UPDATE, DELETE, TRUNCATE or MERGE whose
target relation's runtime manifest row lacks that privilege, names no
manifest relation, or is formatted at run time.  Once a migration moves a
relation behind typed SECURITY DEFINER capabilities and its manifest row
loses a privilege, a remaining direct write fails here instead of failing
with SQLSTATE 42501 only under the reconciled production grants.  Writes
into pg_temp are exempt; non-runtime modules list their writes exactly.

The same scan also rejects every LOCK TABLE whose lock mode the runtime
role is not privileged to take on a listed relation.  PostgreSQL grants
ACCESS SHARE with SELECT, ROW EXCLUSIVE with INSERT, UPDATE or DELETE, and
every stronger mode only with UPDATE or DELETE (TRUNCATE is never granted to
runtime), so a table lock on a SELECT-only relation needs a reviewed
SECURITY DEFINER capability as well.

The same scan rejects every call of a capability that the manifest gives to
another login.  Integration fixtures run as the schema owner, so such a call
passes them and fails with SQLSTATE 42501 only in a deployment with separated
roles, as the XEP-0077 password change did after migration 0239.

With --emit-runtime-capability-replay the script instead prints a psql script
that PREPAREs and EXECUTEs (with NULL arguments, inside a rolled-back
transaction) every production statement that calls a runtime account lock
capability.  scripts/database-role-boundary-db-ci.sh runs it as the reconciled
northstar_runtime login, so each such statement is proven to pass PostgreSQL's
executor-start privilege checks as the identity that runs it in production.
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "deploy/postgres-init/lib/northstar-capability-manifest.sql"

# Modules executed only by a non-runtime database identity.  Each entry names
# the relations it locks and the number of locking clauses per relation;
# drift in either direction fails, so a stale or widened exemption is caught.
NON_RUNTIME_LOCKS: dict[str, tuple[str, dict[str, int]]] = {
    "crates/contexts/upload/northstar-upload-postgres/src/migration.rs": (
        "offline `storage migrate` connects with the migrator role",
        {
            "upload_storage_authority": 1,
            "upload_storage_migration_items": 2,
            "upload_storage_migration_runs": 4,
        },
    ),
    "crates/contexts/workflows/northstar-data-tools/src/pie_repository.rs": (
        "PIE import connects with the migrator role",
        {"users": 1},
    ),
    "crates/contexts/workflows/northstar-workflows/src/account_lifecycle/break_glass.rs": (
        "the `admin` break-glass commands connect with the migrator role",
        {"users": 1},
    ),
}

# Modules whose statements run on the pool of another login, and the manifest
# workload of that login.  Each must still call a capability of that workload,
# so a stale exemption is caught.
NON_RUNTIME_CALLS: dict[str, tuple[str, str]] = {
    "crates/contexts/auth/northstar-auth-postgres/src/issuance.rs": (
        "auth",
        "the authentication pool issues grants and credentials",
    ),
    "crates/contexts/operations/northstar-operations-postgres/src/admin_commands/command_sessions.rs": (
        "command",
        "XEP-0133 command sessions use the command pool",
    ),
    "crates/contexts/workflows/northstar-workflows/src/admin_dispatch_repository.rs": (
        "command",
        "administrator operations are admitted on the command pool",
    ),
    "crates/contexts/upload/northstar-upload-postgres/src/capacity_audit.rs": (
        "storage",
        "upload metadata uses the storage pool",
    ),
    "crates/contexts/upload/northstar-upload-postgres/src/deletion.rs": (
        "storage",
        "upload metadata uses the storage pool",
    ),
    "crates/contexts/upload/northstar-upload-postgres/src/lifecycle.rs": (
        "storage",
        "upload metadata uses the storage pool",
    ),
    "crates/contexts/upload/northstar-upload-postgres/src/slots.rs": (
        "storage",
        "upload metadata uses the storage pool",
    ),
    "crates/contexts/upload/northstar-upload-postgres/src/storage_jobs.rs": (
        "storage",
        "upload metadata uses the storage pool",
    ),
    "crates/contexts/workflows/northstar-data-tools/src/pie_repository.rs": (
        "private",
        "PIE import connects with the migrator role",
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/authorization_identity.rs": (
        "private",
        "the RFC 7622 identity migration runs on the migrator pool",
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/remaining_identity.rs": (
        "private",
        "the RFC 7622 identity migration runs on the migrator pool",
    ),
}

# Modules executed only by a non-runtime database identity that write
# relations the runtime login may not write.  Each entry counts "<KIND>
# <relation>" findings ("dynamic" for a relation formatted at run time);
# drift in either direction fails.
IDENTITY_MIGRATION = "the RFC 7622 identity migration runs on the migrator pool"
# Modules executed only by a non-runtime database identity that take table
# locks the runtime login may not take.  Each entry counts "<MODE> <relation>"
# findings; drift in either direction fails.
NON_RUNTIME_TABLE_LOCKS: dict[str, tuple[str, dict[str, int]]] = {
    "crates/contexts/room/northstar-room-postgres/src/mix_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "ACCESS EXCLUSIVE mix_allowed": 1,
            "ACCESS EXCLUSIVE mix_banned": 1,
            "ACCESS EXCLUSIVE mix_channel_roles": 1,
            "ACCESS EXCLUSIVE mix_channels": 1,
            "ACCESS EXCLUSIVE mix_events": 1,
            "ACCESS EXCLUSIVE mix_invitations": 1,
            "ACCESS EXCLUSIVE mix_participant_identities": 1,
            "ACCESS EXCLUSIVE mix_participants": 1,
            # Migration 0233 makes mix_pam_memberships SELECT-only for
            # runtime; the migrator-pool identity migration keeps its lock.
            "ACCESS EXCLUSIVE mix_pam_memberships": 1,
            "ACCESS EXCLUSIVE mix_registered_nicks": 1,
        },
    ),
    "crates/contexts/upload/northstar-upload-postgres/src/migration.rs": (
        "offline `storage migrate` connects with the migrator role",
        {
            "ACCESS EXCLUSIVE upload_cleanup_queue": 2,
            "ACCESS EXCLUSIVE upload_slots": 2,
            "ACCESS EXCLUSIVE upload_storage_authority": 2,
            "ACCESS EXCLUSIVE upload_storage_jobs": 2,
            "ACCESS EXCLUSIVE upload_storage_migration_attempts": 1,
            "ACCESS EXCLUSIVE upload_storage_migration_items": 1,
            "ACCESS EXCLUSIVE upload_storage_migration_runs": 1,
        },
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/authorization_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "ACCESS EXCLUSIVE federation_runtime_rules": 1,
            "ACCESS EXCLUSIVE mam_preference_jids": 1,
            "ACCESS EXCLUSIVE muc_external_affiliations": 1,
        },
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/jid_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "ACCESS EXCLUSIVE pep_nodes": 1,
            "ACCESS EXCLUSIVE pep_subscriptions": 1,
            "ACCESS EXCLUSIVE pubsub_affiliations": 1,
            "ACCESS EXCLUSIVE pubsub_digest_queue": 1,
            "ACCESS EXCLUSIVE pubsub_items": 1,
            "ACCESS EXCLUSIVE pubsub_nodes": 1,
            "ACCESS EXCLUSIVE pubsub_subscriptions": 1,
        },
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/profile_identity.rs": (
        IDENTITY_MIGRATION,
        {"ACCESS EXCLUSIVE pep_items": 1},
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/push_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "ACCESS EXCLUSIVE push_delivery_attempts": 1,
            "ACCESS EXCLUSIVE push_subscriptions": 1,
        },
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/remaining_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "ACCESS EXCLUSIVE message_archive": 1,
            "ACCESS EXCLUSIVE mix_events": 1,
            "ACCESS EXCLUSIVE mix_muc_mirrors": 1,
            "ACCESS EXCLUSIVE muc_messages": 1,
            "ACCESS EXCLUSIVE muc_origin_admissions": 1,
            "ACCESS EXCLUSIVE muc_rooms": 1,
            "ACCESS EXCLUSIVE offline_messages": 1,
            "ACCESS EXCLUSIVE personal_message_admissions": 1,
            # Migration 0219 makes privacy_list_items SELECT-only for runtime;
            # the migrator-pool identity migration keeps its lock and rewrite.
            "ACCESS EXCLUSIVE privacy_list_items": 1,
            # Migration 0226 makes s2s_outbox SELECT-only for runtime; the
            # migrator-pool identity migration keeps its lock and rewrite.
            "ACCESS EXCLUSIVE s2s_outbox": 1,
        },
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/session_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "ACCESS EXCLUSIVE admin_command_sessions": 1,
            "ACCESS EXCLUSIVE api_muc_destroy_intents": 1,
            # Migration 0216 makes the operation journal SELECT-only for
            # runtime; the migrator-pool identity migration keeps its lock.
            "ACCESS EXCLUSIVE api_operation_journal": 1,
            "ACCESS EXCLUSIVE sm_resume_sessions": 1,
            "ACCESS EXCLUSIVE users": 1,
        },
    ),
}
NON_RUNTIME_WRITES: dict[str, tuple[str, dict[str, int]]] = {
    "crates/contexts/workflows/northstar-workflows/src/identity_migration.rs": (
        "`migrate_for_domain` records the hosted XMPP domain on the migrator pool",
        {"INSERT deployment_xmpp_domain": 1},
    ),
    "crates/contexts/room/northstar-room-postgres/src/muc/nick_conflict.rs": (
        IDENTITY_MIGRATION,
        {
            "UPDATE muc_affiliations": 1,
            "UPDATE muc_external_affiliations": 1,
            "UPDATE cluster_muc_occupancies": 1,
        },
    ),
    "crates/contexts/room/northstar-room-postgres/src/mix_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "INSERT jid_identity_migrations": 1,
            "UPDATE dynamic": 1,
            "UPDATE mix_channels": 1,
            "UPDATE mix_events": 1,
            "UPDATE mix_invitations": 1,
            "UPDATE mix_participant_identities": 1,
            "UPDATE mix_participants": 1,
            # Migration 0233: the migrator-pool identity migration keeps its
            # mix_pam_memberships rewrite.
            "UPDATE mix_pam_memberships": 1,
            "UPDATE mix_registered_nicks": 1,
        },
    ),
    "crates/contexts/upload/northstar-upload-postgres/src/migration.rs": (
        "offline `storage migrate` connects with the migrator role",
        {
            "INSERT upload_storage_migration_attempts": 1,
            "INSERT upload_storage_migration_items": 1,
            "INSERT upload_storage_migration_runs": 1,
            "UPDATE upload_slots": 1,
            "UPDATE upload_storage_authority": 1,
            "UPDATE upload_storage_migration_attempts": 4,
            "UPDATE upload_storage_migration_items": 3,
            "UPDATE upload_storage_migration_runs": 2,
        },
    ),
    "crates/contexts/workflows/northstar-data-tools/src/pie_repository.rs": (
        "PIE import connects with the migrator role",
        {
            "DELETE users": 1,
            "INSERT message_archive": 1,
            "INSERT offline_messages": 1,
            "INSERT pep_items": 1,
            "INSERT pep_nodes": 1,
            "INSERT pep_subscriptions": 1,
            "INSERT private_xml": 1,
            "INSERT users": 1,
            "INSERT vcards": 1,
        },
    ),
    "crates/contexts/workflows/northstar-workflows/src/account_lifecycle/break_glass.rs": (
        "the `admin` break-glass commands connect with the migrator role",
        {
            "DELETE api_sessions": 1,
            "UPDATE fast_tokens": 1,
            "UPDATE sm_resume_sessions": 1,
            "UPDATE users": 2,
        },
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/authorization_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "INSERT jid_identity_migrations": 1,
            "UPDATE dynamic": 1,
            "UPDATE federation_runtime_rules": 1,
        },
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/jid_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "INSERT jid_identity_migrations": 1,
            "UPDATE dynamic": 2,
            "UPDATE pep_nodes": 1,
            "UPDATE pep_subscriptions": 1,
            "UPDATE pubsub_nodes": 1,
        }
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/profile_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "INSERT jid_identity_migrations": 1,
            "UPDATE pep_items": 1,
        }
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/push_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "DELETE push_subscriptions": 1,
            "INSERT jid_identity_migrations": 1,
            "INSERT push_subscriptions": 1,
            "UPDATE push_delivery_attempts": 1,
        },
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/remaining_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "INSERT jid_identity_migrations": 1,
            "UPDATE message_archive": 1,
            "UPDATE mix_events": 1,
            "UPDATE mix_muc_mirrors": 1,
            "UPDATE muc_messages": 1,
            "UPDATE muc_origin_admissions": 1,
            "UPDATE muc_rooms": 1,
            "UPDATE offline_messages": 1,
            "UPDATE personal_message_admissions": 1,
            "UPDATE privacy_list_items": 1,
            "UPDATE s2s_outbox": 1,
        },
    ),
    "crates/contexts/workflows/northstar-workflows/src/identity_migration/session_identity.rs": (
        IDENTITY_MIGRATION,
        {
            "INSERT jid_identity_migrations": 1,
            "UPDATE admin_command_sessions": 1,
            "UPDATE api_muc_destroy_intents": 1,
            "UPDATE sm_resume_sessions": 1,
        },
    ),
}

RELATION_ROW = re.compile(
    r"^\s*\('([a-z_][a-z0-9_]*)',(TRUE|FALSE),(TRUE|FALSE),(TRUE|FALSE),"
    r"(TRUE|FALSE),'(?:sqlx|[0-9]{4})'\)[,;]\s*$",
    re.MULTILINE,
)
LOCK_CLAUSE = re.compile(
    r"\bFOR\s+(NO\s+KEY\s+UPDATE|KEY\s+SHARE|SHARE|UPDATE)\b"
    r"(?:\s+OF\s+(?P<of>[a-z_][a-z0-9_]*(?:\s*\.\s*[a-z_][a-z0-9_]*)?"
    r"(?:\s*,\s*[a-z_][a-z0-9_]*(?:\s*\.\s*[a-z_][a-z0-9_]*)?)*))?",
    re.IGNORECASE,
)
FROM_ITEM = re.compile(
    r"\b(?:FROM|JOIN)\s+(?:ONLY\s+)?"
    r"(?P<relation>\{[^{}]*\}|(?:[a-z_][a-z0-9_]*\s*\.\s*)?[a-z_][a-z0-9_]*)"
    r"(?P<call>\s*\()?"
    r"(?:\s+(?:AS\s+)?(?P<alias>(?!(?:WHERE|ON|USING|JOIN|LEFT|RIGHT|INNER|FULL|CROSS|"
    r"NATURAL|LATERAL|ORDER|GROUP|HAVING|LIMIT|OFFSET|FOR|WINDOW|UNION|EXCEPT|"
    r"INTERSECT|RETURNING|SET|TABLESAMPLE)\b)[a-z_][a-z0-9_]*))?",
    re.IGNORECASE,
)
STRING_CONSTANT = re.compile(
    r"\bconst\s+(?P<name>[A-Z][A-Z0-9_]*)\s*:\s*&\s*(?:'static\s+)?str\s*=\s*"
)
CONCAT_MACRO = re.compile(r"\bconcat!\s*\(")
CONSTANT_PLACEHOLDER = re.compile(r"(?<!\{)\{(?P<name>[A-Z][A-Z0-9_]*)\}(?!\})")
ITEM_KEYWORD = re.compile(
    r"(?:\s|#\s*\[[^\]]*\])*(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:async\s+|unsafe\s+|extern\s+(?:\"[^\"]*\"\s+)?)*"
    r"(?:fn|mod|impl|struct|enum|trait|type|const|static|use|let|macro_rules!)\b"
)
WRITE_TARGET = (
    r"(?P<relation>\{[^{}]*\}|(?:[a-z_][a-z0-9_]*\s*\.\s*)?(?!SET\b)[a-z_][a-z0-9_]*)"
)
WRITE_STATEMENTS = (
    ("INSERT", re.compile(r"\bINSERT\s+INTO\s+" + WRITE_TARGET, re.IGNORECASE)),
    (
        "UPDATE",
        re.compile(
            r"\bUPDATE\s+(?:ONLY\s+)?" + WRITE_TARGET
            + r"(?:\s+(?:AS\s+)?(?!SET\b)[a-z_][a-z0-9_]*)?\s+SET\b",
            re.IGNORECASE,
        ),
    ),
    ("DELETE", re.compile(r"\bDELETE\s+FROM\s+(?:ONLY\s+)?" + WRITE_TARGET, re.IGNORECASE)),
    (
        "TRUNCATE",
        re.compile(r"\bTRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?" + WRITE_TARGET, re.IGNORECASE),
    ),
    ("MERGE", re.compile(r"\bMERGE\s+INTO\s+(?:ONLY\s+)?" + WRITE_TARGET, re.IGNORECASE)),
)
TABLE_LOCK_STATEMENT = re.compile(
    r"\bLOCK\s+TABLE\s+(?:ONLY\s+)?"
    r"(?P<relations>(?:\{[^{}]*\}|(?:[a-z_][a-z0-9_]*\s*\.\s*)?[a-z_][a-z0-9_]*)"
    r"(?:\s*,\s*(?:\{[^{}]*\}|(?:[a-z_][a-z0-9_]*\s*\.\s*)?[a-z_][a-z0-9_]*))*)"
    r"(?:\s+IN\s+(?P<mode>ACCESS\s+SHARE|ROW\s+SHARE|ROW\s+EXCLUSIVE|"
    r"SHARE\s+UPDATE\s+EXCLUSIVE|SHARE\s+ROW\s+EXCLUSIVE|SHARE|EXCLUSIVE|"
    r"ACCESS\s+EXCLUSIVE)\s+MODE)?",
)
# The runtime manifest privileges that let PostgreSQL grant each lock mode.
TABLE_LOCK_PRIVILEGES = {
    "ACCESS SHARE": ("SELECT",),
    "ROW SHARE": ("UPDATE", "DELETE"),
    "ROW EXCLUSIVE": ("INSERT", "UPDATE", "DELETE"),
    "SHARE UPDATE EXCLUSIVE": ("UPDATE", "DELETE"),
    "SHARE": ("UPDATE", "DELETE"),
    "SHARE ROW EXCLUSIVE": ("UPDATE", "DELETE"),
    "EXCLUSIVE": ("UPDATE", "DELETE"),
    "ACCESS EXCLUSIVE": ("UPDATE", "DELETE"),
}
RUNTIME_LOCK_CAPABILITY_CALL = re.compile(
    r"\bnorthstar_lock_(?:user_rows_(?:key_share|share|update)|auth_generation|enabled_user_name)\s*\("
)
REPLAY_STATEMENT_START = re.compile(r"^\s*(?:SELECT|WITH|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
CFG_ATTRIBUTE = re.compile(r"#\s*\[\s*cfg\s*\(", re.IGNORECASE)
TEST_ONLY_PREDICATE = re.compile(
    r'^(?:test|feature\s*=\s*"test-support"|any\((?:\s*(?:test|feature\s*=\s*"test-support")\s*,?)+\))$'
)


def fail(message: str) -> "NoReturn":
    print(f"runtime row-lock check failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def runtime_read_only_relations(manifest_text: str) -> set[str]:
    rows = RELATION_ROW.findall(manifest_text)
    if not rows:
        fail("canonical manifest contains no runtime relation rows")
    read_only = {name for name, _select, _insert, update, _delete in rows if update == "FALSE"}
    if "users" not in read_only:
        fail("the runtime relation manifest no longer keeps users read-only")
    return read_only


def runtime_relation_privileges(manifest_text: str) -> dict[str, dict[str, bool]]:
    privileges = {
        name: {
            "SELECT": select == "TRUE",
            "INSERT": insert == "TRUE",
            "UPDATE": update == "TRUE",
            "DELETE": delete == "TRUE",
        }
        for name, select, insert, update, delete in RELATION_ROW.findall(manifest_text)
    }
    if not privileges:
        fail("canonical manifest contains no runtime relation rows")
    return privileges


def mask_rust(text: str) -> tuple[str, list[tuple[int, int, str]]]:
    """Blank comments and literal bodies; return the mask and string literals.

    The mask keeps every offset and newline so braces and attributes can be
    matched without being confused by SQL text.  Each literal is returned as
    (start offset, end offset, decoded body); a normal string's line
    continuations are folded the way rustc folds them.
    """

    masked = list(text)
    literals: list[tuple[int, int, str]] = []
    index = 0
    length = len(text)

    def blank(start: int, end: int) -> None:
        for position in range(start, end):
            if masked[position] not in "\r\n":
                masked[position] = " "

    while index < length:
        character = text[index]
        following = text[index + 1] if index + 1 < length else ""
        if character == "/" and following == "/":
            end = text.find("\n", index)
            end = length if end < 0 else end
            blank(index, end)
            index = end
            continue
        if character == "/" and following == "*":
            depth = 1
            end = index + 2
            while end < length and depth:
                if text.startswith("/*", end):
                    depth += 1
                    end += 2
                elif text.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            blank(index, end)
            index = end
            continue
        raw = re.match(r'(?:b|c)?r(#*)"', text[index : index + 260])
        if raw and (index == 0 or not (text[index - 1].isalnum() or text[index - 1] == "_")):
            hashes = raw.group(1)
            body_start = index + raw.end()
            terminator = '"' + hashes
            body_end = text.find(terminator, body_start)
            if body_end < 0:
                fail("unterminated raw string literal")
            literals.append((index, body_end + len(terminator), text[body_start:body_end]))
            blank(body_start, body_end)
            index = body_end + len(terminator)
            continue
        if character == '"' or (
            character in "bc"
            and following == '"'
            and (index == 0 or not (text[index - 1].isalnum() or text[index - 1] == "_"))
        ):
            body_start = index + (1 if character == '"' else 2)
            cursor = body_start
            decoded: list[str] = []
            while cursor < length and text[cursor] != '"':
                if text[cursor] == "\\":
                    escaped = text[cursor + 1] if cursor + 1 < length else ""
                    if escaped == "\n":
                        cursor += 2
                        while cursor < length and text[cursor] in " \t\r\n":
                            cursor += 1
                        continue
                    decoded.append({"n": "\n", "t": "\t", "r": "\r"}.get(escaped, escaped))
                    cursor += 2
                    continue
                decoded.append(text[cursor])
                cursor += 1
            if cursor >= length:
                fail("unterminated string literal")
            literals.append((index, cursor + 1, "".join(decoded)))
            blank(body_start, cursor)
            index = cursor + 1
            continue
        if character == "'":
            # A char literal ('x', '\n', '\u{..}'); a lifetime has no closing quote.
            char_literal = re.match(r"'(?:\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.)|[^\\'])'", text[index : index + 12])
            if char_literal:
                blank(index + 1, index + char_literal.end() - 1)
                index += char_literal.end()
                continue
        index += 1
    return "".join(masked), literals


def matching_bracket(masked: str, opening: int) -> int:
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = [pairs[masked[opening]]]
    index = opening + 1
    while index < len(masked):
        character = masked[index]
        if character in pairs:
            stack.append(pairs[character])
        elif character in ")]}":
            if not stack or character != stack.pop():
                fail(f"unbalanced bracket at offset {index}")
            if not stack:
                return index
        index += 1
    fail(f"unterminated bracket at offset {opening}")


def item_end(masked: str, start: int) -> int:
    """Return the end of the item, statement, field or arm starting at start.

    A keyword-introduced item (fn, mod, impl, const, ...) ends only at `;` or
    its block, because commas in its generics or signature do not end it.  A
    field, arm or expression also ends at a top-level comma; stopping early
    there only narrows the exclusion, never widens it.
    """

    keyword = ITEM_KEYWORD.match(masked, start)
    commas_end_item = keyword is None
    index = start
    while index < len(masked):
        character = masked[index]
        if character == "#" and masked[index + 1 : index + 2] == "[":
            index = matching_bracket(masked, index + 1) + 1
            continue
        if character in "([":
            index = matching_bracket(masked, index) + 1
            continue
        if character == "{":
            return matching_bracket(masked, index) + 1
        if character == ";" or (character == "," and commas_end_item):
            return index + 1
        if character in ")]}":
            return index
        index += 1
    return index


def test_only_regions(text: str, masked: str) -> list[tuple[int, int]]:
    regions: list[tuple[int, int]] = []
    for attribute in CFG_ATTRIBUTE.finditer(masked):
        opening = masked.index("(", attribute.start())
        closing = matching_bracket(masked, opening)
        # The mask blanks string bodies, so read the predicate from the source.
        predicate = re.sub(r"\s+", " ", text[opening + 1 : closing]).strip()
        if not TEST_ONLY_PREDICATE.match(predicate):
            continue
        bracket_end = masked.index("]", closing) + 1
        regions.append((attribute.start(), item_end(masked, bracket_end)))
    return regions


def string_constants(masked: str, literals: list[tuple[int, int, str]]) -> dict[str, str]:
    """Return NAME -> body for each `const NAME: &str = "...";` of a module."""

    by_start = {start: (end, body) for start, end, body in literals}
    constants: dict[str, str] = {}
    for declaration in STRING_CONSTANT.finditer(masked):
        literal = by_start.get(declaration.end())
        # Only a constant whose whole value is one literal is resolvable.
        if literal is None or not re.match(r"\s*;", masked[literal[0] :]):
            continue
        constants[declaration.group("name")] = literal[1]
    return constants


def concat_units(
    masked: str, literals: list[tuple[int, int, str]]
) -> list[tuple[int, int, list[tuple[int, str]]]]:
    """Return (start, end, segments) for each outermost concat! invocation.

    segments are (literal start, body) for the literals passed directly to
    concat!; a nested macro's own arguments are not SQL text and are skipped.
    """

    by_start = {start: (end, body) for start, end, body in literals}
    units: list[tuple[int, int, list[tuple[int, str]]]] = []
    covered_until = -1
    for call in CONCAT_MACRO.finditer(masked):
        if call.start() < covered_until:
            continue
        opening = call.end() - 1
        closing = matching_bracket(masked, opening)
        covered_until = closing
        segments: list[tuple[int, str]] = []
        index = opening + 1
        while index < closing:
            if index in by_start:
                end, body = by_start[index]
                segments.append((index, body))
                index = end
            elif masked[index] in "([{":
                index = matching_bracket(masked, index) + 1
            else:
                index += 1
        units.append((call.start(), closing + 1, segments))
    return units


def statement_units(
    masked: str, literals: list[tuple[int, int, str]]
) -> list[tuple[int, int, list[tuple[int, str]]]]:
    """Each concat! invocation, and each literal outside one, in source order."""

    units = [unit for unit in concat_units(masked, literals) if unit[2]]
    joined = [(start, end) for start, end, _segments in units]
    units.extend(
        (start, end, [(start, body)])
        for start, end, body in literals
        if not any(unit_start <= start and end <= unit_end for unit_start, unit_end in joined)
    )
    return sorted(units)


def segment_line(text: str, segments: list[tuple[int, str]], offset: int) -> int:
    """The source line of a joined statement's offset."""

    for start, body in segments:
        if offset < len(body):
            return text.count("\n", 0, start) + 1 + body.count("\n", 0, offset)
        offset -= len(body)
    start, body = segments[-1]
    return text.count("\n", 0, start) + 1 + body.count("\n")


def module_constants(text: str) -> dict[str, str]:
    return string_constants(*mask_rust(text))


def crate_key(relative: str) -> str:
    """The crate a production module belongs to: its path up to `src/`."""

    marker = relative.find("src/")
    return relative[: marker + len("src/")] if marker >= 0 else relative


def crate_constants(files: list[Path]) -> dict[str, dict[str, str]]:
    """Return crate -> NAME -> body for names declared with one body there."""

    bodies: dict[str, dict[str, set[str]]] = {}
    for path in files:
        crate = crate_key(path.relative_to(ROOT).as_posix())
        for name, body in module_constants(path.read_text(encoding="utf-8")).items():
            bodies.setdefault(crate, {}).setdefault(name, set()).add(body)
    return {
        crate: {name: next(iter(values)) for name, values in names.items() if len(values) == 1}
        for crate, names in bodies.items()
    }


def expand_constants(body: str, constants: dict[str, str]) -> str:
    """Replace each `{NAME}` format placeholder naming a known constant."""

    return CONSTANT_PLACEHOLDER.sub(
        lambda placeholder: constants.get(placeholder.group("name"), placeholder.group(0)),
        body,
    )


def locked_relations(sql: str) -> list[tuple[int, str, list[str]]]:
    """Return (offset, strength, relations) for each locking clause in sql."""

    results: list[tuple[int, str, list[str]]] = []
    for clause in LOCK_CLAUSE.finditer(sql):
        before = sql[: clause.start()]
        statement = before[before.rfind(";") + 1 :]
        depth = 0
        start = 0
        for position in range(len(statement) - 1, -1, -1):
            character = statement[position]
            if character == ")":
                depth += 1
            elif character == "(":
                if depth == 0:
                    start = position + 1
                    break
                depth -= 1
        select = statement[start:]
        flattened = None
        while flattened != select:
            flattened = select
            select = re.sub(r"\((?:[^()]*)\)", lambda match: "(" + " " * (len(match.group(0)) - 2) + ")", select)
        from_items = []
        for item in FROM_ITEM.finditer(select):
            if item.group("call"):
                continue  # A set-returning function is not a lockable relation.
            relation = re.sub(r"\s+", "", item.group("relation")).lower()
            relation = relation.split(".")[-1] if not relation.startswith("{") else relation
            alias = (item.group("alias") or relation).lower()
            from_items.append((relation, alias))
        if clause.group("of"):
            named = [
                re.sub(r"\s+", "", name).split(".")[-1].lower()
                for name in clause.group("of").split(",")
            ]
            by_alias = {alias: relation for relation, alias in from_items}
            relations = [by_alias.get(name, name) for name in named]
        else:
            relations = [relation for relation, _alias in from_items]
        strength = re.sub(r"\s+", " ", clause.group(1).upper())
        results.append((clause.start(), strength, relations))
    return results


def production_files() -> list[Path]:
    roots = sorted(
        {
            path
            for pattern in ("crates/**/src/lib.rs", "crates/**/src/main.rs", "crates/**/src/bin/*.rs")
            for path in ROOT.glob(pattern)
        }
        | {path for path in (ROOT / "src/main.rs", ROOT / "src/lib.rs") if path.exists()}
    )
    if not roots:
        fail("no production crate roots were found")
    files: set[Path] = set()
    for root in roots:
        try:
            output = subprocess.check_output(
                [
                    "node",
                    "scripts/lib/source-module.mjs",
                    "files",
                    "--production",
                    root.relative_to(ROOT).as_posix(),
                ],
                cwd=ROOT,
                text=True,
                stderr=subprocess.PIPE,
            )
        except (OSError, subprocess.CalledProcessError) as error:
            detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) else error
            fail(f"could not enumerate production modules of {root.relative_to(ROOT)}: {detail}")
        files.update(ROOT / name for name in output.splitlines() if name)
    return sorted(files)


def scan(
    text: str,
    read_only: set[str],
    known: set[str],
    shared_constants: dict[str, str] | None = None,
) -> list[tuple[int, str, str]]:
    """Return (line, strength, relation) for every forbidden or unresolvable lock.

    shared_constants holds the crate's other string constants; the module's
    own declarations take precedence over them.
    """

    masked, literals = mask_rust(text)
    regions = test_only_regions(text, masked)
    constants = {**(shared_constants or {}), **string_constants(masked, literals)}
    findings: list[tuple[int, str, str]] = []
    for start, end, segments in statement_units(masked, literals):
        if any(region_start <= start and end <= region_end for region_start, region_end in regions):
            continue
        body = "".join(segment for _start, segment in segments)
        sql = expand_constants(body, constants)
        for offset, strength, relations in locked_relations(sql):
            # An expanded statement is reported at its first literal's line.
            line = segment_line(text, segments, offset if sql == body else 0)
            if not relations:
                findings.append((line, strength, "unresolved relation"))
            for relation in relations:
                if relation.startswith("{"):
                    findings.append((line, strength, f"dynamic relation {relation}"))
                elif relation not in known:
                    findings.append((line, strength, f"unknown relation {relation}"))
                elif relation in read_only:
                    findings.append((line, strength, relation))
    return findings


def scan_writes(text: str, privileges: dict[str, dict[str, bool]]) -> list[tuple[int, str, str]]:
    """Return (line, kind, relation) for every write runtime may not perform."""

    findings: list[tuple[int, str, str]] = []
    for line, body in production_literals(text):
        for kind, pattern in WRITE_STATEMENTS:
            for match in pattern.finditer(body):
                relation = re.sub(r"\s+", "", match.group("relation")).lower()
                at = line + body.count("\n", 0, match.start())
                if relation.startswith("{"):
                    findings.append((at, kind, f"dynamic relation {relation}"))
                    continue
                if relation.startswith("pg_temp."):
                    continue
                relation = relation.removeprefix("public.")
                if "." in relation:
                    findings.append((at, kind, f"foreign relation {relation}"))
                elif relation not in privileges:
                    findings.append((at, kind, f"unknown relation {relation}"))
                elif kind in ("TRUNCATE", "MERGE") or not privileges[relation][kind]:
                    findings.append((at, kind, relation))
    return findings


def scan_table_locks(
    text: str, privileges: dict[str, dict[str, bool]]
) -> list[tuple[int, str, str]]:
    """Return (line, mode, relation) for every table lock runtime may not take."""

    findings: list[tuple[int, str, str]] = []
    for line, body in production_literals(text):
        for match in TABLE_LOCK_STATEMENT.finditer(body):
            # LOCK TABLE without IN ... MODE takes ACCESS EXCLUSIVE.
            mode = re.sub(r"\s+", " ", match.group("mode") or "ACCESS EXCLUSIVE").upper()
            at = line + body.count("\n", 0, match.start())
            for relation in match.group("relations").split(","):
                relation = re.sub(r"\s+", "", relation).lower()
                if relation.startswith("{"):
                    findings.append((at, mode, f"dynamic relation {relation}"))
                    continue
                relation = relation.removeprefix("public.")
                if "." in relation:
                    findings.append((at, mode, f"foreign relation {relation}"))
                elif relation not in privileges:
                    findings.append((at, mode, f"unknown relation {relation}"))
                elif not any(privileges[relation][kind] for kind in TABLE_LOCK_PRIVILEGES[mode]):
                    findings.append((at, mode, relation))
    return findings


def self_test_table_locks() -> None:
    privileges = {
        **SELF_TEST_PRIVILEGES,
        "message_archive": {"SELECT": True, "INSERT": False, "UPDATE": False, "DELETE": False},
        "insert_only": {"SELECT": True, "INSERT": True, "UPDATE": False, "DELETE": False},
    }
    cases = {
        'q("LOCK TABLE message_archive IN SHARE MODE")': ["SHARE message_archive"],
        'q("LOCK TABLE message_archive IN ACCESS SHARE MODE")': [],
        'q("LOCK TABLE private_xml, message_archive IN ROW EXCLUSIVE MODE")': [
            "ROW EXCLUSIVE message_archive"
        ],
        'q("LOCK TABLE insert_only IN ROW EXCLUSIVE MODE")': [],
        'q("LOCK TABLE insert_only IN SHARE ROW EXCLUSIVE MODE")': [
            "SHARE ROW EXCLUSIVE insert_only"
        ],
        'q("LOCK TABLE public.message_archive")': ["ACCESS EXCLUSIVE message_archive"],
        'q("LOCK TABLE private_xml,\n    message_archive IN SHARE MODE")': [
            "SHARE message_archive"
        ],
        'q("LOCK TABLE no_such_relation IN SHARE MODE")': [
            "SHARE unknown relation no_such_relation"
        ],
        'format!("LOCK TABLE {table} IN SHARE MODE")': ["SHARE dynamic relation {table}"],
        'q("SELECT northstar_offline_messages_lock_share()")': [],
        '#[cfg(test)]\nmod tests { fn f() { q("LOCK TABLE message_archive IN SHARE MODE"); } }': [],
    }
    for source, expected in cases.items():
        actual = [f"{mode} {relation}" for _line, mode, relation in scan_table_locks(source, privileges)]
        if actual != expected:
            fail(f"table-lock self-test drifted for {source!r}: expected {expected}, got {actual}")


def write_exemption_key(kind: str, relation: str) -> str | None:
    if relation.startswith("dynamic relation "):
        return f"{kind} dynamic"
    if relation.startswith(("unknown relation ", "foreign relation ")):
        return None
    return f"{kind} {relation}"


def self_test_writes() -> None:
    privileges = SELF_TEST_PRIVILEGES
    cases = {
        'q("UPDATE users SET is_admin=TRUE WHERE id=$1")': ["UPDATE users"],
        'q("INSERT INTO fast_tokens(id) VALUES($1)")': ["INSERT fast_tokens"],
        'q("DELETE FROM public.webauthn_challenges WHERE id=$1")': ["DELETE webauthn_challenges"],
        'q("WITH gone AS (DELETE FROM webauthn_challenges WHERE id=$1 RETURNING id)\n'
        '     SELECT count(*) FROM gone")': ["DELETE webauthn_challenges"],
        'q("UPDATE private_xml AS pref SET default_mode=$2 WHERE pref.user_id=$1")': [],
        'q("INSERT INTO private_xml(user_id) VALUES($1)\n'
        '     ON CONFLICT (user_id) DO UPDATE SET default_mode=EXCLUDED.default_mode")': [],
        'q("INSERT INTO pg_temp.northstar_capability_manifest VALUES($1)")': [],
        'q("SELECT id FROM users WHERE id IN (SELECT user_id FROM fast_tokens)")': [],
        'format!("UPDATE {table} SET jid=$1")': ["UPDATE dynamic relation {table}"],
        'q("INSERT INTO no_such_relation(a) VALUES(1)")': ["INSERT unknown relation no_such_relation"],
        'q("DELETE FROM other.users")': ["DELETE foreign relation other.users"],
        'q("TRUNCATE private_xml")': ["TRUNCATE private_xml"],
        '#[cfg(test)]\nmod tests { fn f() { q("DELETE FROM users"); } }': [],
        '// q("UPDATE users SET is_admin=TRUE")\nlet x = 1;': [],
    }
    for source, expected in cases.items():
        actual = [f"{kind} {relation}" for _line, kind, relation in scan_writes(source, privileges)]
        if actual != expected:
            fail(f"write self-test drifted for {source!r}: expected {expected}, got {actual}")


SELF_TEST_PRIVILEGES: dict[str, dict[str, bool]] = {
    # A synthetic runtime manifest: later migrations never change the cases.
    name: {"SELECT": True, "INSERT": insert, "UPDATE": update, "DELETE": delete}
    for name, insert, update, delete in (
        ("users", False, False, False),
        ("fast_tokens", False, False, False),
        ("api_sessions", True, False, True),
        ("webauthn_challenges", True, True, False),
        ("legal_hold_scopes", True, True, True),
        ("private_xml", True, True, True),
        ("pubsub_subscriptions", True, True, True),
    )
}


def self_test() -> None:
    privileges = SELF_TEST_PRIVILEGES
    read_only = {name for name, allowed in privileges.items() if not allowed["UPDATE"]}
    known = set(privileges)
    cases = {
        'sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")': ["users"],
        'q("SELECT TRUE FROM users AS actor JOIN api_sessions AS session ON session.user_id=actor.id\n'
        '     WHERE actor.id=$1 FOR UPDATE OF actor,session")': ["users", "api_sessions"],
        'q("SELECT pref.user_id FROM private_xml pref JOIN users ON users.id=pref.user_id FOR UPDATE OF pref")': [],
        'q("SELECT token.id FROM fast_tokens token WHERE token.user_id=$1 FOR UPDATE")': ["fast_tokens"],
        'q("SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 FOR SHARE)")': ["users"],
        'q("SELECT locked.id FROM northstar_lock_user_rows_update(ARRAY[$1::uuid]) locked")': [],
        'q("INSERT INTO legal_hold_scopes(a,b) SELECT $1,id FROM users WHERE id=$2 FOR KEY SHARE")': ["users"],
        'format!("SELECT id FROM {table} WHERE id=$1 FOR KEY SHARE")': ["dynamic relation {table}"],
        'q(r#"SELECT id FROM users\n WHERE id=$1 FOR NO KEY UPDATE"#)': ["users"],
        'q("SELECT id FROM users \\\n    WHERE id=$1 FOR SHARE")': ["users"],
        '// q("SELECT id FROM users FOR UPDATE")\nlet x = 1;': [],
        '#[cfg(test)]\nmod tests { fn f() { q("SELECT id FROM users FOR UPDATE"); } }': [],
        '#[cfg(any(test, feature = "test-support"))]\npub async fn f(a: [u8; 2]) { q("SELECT id FROM users FOR UPDATE"); }\n'
        'fn g() { q("SELECT id FROM users FOR SHARE"); }': ["users"],
        '#[cfg(not(test))]\nfn f() { q("SELECT id FROM users FOR UPDATE"); }': ["users"],
        '#[cfg(any(test, feature = "test-support"))]\nasync fn f(tx: &mut T<\'_, P>) -> Result<(), E> {\n'
        '    q("SELECT id FROM users FOR UPDATE");\n}': [],
        'fn f() { let c = \'"\'; q("SELECT id FROM users FOR UPDATE"); }': ["users"],
        'const ACCOUNT: &str = "SELECT TRUE FROM users WHERE id=$1";\n'
        'fn f() { q(&format!("{ACCOUNT} FOR SHARE")); }': ["users"],
        'pub(super) const PREFS: &\'static str = "SELECT 1 FROM private_xml AS pref\n'
        '     JOIN users AS account ON account.id=pref.user_id";\n'
        'fn f() { q(&format!("{PREFS} FOR UPDATE OF pref")); }': [],
        'const PREFS: &str = "SELECT 1 FROM private_xml AS pref";\n'
        'fn f() { q(&format!("{PREFS} FOR UPDATE OF archive")); }': ["unknown relation archive"],
        'fn f() { q(&format!("{ELSEWHERE} FOR UPDATE")); }': ["unresolved relation"],
        'const PREFS: &str = "SELECT 1 FROM private_xml";\n'
        'fn f() { q(&format!("{{PREFS}} FOR UPDATE")); }': ["unresolved relation"],
        'q("SELECT id FROM no_such_relation FOR SHARE")': ["unknown relation no_such_relation"],
        'q(concat!("SELECT pref.user_id FROM private_xml AS pref WHERE ",\n'
        '    current!("pref", "$1"), " FOR SHARE OF pref"))': [],
        'q(concat!("SELECT account.id FROM users AS account\\n WHERE ", fence!("account"),\n'
        '    "\\n FOR UPDATE OF account"))': ["users"],
        'fn f(u: bool) { let suffix = if u { " FOR UPDATE" } else { "" }; }': ["unresolved relation"],
    }
    for source, expected in cases.items():
        actual = [relation for _line, _strength, relation in scan(source, read_only, known)]
        if actual != expected:
            fail(f"self-test drifted for {source!r}: expected {expected}, got {actual}")
    # A constant of another module of the crate resolves; the module's own
    # declaration takes precedence over it.
    shared = {"ROW": "SELECT s.id FROM users AS s"}
    for source, expected in {
        'fn f() { q(&format!("{ROW} FOR UPDATE OF s")); }': ["users"],
        'const ROW: &str = "SELECT s.id FROM pubsub_subscriptions AS s";\n'
        'fn f() { q(&format!("{ROW} FOR UPDATE OF s")); }': [],
    }.items():
        actual = [relation for _line, _strength, relation in scan(source, read_only, known, shared)]
        if actual != expected:
            fail(f"self-test drifted for {source!r}: expected {expected}, got {actual}")
    joined = 'fn f() {\n    q(concat!(\n        "SELECT id FROM users\\n",\n        "FOR SHARE"));\n}'
    if [line for line, _strength, _relation in scan(joined, read_only, known)] != [4]:
        fail("self-test drifted: a joined statement's lock is reported at its own line")
    if crate_key("crates/a/b/src/c/d.rs") != "crates/a/b/src/" or crate_key("src/main.rs") != "src/":
        fail("self-test drifted for crate_key")


def production_literals(text: str) -> list[tuple[int, str]]:
    """Return (line, body) for every string literal outside test-only items."""

    masked, literals = mask_rust(text)
    regions = test_only_regions(text, masked)
    return [
        (text.count("\n", 0, start) + 1, body)
        for start, end, body in literals
        if not any(region_start <= start and end <= region_end for region_start, region_end in regions)
    ]


CAPABILITY_ROW = re.compile(r"\('(northstar_\w+)\([^)]*\)','(runtime|storage|command|auth|private)','")
SQL_STRING = re.compile(r"'(?:[^']|'')*'")
CAPABILITY_CALL = re.compile(r"\b(northstar_\w+)\s*\(")


def capability_workloads(manifest_text: str) -> dict[str, set[str]]:
    workloads: dict[str, set[str]] = {}
    for name, workload in CAPABILITY_ROW.findall(manifest_text):
        workloads.setdefault(name, set()).add(workload)
    if not any("runtime" in granted for granted in workloads.values()):
        fail("the capability manifest lists no runtime capability")
    return workloads


def foreign_calls(text: str, workloads: dict[str, set[str]]) -> list[tuple[int, str, set[str]]]:
    """Calls of capabilities the runtime login cannot execute.

    A signature inside a SQL string is a catalog check, not a call.
    """
    return [
        (line, name, workloads[name])
        for line, body in production_literals(text)
        for name in CAPABILITY_CALL.findall(SQL_STRING.sub("''", body))
        if name in workloads and "runtime" not in workloads[name]
    ]


def self_test_calls() -> None:
    workloads = capability_workloads(
        "('northstar_a(uuid)','runtime','0001'),('northstar_b(uuid,text)','auth','0001')"
    )
    source = (
        'fn a() { q("SELECT northstar_a($1)"); q("SELECT x.northstar_b ($1,$2)"); '
        'q("SELECT to_regprocedure(\'northstar_b(uuid,text)\')"); }\n'
        '#[cfg(test)]\nmod tests { fn b() { q("SELECT northstar_b($1,$2)"); } }\n'
    )
    found = [(name, sorted(granted)) for _, name, granted in foreign_calls(source, workloads)]
    if found != [("northstar_b", ["auth"])]:
        fail(f"capability call self-test failed: {found}")


def capability_replay_statements(files: list[Path]) -> list[tuple[str, str]]:
    statements: list[tuple[str, str]] = []
    for path in files:
        relative = path.relative_to(ROOT).as_posix()
        for line, body in production_literals(path.read_text(encoding="utf-8")):
            if not RUNTIME_LOCK_CAPABILITY_CALL.search(body):
                continue
            sql = body.strip().rstrip(";").rstrip()
            if not REPLAY_STATEMENT_START.match(sql) or ";" in sql or "\\" in sql:
                fail(f"{relative}:{line} calls a runtime lock capability outside one replayable statement")
            statements.append((f"{relative}:{line}", sql))
    if not statements:
        fail("no production statement calls a runtime account lock capability")
    for capability in ("key_share", "share", "update"):
        if not any(f"northstar_lock_user_rows_{capability}(" in sql for _label, sql in statements):
            fail(f"no production statement calls northstar_lock_user_rows_{capability}")
    return statements


# The replay first runs the pre-0162 statement shape.  The database must report
# 42501 for it, which proves the harness surfaces a privilege failure.
REPLAY_CANARY = ("canary:direct-account-lock", "SELECT id FROM users WHERE id=$1 FOR UPDATE")


def emit_capability_replay(statements: list[tuple[str, str]]) -> str:
    lines = [
        "-- Generated by scripts/check-runtime-row-locks.py --emit-runtime-capability-replay.",
        "\\set ON_ERROR_STOP off",
        "\\o /dev/null",
    ]
    for label, sql in [REPLAY_CANARY, *statements]:
        lines += [
            "BEGIN;",
            "PREPARE northstar_ci_replay AS",
            f"{sql};",
            "\\if :ERROR",
            f"\\echo REPLAY {label} PREPARE :LAST_ERROR_SQLSTATE",
            "\\else",
            "SELECT CASE WHEN pg_catalog.cardinality(parameter_types)=0",
            "            THEN 'EXECUTE northstar_ci_replay'",
            "            ELSE 'EXECUTE northstar_ci_replay(' || pg_catalog.array_to_string(",
            "                   pg_catalog.array_fill('NULL'::pg_catalog.text,",
            "                     ARRAY[pg_catalog.cardinality(parameter_types)]),',') || ')'",
            "       END AS northstar_ci_replay_execute",
            "  FROM pg_catalog.pg_prepared_statements WHERE name='northstar_ci_replay' \\gset",
            ":northstar_ci_replay_execute;",
            "\\if :ERROR",
            f"\\echo REPLAY {label} EXECUTE :LAST_ERROR_SQLSTATE",
            "\\else",
            f"\\echo REPLAY {label} EXECUTE 00000",
            "\\endif",
            "\\endif",
            "ROLLBACK;",
            # A prepared statement belongs to the session, not the transaction.
            "DEALLOCATE ALL;",
            "\\unset northstar_ci_replay_execute",
        ]
    lines.append(f"\\echo REPLAY-COUNT {len(statements)}")
    return "\n".join(lines) + "\n"


def main() -> None:
    try:
        manifest_text = MANIFEST.read_text(encoding="utf-8")
    except OSError as error:
        fail(f"could not read {MANIFEST.relative_to(ROOT)}: {error}")
    read_only = runtime_read_only_relations(manifest_text)
    privileges = runtime_relation_privileges(manifest_text)
    self_test()
    self_test_writes()
    self_test_table_locks()
    self_test_calls()
    arguments = sys.argv[1:]
    if arguments == ["--emit-runtime-capability-replay"]:
        sys.stdout.write(emit_capability_replay(capability_replay_statements(production_files())))
        return
    if arguments:
        fail("usage: check-runtime-row-locks.py [--emit-runtime-capability-replay]")

    violations: list[str] = []
    exempted: dict[str, Counter[str]] = {path: Counter() for path in NON_RUNTIME_LOCKS}
    files = production_files()
    known = set(privileges)
    shared_constants = crate_constants(files)
    for path in files:
        relative = path.relative_to(ROOT).as_posix()
        findings = scan(
            path.read_text(encoding="utf-8"),
            read_only,
            known,
            shared_constants.get(crate_key(relative), {}),
        )
        for line, strength, relation in findings:
            if relative in NON_RUNTIME_LOCKS and relation in known:
                exempted[relative][relation] += 1
                continue
            violations.append(f"{relative}:{line} FOR {strength} locks {relation}")
    write_violations: list[str] = []
    write_exempted: dict[str, Counter[str]] = {path: Counter() for path in NON_RUNTIME_WRITES}
    for path in files:
        relative = path.relative_to(ROOT).as_posix()
        for line, kind, relation in scan_writes(path.read_text(encoding="utf-8"), privileges):
            key = write_exemption_key(kind, relation)
            if relative in NON_RUNTIME_WRITES and key is not None:
                write_exempted[relative][key] += 1
                continue
            write_violations.append(f"{relative}:{line} {kind} {relation}")
    workloads = capability_workloads(manifest_text)
    call_violations: list[str] = []
    calls_exempted: set[str] = set()
    for path in files:
        relative = path.relative_to(ROOT).as_posix()
        for line, name, granted in foreign_calls(path.read_text(encoding="utf-8"), workloads):
            if relative in NON_RUNTIME_CALLS and NON_RUNTIME_CALLS[relative][0] in granted:
                calls_exempted.add(relative)
                continue
            call_violations.append(f"{relative}:{line} {name} ({', '.join(sorted(granted))})")
    if call_violations:
        fail(
            "runtime SQL calls capabilities the manifest gives to another login:\n  "
            + "\n  ".join(call_violations)
        )
    stale = sorted(set(NON_RUNTIME_CALLS) - calls_exempted)
    if stale:
        fail(f"non-runtime call exemptions are no longer needed: {', '.join(stale)}")
    table_lock_violations: list[str] = []
    table_lock_exempted: dict[str, Counter[str]] = {
        path: Counter() for path in NON_RUNTIME_TABLE_LOCKS
    }
    for path in files:
        relative = path.relative_to(ROOT).as_posix()
        for line, mode, relation in scan_table_locks(path.read_text(encoding="utf-8"), privileges):
            key = write_exemption_key(mode, relation)
            if relative in NON_RUNTIME_TABLE_LOCKS and key is not None:
                table_lock_exempted[relative][key] += 1
                continue
            table_lock_violations.append(f"{relative}:{line} LOCK {relation} IN {mode} MODE")
    for relative, (reason, expected) in NON_RUNTIME_TABLE_LOCKS.items():
        if (ROOT / relative) not in files:
            fail(f"non-runtime table-lock exemption names a missing production module: {relative}")
        if dict(table_lock_exempted[relative]) != expected:
            fail(
                f"non-runtime table-lock exemption drifted for {relative} ({reason}): "
                f"expected {expected}, found {dict(table_lock_exempted[relative])}"
            )
    if table_lock_violations:
        fail(
            "runtime SQL takes table locks its runtime manifest privileges do not allow "
            "(use a reviewed SECURITY DEFINER lock capability):\n  "
            + "\n  ".join(table_lock_violations)
        )
    for relative, (reason, expected) in NON_RUNTIME_WRITES.items():
        if (ROOT / relative) not in files:
            fail(f"non-runtime write exemption names a missing production module: {relative}")
        if dict(write_exempted[relative]) != expected:
            fail(
                f"non-runtime write exemption drifted for {relative} ({reason}): "
                f"expected {expected}, found {dict(write_exempted[relative])}"
            )
    if write_violations:
        fail(
            "runtime SQL writes relations whose runtime manifest row lacks that "
            "privilege (use a reviewed SECURITY DEFINER capability):\n  "
            + "\n  ".join(write_violations)
        )
    for relative, (reason, expected) in NON_RUNTIME_LOCKS.items():
        if (ROOT / relative) not in files:
            fail(f"non-runtime exemption names a missing production module: {relative}")
        if dict(exempted[relative]) != expected:
            fail(
                f"non-runtime exemption drifted for {relative} ({reason}): "
                f"expected {expected}, found {dict(exempted[relative])}"
            )
    if violations:
        fail(
            "runtime SQL locks relations whose runtime manifest row has no UPDATE "
            "(use a reviewed SECURITY DEFINER lock capability):\n  "
            + "\n  ".join(violations)
        )
    unwritable = sum(
        not allowed
        for relation in privileges.values()
        for kind, allowed in relation.items()
        if kind != "SELECT"
    )
    print(
        "runtime row-lock and write check passed: "
        f"{len(files)} production modules, {len(read_only)} runtime read-only relations, "
        f"{unwritable} withheld runtime write privileges, "
        f"{len(NON_RUNTIME_LOCKS)} non-runtime lock modules, "
        f"{len(NON_RUNTIME_WRITES)} non-runtime write modules, "
        f"{len(NON_RUNTIME_TABLE_LOCKS)} non-runtime table-lock modules, "
        f"{len(NON_RUNTIME_CALLS)} modules of another login's pool"
    )


if __name__ == "__main__":
    main()
