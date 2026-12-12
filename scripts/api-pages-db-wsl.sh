#!/usr/bin/env bash
set -euo pipefail

# This local WSL harness is deliberately pinned to the disposable `xmpp_test`
# database. It owns a cryptographically random schema, forces every sqlx
# connection into it, and removes it on success, failure, or interruption.
project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PGPASSWORD="xmpp-test-password"
database_args=(--host 127.0.0.1 --username xmpp_test --dbname xmpp_test)
export TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/xmpp_test"
schema="api_pages_$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
[[ "$schema" =~ ^api_pages_[0-9a-f]{32}$ ]] || {
    echo "failed to create a safe schema name" >&2
    exit 1
}

created=0

cleanup() {
    if [[ "$created" == 1 ]]; then
        psql "${database_args[@]}" -v ON_ERROR_STOP=1 \
            -c "DROP SCHEMA IF EXISTS \"$schema\" CASCADE" >/dev/null
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

psql "${database_args[@]}" -v ON_ERROR_STOP=1 \
    -c "CREATE SCHEMA \"$schema\"" >/dev/null
created=1

# PGOPTIONS is interpreted by PostgreSQL when each connection is established;
# unlike a one-off SET, it therefore covers every connection in sqlx's pool.
export PGOPTIONS="-c search_path=$schema"
actual_schema="$(psql "${database_args[@]}" -v ON_ERROR_STOP=1 -Atqc 'SELECT current_schema()')"
[[ "$actual_schema" == "$schema" ]] || {
    echo "database connection did not enter the isolated schema" >&2
    exit 1
}

cd "$project_dir"
if [[ "${XMPP_TEST_SYSTEM_TOOLCHAIN:-false}" != "true" ]]; then
    export PATH="$project_dir/.cargo-linux:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    export RUSTUP_HOME="$project_dir/.rustup-linux"
    export CARGO_HOME="$project_dir/.cargo-local"
    export CARGO_TARGET_DIR="$project_dir/target-wsl"
fi

for test_name in \
    operations::api_pages::postgres_keyset_pages_are_stable_isolated_and_indexed \
    operations::foreign_key_indexes::every_foreign_key_of_these_tables_has_a_referencing_index \
    operations::redundant_indexes::no_message_table_index_repeats_another_index \
    operations::pep_subscriber_bare_index::pep_subscriber_quota_count_uses_the_bare_jid_index \
    operations::service_message_capabilities::a_claim_purge_does_not_scan_welcome_deliveries \
    operations::api_queries::authorized_projection_holds_account_and_bearer_until_snapshot_finishes; do
    if ! test_output="$(cargo test --locked --offline -p northstar-db-it "$test_name" -- --ignored --exact --nocapture 2>&1)"; then
        printf '%s\n' "$test_output"
        exit 1
    fi
    printf '%s\n' "$test_output"
    grep -Eq 'test result: ok\. 1 passed; 0 failed' <<<"$test_output" || {
        echo "expected exactly one isolated api_pages PostgreSQL test to execute" >&2
        exit 1
    }
done

cleanup
created=0
schema_remains="$(psql "${database_args[@]}" -v ON_ERROR_STOP=1 -Atqc \
    "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$schema')")"
[[ "$schema_remains" == "f" ]] || {
    echo "isolated api_pages schema was not removed" >&2
    exit 1
}
trap - EXIT
