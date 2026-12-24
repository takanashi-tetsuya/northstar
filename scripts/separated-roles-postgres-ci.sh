#!/usr/bin/env bash
set -euo pipefail

# A PostgreSQL fixture with the production database roles. The other
# integration fixtures use one login that owns the schema, so a statement the
# runtime login may not execute passes them and fails only in a deployment.
#
#   separated-roles-postgres-ci.sh start <directory>
#   separated-roles-postgres-ci.sh stop <directory>
#
# `start` creates <directory>, initializes the roles with the scripts of the
# Compose deployment and writes <directory>/roles.env, which exports one
# connection URL per login. PostgreSQL listens only on 127.0.0.1.

readonly container_name='northstar-ci-roles-postgres'
readonly postgres_image='postgres:17-alpine@sha256:18cfe3ef5e6815560c98237d6216d1e5119702fb0f3894c8785dd58b8bbe5d73'
readonly port="${NORTHSTAR_ROLES_POSTGRES_PORT:-55441}"
project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $# -ne 2 || ( "$1" != start && "$1" != stop ) || -z "$2" ]]; then
  echo 'usage: separated-roles-postgres-ci.sh start|stop <directory>' >&2
  exit 2
fi
readonly fixture_dir="$2"
if [[ "${CI:-}" != true || "${GITHUB_ACTIONS:-}" != true ]]; then
  echo 'the separated-roles PostgreSQL fixture is restricted to GitHub Actions CI' >&2
  exit 2
fi

stop_fixture() {
  docker rm --force "$container_name" >/dev/null 2>&1 || true
}
if [[ "$1" == stop ]]; then
  stop_fixture
  exit 0
fi
if docker container inspect "$container_name" >/dev/null 2>&1; then
  echo "refusing to replace an existing container: $container_name" >&2
  exit 2
fi

mkdir -m 0755 -- "$fixture_dir" "$fixture_dir/secrets"
umask 022
# The file names of the Compose secrets.
password_file() {
  if [[ "$1" == bootstrap ]]; then
    printf 'postgres_bootstrap_password'
  else
    printf 'northstar_%s_password' "$1"
  fi
}
declare -a password_environment=(
  --env "POSTGRES_PASSWORD_FILE=/run/secrets/$(password_file bootstrap)"
)
for login in bootstrap migrator runtime storage command auth backup; do
  openssl rand -hex 24 >"$fixture_dir/secrets/$(password_file "$login")"
  if [[ "$login" != bootstrap ]]; then
    password_environment+=(
      --env "NORTHSTAR_${login^^}_PASSWORD_FILE=/run/secrets/$(password_file "$login")"
    )
  fi
done

fixture_ready=false
cleanup_failed_start() {
  if [[ "$fixture_ready" != true ]]; then
    docker logs "$container_name" 2>&1 | tail -n 40 >&2 || true
    stop_fixture
  fi
}
trap cleanup_failed_start EXIT

docker run --detach \
  --name "$container_name" \
  --network host \
  --env POSTGRES_DB=xmpp \
  --env POSTGRES_USER=northstar_bootstrap \
  --env 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=scram-sha-256' \
  "${password_environment[@]}" \
  --volume "$fixture_dir/secrets:/run/secrets:ro" \
  --volume "$project_dir/deploy/postgres-init:/docker-entrypoint-initdb.d:ro" \
  "$postgres_image" \
  -c listen_addresses=127.0.0.1 \
  -c "port=$port" >/dev/null

login_url() {
  printf 'postgres://%s:%s@127.0.0.1:%s/xmpp' "$1" "$(<"$fixture_dir/secrets/$(password_file "$2")")" "$port"
}
{
  printf 'export XMPP_TEST_MIGRATOR_URL=%q\n' "$(login_url northstar_migrator migrator)"
  printf 'export XMPP_TEST_RUNTIME_URL=%q\n' "$(login_url northstar_runtime runtime)"
  printf 'export XMPP_TEST_STORAGE_URL=%q\n' "$(login_url northstar_storage storage)"
  printf 'export XMPP_TEST_COMMAND_URL=%q\n' "$(login_url northstar_commands command)"
  printf 'export XMPP_TEST_AUTH_URL=%q\n' "$(login_url northstar_auth auth)"
} >"$fixture_dir/roles.env"

# The initialization server does not listen on TCP, so the first successful
# TCP query proves that the roles exist and the final server runs.
for _ in $(seq 1 60); do
  if psql "$(login_url northstar_migrator migrator)" --no-psqlrc --quiet \
    --tuples-only --command 'SELECT 1' >/dev/null 2>&1; then
    fixture_ready=true
    break
  fi
  sleep 1
done
if [[ "$fixture_ready" != true ]]; then
  echo 'the separated-roles PostgreSQL fixture did not become ready' >&2
  exit 1
fi
echo "separated-roles PostgreSQL fixture is ready on 127.0.0.1:$port"
