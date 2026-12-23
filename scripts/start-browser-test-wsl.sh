#!/usr/bin/env bash
set -euo pipefail
export DATABASE_ALLOW_UNSAFE_ROLE_FOR_DEVELOPMENT=true
export MIGRATOR_ALLOW_UNSAFE_ROLE_FOR_DEVELOPMENT=true
export METRICS_BIND=127.0.0.1:0

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
expected_binary="$project_dir/target-wsl/debug/northstar-server"
pid_file="$project_dir/browser-server.pid"
test_schema="northstar_browser_manual_it"
browser_http_bind="127.0.0.1"
if [[ "${NORTHSTAR_BROWSER_ALLOW_NON_LOOPBACK_BIND:-false}" == "true" ]]; then
  browser_http_bind="0.0.0.0"
elif [[ "${NORTHSTAR_BROWSER_ALLOW_NON_LOOPBACK_BIND:-false}" != "false" ]]; then
  echo "NORTHSTAR_BROWSER_ALLOW_NON_LOOPBACK_BIND must be true or false" >&2
  exit 2
fi
cd "$project_dir"

if [[ ! -x "$expected_binary" ]]; then
  echo "browser test binary is missing; run scripts/verify-wsl.sh all first" >&2
  exit 1
fi

if [[ -f "$pid_file" ]]; then
  previous_pid="$(cat "$pid_file")"
  if [[ ! "$previous_pid" =~ ^[0-9]+$ ]]; then
    echo "invalid browser-server.pid" >&2
    exit 1
  fi
  if kill -0 "$previous_pid" 2>/dev/null; then
    actual_binary="$(readlink "/proc/$previous_pid/exe" 2>/dev/null || true)"
    resolved_expected="$(readlink -f "$expected_binary")"
    if [[ "$actual_binary" != "$resolved_expected" && "$actual_binary" != "$resolved_expected (deleted)" ]]; then
      echo "refusing to stop PID $previous_pid because it is not the browser test server" >&2
      exit 1
    fi
    kill "$previous_pid"
    for _ in $(seq 1 100); do
      kill -0 "$previous_pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$previous_pid" 2>/dev/null; then
      echo "browser test server did not stop cleanly" >&2
      exit 1
    fi
  fi
fi

PGPASSWORD=xmpp-test-password psql \
  --host 127.0.0.1 --username xmpp_test --dbname xmpp_test \
  --set ON_ERROR_STOP=1 \
  --command "DROP SCHEMA IF EXISTS \"$test_schema\" CASCADE; CREATE SCHEMA \"$test_schema\";" >/dev/null

mkdir -p certs
mkdir -p data/browser-secrets
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout certs/browser.key -out certs/browser.crt >/dev/null 2>&1
for secret in api-control abuse-state fast-token dummy-scram; do
  if [[ ! -s "data/browser-secrets/$secret.secret" ]]; then
    openssl rand -base64 -out "data/browser-secrets/$secret.secret" 48
  fi
  chmod 0600 "data/browser-secrets/$secret.secret"
done

database_url="postgres://xmpp_test:xmpp-test-password@127.0.0.1:5432/xmpp_test?options=-csearch_path%3D$test_schema"
env \
  NORTHSTAR_DISABLE_DOTENV=true \
  XMPP_DOMAIN=localhost \
  MIGRATOR_DATABASE_URL="$database_url" \
  "$expected_binary" migrate

nohup env \
  NORTHSTAR_DISABLE_DOTENV=true \
  XMPP_DOMAIN=localhost \
  DATABASE_URL="$database_url" \
  XMPP_BIND=127.0.0.1:15222 \
  XMPPS_BIND=127.0.0.1:0 \
  S2S_BIND=127.0.0.1:15226 \
  S2S_TLS_BIND=127.0.0.1:0 \
  HTTP_BIND="$browser_http_bind:18080" \
  PUBLIC_URL=http://127.0.0.1:18080 \
  API_CONTROL_SECRET_FILE="$project_dir/data/browser-secrets/api-control.secret" \
  ABUSE_STATE_HMAC_KEY_FILE="$project_dir/data/browser-secrets/abuse-state.secret" \
  FAST_TOKEN_SECRET_FILE="$project_dir/data/browser-secrets/fast-token.secret" \
  DUMMY_SCRAM_SECRET_FILE="$project_dir/data/browser-secrets/dummy-scram.secret" \
  UPLOAD_DIR="$project_dir/data/browser-uploads" \
  TLS_CERT_PATH="$project_dir/certs/browser.crt" \
  TLS_KEY_PATH="$project_dir/certs/browser.key" \
  OPEN_REGISTRATION=true INVITATION_REQUIRED=false \
  REQUIRE_ENCRYPTED_ARCHIVE=true \
  FEDERATION_ENABLED=false \
  REGISTRATION_RATE_PER_HOUR=20 \
  BOOTSTRAP_ADMIN_USERNAME=admin_it \
  BOOTSTRAP_ADMIN_PASSWORD=integration-admin-password-123 \
  LOG_FORMAT=json \
  RUST_LOG=northstar_server=info \
  "$expected_binary" \
  >browser-server.log 2>&1 </dev/null &

server_pid=$!
echo "$server_pid" >"$pid_file"

for _ in $(seq 1 100); do
  if curl --silent --fail http://127.0.0.1:18080/readyz >/dev/null; then
    echo "$server_pid"
    exit 0
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    cat browser-server.log >&2
    exit 1
  fi
  sleep 0.1
done

echo "browser test server did not become ready" >&2
exit 1
