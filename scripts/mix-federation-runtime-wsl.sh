#!/usr/bin/env bash
set -euo pipefail
export DATABASE_ALLOW_UNSAFE_ROLE_FOR_DEVELOPMENT=true
export MIGRATOR_ALLOW_UNSAFE_ROLE_FOR_DEVELOPMENT=true
export METRICS_BIND=127.0.0.1:0

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "${XMPP_TEST_SYSTEM_TOOLCHAIN:-false}" != "true" ]]; then
  export PATH="$project_dir/.cargo-linux/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export RUSTUP_HOME="$project_dir/.rustup-linux"
  export CARGO_HOME="$project_dir/.cargo-local"
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$project_dir/target-wsl}"
fi
cd "$project_dir"
source "$project_dir/scripts/lib/test-listener-readiness.sh"
source "$project_dir/scripts/lib/runtime-test-profile.sh"
source "$project_dir/scripts/lib/test-fixture-certificates.sh"
fixture_select_runtime_profile "${NORTHSTAR_RUNTIME_TEST_PROFILE:-dev}"

stress_database_a="${NORTHSTAR_LISTENER_STRESS_DATABASE_A:-}"
stress_database_b="${NORTHSTAR_LISTENER_STRESS_DATABASE_B:-}"
stress_database_host="${NORTHSTAR_LISTENER_STRESS_DATABASE_HOST:-127.0.0.1}"
stress_database_port="${NORTHSTAR_LISTENER_STRESS_DATABASE_PORT:-5432}"
fixture_rust_log="${NORTHSTAR_MIX_FEDERATION_RUST_LOG:-northstar_server=info,northstar_runtime=warn,northstar_operations_application=warn,northstar_s2s=info,northstar_s2s::inbound=debug}"
[[ -n "$fixture_rust_log" ]] || {
  echo "NORTHSTAR_MIX_FEDERATION_RUST_LOG must not be empty" >&2
  exit 2
}
if [[ -n "$stress_database_a" || -n "$stress_database_b" ]]; then
  [[ -n "$stress_database_a" && -n "$stress_database_b" ]] || {
    echo "listener stress preprovisioning requires both database names" >&2
    exit 2
  }
  [[ "$stress_database_a" =~ ^northstar_listener_[a-z0-9_]{1,42}$ \
     && "$stress_database_b" =~ ^northstar_listener_[a-z0-9_]{1,42}$ \
     && "$stress_database_a" != "$stress_database_b" ]] || {
    echo "listener stress preprovisioned database names are invalid" >&2
    exit 2
  }
  [[ "$stress_database_host" == 127.0.0.1 ]] || {
    echo "listener stress preprovisioned database host must be 127.0.0.1" >&2
    exit 2
  }
  [[ "$stress_database_port" =~ ^[1-9][0-9]{0,4}$ ]] \
    && ((10#$stress_database_port <= 65535)) || {
    echo "listener stress preprovisioned database port must be an integer from 1 through 65535" >&2
    exit 2
  }
  fixture_preprovisioned=true
  schema_a=public
  schema_b=public
  database_name_a="$stress_database_a"
  database_name_b="$stress_database_b"
else
  fixture_preprovisioned=false
  nonce="$(date +%s%N)_$$"
  schema_a="mix_fed_a_${nonce}"
  schema_b="mix_fed_b_${nonce}"
  [[ "$schema_a" =~ ^mix_fed_a_[0-9_]+$ && "$schema_b" =~ ^mix_fed_b_[0-9_]+$ ]] || exit 2
  database_name_a=xmpp_test
  database_name_b=xmpp_test
fi
database_host=127.0.0.1
database_port="${PGPORT:-5432}"
if [[ "$fixture_preprovisioned" == true ]]; then
  database_host="$stress_database_host"
  database_port="$stress_database_port"
fi
runtime_dir="$(mktemp -d /tmp/northstar-mix-fed.XXXXXX)"
pid_a=""
pid_b=""
relay_a_pid=""
relay_b_pid=""
relay_a_tls_port=""
relay_b_tls_port=""
relay_a_http_pid=""
relay_b_http_pid=""
relay_a_http_port=""
relay_b_http_port=""
http_a=""
http_b=""
http_a_backend=""
http_b_backend=""
s2s_tls_a=""
s2s_tls_b=""
target_a_tls="$runtime_dir/a.s2s-tls.target"
target_b_tls="$runtime_dir/b.s2s-tls.target"
target_a_http="$runtime_dir/a.http.target"
target_b_http="$runtime_dir/b.http.target"
declare -a fixture_listener_ports=()
declare -A fixture_listener_owner_pids=()
declare -A fixture_listener_purposes=()

# The listener-stress parent supplies all four values together.  Direct MIX
# fixture runs remain supported without the barrier, but a partial control
# environment is never silently ignored because that would let a stale worker
# run its setup phase uncoordinated with the parent-owned matrix.
phase_control_dir="${NORTHSTAR_MIX_FEDERATION_PHASE_CONTROL_DIR:-}"
phase_run_nonce="${NORTHSTAR_MIX_FEDERATION_PHASE_RUN_NONCE:-}"
phase_round="${NORTHSTAR_MIX_FEDERATION_PHASE_ROUND:-}"
phase_pair="${NORTHSTAR_MIX_FEDERATION_PHASE_PAIR:-}"
phase_barrier_enabled=false
if [[ -n "$phase_control_dir$phase_run_nonce$phase_round$phase_pair" ]]; then
  [[ -n "$phase_control_dir" && -n "$phase_run_nonce" && -n "$phase_round" && -n "$phase_pair" ]] || {
    echo "MIX federation phase barrier variables must be set together" >&2
    exit 2
  }
  phase_barrier_enabled=true
fi

fixture_child_alive() {
  local pid="$1" state
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  state="$(ps -o stat= -p "$pid" 2>/dev/null | tr -d '[:space:]' || true)"
  [[ -n "$state" && "$state" != Z* ]]
}

fixture_stop_child() {
  # Each PID is created by this script and never reused as a broad process
  # selector.  A bounded TERM-to-KILL hand-off makes cleanup deterministic
  # without relying on a port scan to infer child ownership.
  local pid="$1" label="$2" deadline
  [[ -n "$pid" ]] || return 0
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || {
    echo "MIX federation cleanup received an invalid child PID for $label" >&2
    return 1
  }
  if fixture_child_alive "$pid"; then
    kill -TERM "$pid" 2>/dev/null || true
    deadline=$((SECONDS + 15))
    while fixture_child_alive "$pid" && ((SECONDS < deadline)); do
      sleep 0.05
    done
    if fixture_child_alive "$pid"; then
      echo "MIX federation child ignored TERM during cleanup: $label pid=$pid" >&2
      kill -KILL "$pid" 2>/dev/null || true
      deadline=$((SECONDS + 2))
      while fixture_child_alive "$pid" && ((SECONDS < deadline)); do
        sleep 0.025
      done
    fi
  fi
  wait "$pid" 2>/dev/null || true
  if fixture_child_alive "$pid"; then
    echo "MIX federation child remained after scoped cleanup: $label pid=$pid" >&2
    return 1
  fi
}

fixture_forget_listener_owner() {
  local owner="$1" port
  [[ "$owner" =~ ^[1-9][0-9]*$ ]] || return 0
  for port in "${!fixture_listener_owner_pids[@]}"; do
    if [[ "${fixture_listener_owner_pids[$port]}" == "$owner" ]]; then
      unset 'fixture_listener_owner_pids[$port]'
      unset 'fixture_listener_purposes[$port]'
    fi
  done
}

publish_listener_ledger() {
  [[ "$phase_barrier_enabled" == true ]] || return 0
  local port owner purpose ledger_purpose
  local -a entries=()
  for port in "${!fixture_listener_owner_pids[@]}"; do
    owner="${fixture_listener_owner_pids[$port]}"
    purpose="${fixture_listener_purposes[$port]:-}"
    [[ "$owner" =~ ^[1-9][0-9]*$ && "$port" =~ ^[1-9][0-9]*$ \
       && "$purpose" =~ ^[a-z0-9-]{1,48}$ ]] || {
      echo "MIX federation listener readiness ledger is malformed" >&2
      return 1
    }
    # A readiness file has purposes such as `http` on both A and B.  The
    # owner-qualified name preserves a globally unique ledger identity while
    # retaining the original purpose in diagnostics.
    ledger_purpose="${purpose}-p${owner}"
    entries+=("${ledger_purpose}=${owner}:${port}")
  done
  ((${#entries[@]} > 0)) || {
    echo "MIX federation listener ledger has no live child-owned listeners" >&2
    return 1
  }
  python3 "$project_dir/scripts/mix-federation-runtime-wsl.py" --listener-ledger-record "${entries[@]}"
}

cleanup() {
  status=$?
  trap - EXIT INT TERM
  if ! publish_listener_ledger; then
    status=1
  fi
  fixture_stop_child "$pid_a" a || status=1
  fixture_stop_child "$pid_b" b || status=1
  fixture_stop_child "$relay_a_pid" relay-a-s2s-tls || status=1
  fixture_stop_child "$relay_b_pid" relay-b-s2s-tls || status=1
  fixture_stop_child "$relay_a_http_pid" relay-a-http || status=1
  fixture_stop_child "$relay_b_http_pid" relay-b-http || status=1
  if [[ "$fixture_preprovisioned" == true ]]; then
    remains=0
  else
    for schema in "$schema_a" "$schema_b"; do
      if ! PGPASSWORD=xmpp-test-password psql -h "$database_host" -p "$database_port" -U xmpp_test -d "$database_name_a" --set ON_ERROR_STOP=1 --command "DROP SCHEMA IF EXISTS \"$schema\" CASCADE;" >/dev/null 2>&1; then
        status=1
      fi
    done
    remains="$(PGPASSWORD=xmpp-test-password psql -h "$database_host" -p "$database_port" -U xmpp_test -d "$database_name_a" -tAn --command "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name IN ('$schema_a','$schema_b');" 2>/dev/null | tail -n1 || true)"
  fi
  listeners=0
  if [[ "$phase_barrier_enabled" == true ]]; then
    # The parent performs the only meaningful residual check after every
    # worker group has quiesced.  A port-only scan here would falsely accuse a
    # concurrently running pair that legitimately reused an ephemeral port.
    listeners=parent-ledger
  elif ! fixture_assert_no_listeners; then
    listeners=1
    status=1
  fi
  if [[ "$remains" != "0" ]]; then
    echo "MIX federation schemas remained: ${remains:-unknown}" >&2
    status=1
  fi
  if [[ "$listeners" != "0" && "$listeners" != parent-ledger ]]; then
    echo "MIX federation listeners remained: $listeners" >&2
    status=1
  fi
  # Cleanup is now fully adjudicated before diagnostic tails are emitted.
  # This keeps a cleanup-only ownership failure explainable rather than
  # suppressing logs because the original business phase happened to pass.
  if [[ $status -ne 0 ]]; then
    for log in "$runtime_dir/a.log" "$runtime_dir/b-before-restart.log" "$runtime_dir/b.log" "$runtime_dir/relay-a.log" "$runtime_dir/relay-b.log" "$runtime_dir/relay-a-http.log" "$runtime_dir/relay-b-http.log"; do [[ ! -f "$log" ]] || { echo "--- $log ---" >&2; tail -n 200 "$log" >&2; }; done
  fi
  case "$runtime_dir" in
    /tmp/northstar-mix-fed.*) rm -rf -- "$runtime_dir" ;;
    *) echo "refusing to remove unexpected MIX federation directory: $runtime_dir" >&2; status=1 ;;
  esac
  runtime_remains=0
  if [[ -e "$runtime_dir" ]]; then
    runtime_remains=1
    echo "MIX federation runtime directory remained: $runtime_dir" >&2
    status=1
  fi
  echo "MIX federation cleanup: schemas=${remains:-unknown} listeners=$listeners runtime_dirs=$runtime_remains"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ "$fixture_preprovisioned" != true ]]; then
  for schema in "$schema_a" "$schema_b"; do
    PGPASSWORD=xmpp-test-password psql -h "$database_host" -p "$database_port" -U xmpp_test -d "$database_name_a" --set ON_ERROR_STOP=1 --command "DROP SCHEMA IF EXISTS \"$schema\" CASCADE; CREATE SCHEMA \"$schema\";" >/dev/null
  done
fi
mkdir -p "$runtime_dir/certs" "$runtime_dir/uploads-a" "$runtime_dir/uploads-b" \
  "$runtime_dir/logs-a" "$runtime_dir/logs-b"
fixture_certificates_restore mix-federation "$runtime_dir/certs"
if [[ "$fixture_certificates_reused" == false ]]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 1 -subj "/CN=Northstar MIX Federation CA" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$runtime_dir/certs/ca.key" -out "$runtime_dir/certs/ca.crt" >/dev/null 2>&1
fi
for side in a b; do
  if [[ "$side" == a ]]; then domain=localhost; mix=mix.localhost; else domain=remote.localhost; mix=mix.remote.localhost; fi
  if [[ "$fixture_certificates_reused" == false ]]; then
    openssl req -new -newkey rsa:3072 -nodes -subj "/CN=$domain" -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature,keyEncipherment" -addext "extendedKeyUsage=serverAuth,clientAuth" -addext "subjectAltName=DNS:$domain,DNS:$mix" -keyout "$runtime_dir/certs/$side.key" -out "$runtime_dir/certs/$side.csr" >/dev/null 2>&1
    openssl x509 -req -days 1 -in "$runtime_dir/certs/$side.csr" -CA "$runtime_dir/certs/ca.crt" -CAkey "$runtime_dir/certs/ca.key" -CAcreateserial -copy_extensions copy -out "$runtime_dir/certs/$side.crt" >/dev/null 2>&1
    openssl x509 -in "$runtime_dir/certs/ca.crt" -outform PEM >>"$runtime_dir/certs/$side.crt"
  fi
  chmod 0600 "$runtime_dir/certs/$side.key"
  openssl rand -base64 -out "$runtime_dir/api-control-$side.secret" 48
  openssl rand -base64 -out "$runtime_dir/dialback-$side.secret" 48
  openssl rand -base64 -out "$runtime_dir/fast-token-$side.secret" 48
  openssl rand -base64 -out "$runtime_dir/dummy-scram-$side.secret" 48
  chmod 0600 "$runtime_dir/api-control-$side.secret" "$runtime_dir/dialback-$side.secret" \
    "$runtime_dir/fast-token-$side.secret" "$runtime_dir/dummy-scram-$side.secret"
done
chmod 0600 "$runtime_dir/certs"/*
fixture_certificates_save mix-federation "$runtime_dir/certs"

# Both Northstar children own their own ephemeral S2S listeners.  Their
# startup-only federation DNS overrides point at relay children which have
# already published a nonce-bound endpoint; each relay then forwards to the
# dynamically discovered Northstar S2S TLS address written below.
fixture_start_tcp_relay "$project_dir" "$runtime_dir" a relay-a-s2s-tls "$target_a_tls" \
  "$runtime_dir/relay-a.log" relay_a_pid relay_a_tls_port
fixture_start_tcp_relay "$project_dir" "$runtime_dir" b relay-b-s2s-tls "$target_b_tls" \
  "$runtime_dir/relay-b.log" relay_b_pid relay_b_tls_port
# The advertised HTTPS authorities remain stable across the intentional B
# restart below.  They are fixture-owned relays; each child only publishes
# the backend target after it has bound and authenticated its readiness file.
fixture_start_tcp_relay "$project_dir" "$runtime_dir" a-http relay-a-http "$target_a_http" \
  "$runtime_dir/relay-a-http.log" relay_a_http_pid relay_a_http_port
fixture_start_tcp_relay "$project_dir" "$runtime_dir" b-http relay-b-http "$target_b_http" \
  "$runtime_dir/relay-b-http.log" relay_b_http_pid relay_b_http_port

cargo_args=(--locked --profile "$fixture_cargo_profile"); [[ "${XMPP_TEST_OFFLINE:-true}" == false ]] || cargo_args+=(--offline)
if [[ "${NORTHSTAR_MIX_FEDERATION_SKIP_BUILD:-false}" != true ]]; then
  cargo build "${cargo_args[@]}"
fi
binary="${CARGO_TARGET_DIR:-$project_dir/target}/$fixture_cargo_profile_directory/northstar-server"
[[ -x "$binary" ]] || { echo "MIX federation runtime binary is missing: $binary" >&2; exit 1; }
database_url_a="postgres://xmpp_test:xmpp-test-password@$database_host:$database_port/$database_name_a?options=-csearch_path%3D$schema_a"
database_url_b="postgres://xmpp_test:xmpp-test-password@$database_host:$database_port/$database_name_b?options=-csearch_path%3D$schema_b"
# Normal direct runs retain the explicit migrator boundary.  The listener
# stress parent alone may supply disposable per-domain copies that it already
# migrated; runtime startup still attests their exact ledger before binding.
if [[ "$fixture_preprovisioned" != true ]]; then
  env NORTHSTAR_DISABLE_DOTENV=true XMPP_DOMAIN=localhost \
    MIGRATOR_DATABASE_URL="$database_url_a" "$binary" migrate
  env NORTHSTAR_DISABLE_DOTENV=true XMPP_DOMAIN=remote.localhost \
    MIGRATOR_DATABASE_URL="$database_url_b" "$binary" migrate
fi
export ABUSE_STATE_ALLOW_EPHEMERAL=true

start_a() {
  local readiness_file="$runtime_dir/a.ready.json" readiness_nonce startup_deadline
  readiness_nonce="$(openssl rand -hex 16)"
  rm -f -- "$readiness_file" "$target_a_tls" "$target_a_http"
  startup_deadline="$(fixture_startup_deadline "$project_dir")"
  env NORTHSTAR_DISABLE_DOTENV=true XMPP_DOMAIN=localhost DATABASE_URL="$database_url_a" \
    XMPP_BIND=127.0.0.1:0 XMPPS_BIND=127.0.0.1:0 HTTP_BIND=127.0.0.1:0 \
    S2S_BIND=127.0.0.1:0 S2S_TLS_BIND=127.0.0.1:0 \
    TEST_LISTENER_ACTIVATION=true TEST_READINESS_FILE="$readiness_file" TEST_READINESS_NONCE="$readiness_nonce" \
    PUBLIC_URL="https://127.0.0.1:$relay_a_http_port" WEBSOCKET_ALLOWED_ORIGINS=http://localhost \
    API_CONTROL_SECRET_FILE="$runtime_dir/api-control-a.secret" FAST_TOKEN_SECRET_FILE="$runtime_dir/fast-token-a.secret" DUMMY_SCRAM_SECRET_FILE="$runtime_dir/dummy-scram-a.secret" \
    UPLOAD_DIR="$runtime_dir/uploads-a" LOG_DIR="$runtime_dir/logs-a" TLS_CERT_PATH="$runtime_dir/certs/a.crt" TLS_KEY_PATH="$runtime_dir/certs/a.key" \
    OPEN_REGISTRATION=true INVITATION_REQUIRED=false REQUIRE_ENCRYPTED_ARCHIVE=false REGISTRATION_RATE_PER_HOUR=20 \
    FEDERATION_ENABLED=true FEDERATION_ALLOW_PRIVATE_IPS=true S2S_SASL_EXTERNAL_ENABLED="${S2S_SASL_EXTERNAL_ENABLED:-true}" DIALBACK_ENABLED=true DIALBACK_SECRET_FILE="$runtime_dir/dialback-a.secret" \
    FEDERATION_DNS_OVERRIDES="remote.localhost=xmpps://127.0.0.1:$relay_b_tls_port,mix.remote.localhost=xmpps://127.0.0.1:$relay_b_tls_port" \
    FEDERATION_EXTRA_ROOT_CERT_PATH="$runtime_dir/certs/ca.crt" LOG_FORMAT=json RUST_LOG="$fixture_rust_log" \
    "$binary" >"$runtime_dir/a.log" 2>&1 &
  pid_a=$!
  fixture_wait_for_readiness "$project_dir" "$readiness_file" "$readiness_nonce" "$pid_a" "$startup_deadline" || return 1
  http_a_backend="$(fixture_readiness_port "$FIXTURE_READINESS_OUTPUT" http)"
  s2s_tls_a="$(fixture_readiness_port "$FIXTURE_READINESS_OUTPUT" s2s-tls)"
  fixture_publish_relay_target "$target_a_tls" "$s2s_tls_a"
  fixture_publish_relay_target "$target_a_http" "$http_a_backend"
  http_a="$relay_a_http_port"
  fixture_assert_private_log_dir a "$pid_a"
  fixture_wait_for_http_readiness "$project_dir" "$readiness_file" "$readiness_nonce" "$pid_a" "$startup_deadline" \
    "http://127.0.0.1:$http_a_backend/readyz" "http://127.0.0.1:$http_a/readyz" || return 1
  fixture_assert_public_url "$http_a" "https://127.0.0.1:$relay_a_http_port"
}
start_b() {
  local readiness_file="$runtime_dir/b.ready.json" readiness_nonce startup_deadline
  readiness_nonce="$(openssl rand -hex 16)"
  rm -f -- "$readiness_file" "$target_b_tls" "$target_b_http"
  startup_deadline="$(fixture_startup_deadline "$project_dir")"
  env NORTHSTAR_DISABLE_DOTENV=true XMPP_DOMAIN=remote.localhost DATABASE_URL="$database_url_b" \
    XMPP_BIND=127.0.0.1:0 XMPPS_BIND=127.0.0.1:0 HTTP_BIND=127.0.0.1:0 \
    S2S_BIND=127.0.0.1:0 S2S_TLS_BIND=127.0.0.1:0 \
    TEST_LISTENER_ACTIVATION=true TEST_READINESS_FILE="$readiness_file" TEST_READINESS_NONCE="$readiness_nonce" \
    PUBLIC_URL="https://127.0.0.1:$relay_b_http_port" WEBSOCKET_ALLOWED_ORIGINS=http://localhost \
    API_CONTROL_SECRET_FILE="$runtime_dir/api-control-b.secret" FAST_TOKEN_SECRET_FILE="$runtime_dir/fast-token-b.secret" DUMMY_SCRAM_SECRET_FILE="$runtime_dir/dummy-scram-b.secret" \
    UPLOAD_DIR="$runtime_dir/uploads-b" LOG_DIR="$runtime_dir/logs-b" TLS_CERT_PATH="$runtime_dir/certs/b.crt" TLS_KEY_PATH="$runtime_dir/certs/b.key" \
    OPEN_REGISTRATION=true INVITATION_REQUIRED=false REQUIRE_ENCRYPTED_ARCHIVE=false REGISTRATION_RATE_PER_HOUR=20 \
    FEDERATION_ENABLED=true FEDERATION_ALLOW_PRIVATE_IPS=true S2S_SASL_EXTERNAL_ENABLED="${S2S_SASL_EXTERNAL_ENABLED:-true}" DIALBACK_ENABLED=true DIALBACK_SECRET_FILE="$runtime_dir/dialback-b.secret" \
    FEDERATION_DNS_OVERRIDES="localhost=xmpps://127.0.0.1:$relay_a_tls_port,mix.localhost=xmpps://127.0.0.1:$relay_a_tls_port" \
    FEDERATION_EXTRA_ROOT_CERT_PATH="$runtime_dir/certs/ca.crt" LOG_FORMAT=json RUST_LOG="$fixture_rust_log" \
    "$binary" >"$runtime_dir/b.log" 2>&1 &
  pid_b=$!
  fixture_wait_for_readiness "$project_dir" "$readiness_file" "$readiness_nonce" "$pid_b" "$startup_deadline" || return 1
  http_b_backend="$(fixture_readiness_port "$FIXTURE_READINESS_OUTPUT" http)"
  s2s_tls_b="$(fixture_readiness_port "$FIXTURE_READINESS_OUTPUT" s2s-tls)"
  fixture_publish_relay_target "$target_b_tls" "$s2s_tls_b"
  fixture_publish_relay_target "$target_b_http" "$http_b_backend"
  http_b="$relay_b_http_port"
  fixture_assert_private_log_dir b "$pid_b"
  fixture_wait_for_http_readiness "$project_dir" "$readiness_file" "$readiness_nonce" "$pid_b" "$startup_deadline" \
    "http://127.0.0.1:$http_b_backend/readyz" "http://127.0.0.1:$http_b/readyz" || return 1
  fixture_assert_public_url "$http_b" "https://127.0.0.1:$relay_b_http_port"
}

run_mix_federation_phase() {
  local phase="$1" port
  for port in "$http_a" "$http_b"; do
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && ((10#$port <= 65535)) || {
      echo "MIX federation relay readiness did not publish a valid HTTP port before $phase" >&2
      return 1
    }
  done
  # These values are fixture-owned relay ports, not caller configuration.  Set
  # them only for the importing process after readiness has published both
  # values; exporting them while http_a/http_b are still empty made the
  # dynamically imported integration fixture fail before the actual test.
  MIX_FED_HTTP_A="$http_a" MIX_FED_HTTP_B="$http_b" XMPP_TEST_HOST=127.0.0.1 \
    python3 scripts/mix-federation-runtime-wsl.py "$phase"
}

fixture_assert_private_log_dir() {
  local side="$1" pid="$2" log_dir root resolved_root resolved_log_dir log_file attempt
  case "$side" in a|b) ;; *) echo "invalid MIX federation log side: $side" >&2; return 1 ;; esac
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null || {
    echo "MIX federation child is not alive while checking its private log directory: $side" >&2
    return 1
  }
  log_dir="$runtime_dir/logs-$side"
  [[ -d "$runtime_dir" && ! -L "$runtime_dir" && -d "$log_dir" && ! -L "$log_dir" ]] || {
    echo "MIX federation child log directory is missing or symlinked: $log_dir" >&2
    return 1
  }
  root="$(readlink -f -- "$runtime_dir")"
  resolved_root="${root%/}/"
  resolved_log_dir="$(readlink -f -- "$log_dir")"
  [[ "$resolved_log_dir" == "$resolved_root""logs-$side" ]] || {
    echo "MIX federation child log directory escapes fixture runtime: $resolved_log_dir" >&2
    return 1
  }
  # Consume the full environment: grep -q can close a large CI environment
  # pipe early, making tr's SIGPIPE look like a missing field under pipefail.
  tr '\0' '\n' <"/proc/$pid/environ" | grep -Fx -- "LOG_DIR=$log_dir" >/dev/null || {
    echo "MIX federation child did not inherit its fixture-private LOG_DIR: $side" >&2
    return 1
  }
  # The rolling appender initializes asynchronously.  Wait only long enough
  # to observe startup output; this is a containment assertion, not a test
  # timeout for an application operation.
  for attempt in $(seq 1 20); do
    kill -0 "$pid" 2>/dev/null || {
      echo "MIX federation child exited while checking its private log directory: $side" >&2
      return 1
    }
    log_file="$(find "$resolved_log_dir" -maxdepth 1 -type f -name 'server.log*' -size +0c -print -quit)"
    [[ -n "$log_file" && ! -L "$log_file" ]] && return 0
    sleep 0.05
  done
  echo "MIX federation child did not write a private server log: $log_dir" >&2
  return 1
}

# Every pair has its certificates, migrated databases and four live relays
# before any Northstar startup deadline begins. Relay readiness never waits
# for a server target, so preparation has no dependency on the later release.
fixture_stress_phase_barrier "$project_dir" prepared
start_a
start_b
# Capture this pair's exact listeners while its bounded startup slot is held.
# The live barrier then rechecks both server identities before business release.
publish_listener_ledger
fixture_stress_phase_barrier "$project_dir" live "$pid_a" "$pid_b"
echo "MIX federation schemas: $schema_a $schema_b"
echo "MIX federation ports: http=$http_a,$http_b s2s-tls=$s2s_tls_a,$s2s_tls_b pids=$pid_a,$pid_b"
# One interpreter loads both domain modules, publishes signed readiness,
# waits for the existing parent release, and executes setup exactly once.
run_mix_federation_phase setup-entry
fixture_stop_child "$pid_b" "B before durable enqueue"
# Retain the stopped incarnation's bounded diagnostic tail. Starting B again
# opens b.log for truncation; preserve the earlier worker and shutdown evidence.
mv -- "$runtime_dir/b.log" "$runtime_dir/b-before-restart.log"
fixture_forget_listener_owner "$pid_b"
pid_b=""
run_mix_federation_phase enqueue
queued="$(PGPASSWORD=xmpp-test-password psql -h "$database_host" -p "$database_port" -U xmpp_test -d "$database_name_a" -tAn --command "SET search_path TO \"$schema_a\"; SELECT COUNT(*) FROM s2s_outbox WHERE target_domain='mix.remote.localhost' AND stanza LIKE '%durable MIX handoff%';" | tail -n1)"
echo "MIX durable outbox rows before remote restart: $queued"
[[ "$queued" == 1 ]] || { echo "expected one durable MIX row" >&2; exit 1; }
start_b
publish_listener_ledger
run_mix_federation_phase finish
for _ in $(seq 1 100); do
  remaining="$(PGPASSWORD=xmpp-test-password psql -h "$database_host" -p "$database_port" -U xmpp_test -d "$database_name_a" -tAn --command "SET search_path TO \"$schema_a\"; SELECT COUNT(*) FROM s2s_outbox WHERE target_domain='mix.remote.localhost';" | tail -n1)"
  [[ "$remaining" == 0 ]] && break
  sleep .1
done
echo "MIX durable outbox rows after restart: $remaining"
[[ "$remaining" == 0 ]]
if [[ "${S2S_SASL_EXTERNAL_ENABLED:-true}" == true ]]; then
  grep -q "authenticated inbound S2S certificate identity" "$runtime_dir/a.log" "$runtime_dir/b.log"
  echo "MIX federation authentication path: SASL EXTERNAL"
else
  if grep -q "authenticated inbound S2S certificate identity" "$runtime_dir/a.log" "$runtime_dir/b.log"; then
    echo "MIX Dialback-only fixture unexpectedly used SASL EXTERNAL" >&2
    exit 1
  fi
  grep -q "S2S inbound XMPPS federation authenticated" "$runtime_dir/a.log" "$runtime_dir/b.log"
  echo "MIX federation authentication path: XEP-0220 Dialback"
fi
