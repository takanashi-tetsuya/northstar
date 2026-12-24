#!/usr/bin/env sh
# Check the settings, secrets and certificate of a Compose deployment on its
# host, before the first start and after a change. It changes nothing and
# needs root, OpenSSL, Python 3, age and Docker, but no development tools.
set -eu
set +x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"

failures=0
fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

[ "$(id -u)" -eq 0 ] || {
    echo "the secrets are readable by root only; run this check as root" >&2
    exit 1
}
[ -f .env ] || {
    echo ".env is missing" >&2
    exit 1
}
domain=$(sed -n 's/^XMPP_DOMAIN=//p' .env | tail -n 1)
cert_path=$(sed -n 's/^TLS_CERT_HOST_PATH=//p' .env | tail -n 1)
key_path=$(sed -n 's/^TLS_KEY_HOST_PATH=//p' .env | tail -n 1)
cert_path=${cert_path:-certs/server.crt}
key_path=${key_path:-certs/server.key}

[ -n "$domain" ] && [ "$domain" != "localhost" ] || fail "XMPP_DOMAIN must be a public production domain"
[ -f "$cert_path" ] || fail "production TLS certificate is missing"
[ -f "$key_path" ] || fail "production TLS private key is missing"
if [ -f "$cert_path" ] && [ -f "$key_path" ] && [ -n "$domain" ]; then
    sh scripts/verify-production-certificate.sh "$cert_path" "$key_path" "$domain" >/dev/null \
        || fail "strict production TLS certificate validation failed"
    [ "$(stat -c '%u:%g' "$key_path")" = "10001:10001" ] \
        || fail "the Compose TLS private key must be owned by UID/GID 10001:10001"
fi

secret_root=$(sed -n 's/^NORTHSTAR_SECRET_DIR=//p' .env | tail -n 1)
secret_root=${secret_root:-/etc/northstar/secrets}
case "$secret_root" in
    /*) ;;
    *) fail "NORTHSTAR_SECRET_DIR must be absolute" ;;
esac
case "$secret_root" in
    /|*/|*/.|*/..|*/./*|*/../*|*//*)
        fail "NORTHSTAR_SECRET_DIR must be a canonical dedicated path"
        ;;
esac
[ -d "$secret_root" ] && [ ! -L "$secret_root" ] \
    || fail "NORTHSTAR_SECRET_DIR must be a real directory"
if [ -d "$secret_root" ] && [ ! -L "$secret_root" ]; then
    [ "$(stat -c '%u:%g' "$secret_root")" = 0:0 ] \
        || fail "NORTHSTAR_SECRET_DIR must be owned by root:root"
    [ "$(stat -c '%a' "$secret_root")" = 700 ] \
        || fail "NORTHSTAR_SECRET_DIR must have mode 0700"
fi
secret_parent=$(dirname -- "$secret_root")
[ -d "$secret_parent" ] && [ ! -L "$secret_parent" ] \
    && [ "$(stat -c '%u:%g' "$secret_parent")" = 0:0 ] \
    && [ "$(stat -c '%a' "$secret_parent")" = 700 ] \
    || fail "the production secret parent must be a real root:root mode-0700 directory"
if command -v python3 >/dev/null 2>&1; then
    python3 - "$secret_root" <<'PY' || fail "the production secret path has a linked, non-root, or replaceable ancestor"
import os
import pathlib
import stat
import sys

current = pathlib.Path("/")
for part in pathlib.Path(sys.argv[1]).parts[1:]:
    current /= part
    info = os.lstat(current)
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise SystemExit(1)
    if info.st_uid != 0:
        raise SystemExit(1)
    if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
        raise SystemExit(1)
PY
else
    fail "python3 is required to validate every production secret-path ancestor"
fi

postgres_bootstrap_secret_path=$(sed -n 's/^POSTGRES_BOOTSTRAP_PASSWORD_SECRET_FILE=//p' .env | tail -n 1)
postgres_bootstrap_secret_path=${postgres_bootstrap_secret_path:-$secret_root/postgres_bootstrap_password}
migrator_password_path=$(sed -n 's/^NORTHSTAR_MIGRATOR_PASSWORD_SECRET_FILE=//p' .env | tail -n 1)
migrator_password_path=${migrator_password_path:-$secret_root/northstar_migrator_password}
runtime_password_path=$(sed -n 's/^NORTHSTAR_RUNTIME_PASSWORD_SECRET_FILE=//p' .env | tail -n 1)
runtime_password_path=${runtime_password_path:-$secret_root/northstar_runtime_password}
storage_password_path=$(sed -n 's/^NORTHSTAR_STORAGE_PASSWORD_SECRET_FILE=//p' .env | tail -n 1)
storage_password_path=${storage_password_path:-$secret_root/northstar_storage_password}
command_password_path=$(sed -n 's/^NORTHSTAR_COMMAND_PASSWORD_SECRET_FILE=//p' .env | tail -n 1)
command_password_path=${command_password_path:-$secret_root/northstar_command_password}
auth_password_path=$(sed -n 's/^NORTHSTAR_AUTH_PASSWORD_SECRET_FILE=//p' .env | tail -n 1)
auth_password_path=${auth_password_path:-$secret_root/northstar_auth_password}
backup_password_path=$(sed -n 's/^NORTHSTAR_BACKUP_PASSWORD_SECRET_FILE=//p' .env | tail -n 1)
backup_password_path=${backup_password_path:-$secret_root/northstar_backup_password}
migrator_database_url_path=$(sed -n 's/^MIGRATOR_DATABASE_URL_SECRET_FILE=//p' .env | tail -n 1)
migrator_database_url_path=${migrator_database_url_path:-$secret_root/migrator_database_url}
runtime_database_url_path=$(sed -n 's/^RUNTIME_DATABASE_URL_SECRET_FILE=//p' .env | tail -n 1)
runtime_database_url_path=${runtime_database_url_path:-$secret_root/runtime_database_url}
storage_database_url_path=$(sed -n 's/^STORAGE_DATABASE_URL_SECRET_FILE=//p' .env | tail -n 1)
storage_database_url_path=${storage_database_url_path:-$secret_root/storage_database_url}
command_database_url_path=$(sed -n 's/^COMMAND_DATABASE_URL_SECRET_FILE=//p' .env | tail -n 1)
command_database_url_path=${command_database_url_path:-$secret_root/command_database_url}
auth_database_url_path=$(sed -n 's/^AUTH_DATABASE_URL_SECRET_FILE=//p' .env | tail -n 1)
auth_database_url_path=${auth_database_url_path:-$secret_root/auth_database_url}
backup_database_url_path=$(sed -n 's/^BACKUP_DATABASE_URL_SECRET_FILE=//p' .env | tail -n 1)
backup_database_url_path=${backup_database_url_path:-$secret_root/backup_database_url}
backup_signing_key_path=$(sed -n 's/^BACKUP_SIGNING_KEY_SECRET_FILE=//p' .env | tail -n 1)
backup_signing_key_path=${backup_signing_key_path:-$secret_root/backup_signing_ed25519.pem}
backup_verify_key_path=$(sed -n 's/^BACKUP_VERIFY_KEY_SECRET_FILE=//p' .env | tail -n 1)
backup_verify_key_path=${backup_verify_key_path:-$secret_root/backup_signing_ed25519.pub.pem}
backup_age_recipients_path=$(sed -n 's/^BACKUP_AGE_RECIPIENTS_SECRET_FILE=//p' .env | tail -n 1)
backup_age_recipients_path=${backup_age_recipients_path:-$secret_root/backup_age_recipients.txt}
backup_age_identity_path=$(sed -n 's/^BACKUP_AGE_IDENTITY_SECRET_FILE=//p' .env | tail -n 1)
backup_age_identity_path=${backup_age_identity_path:-$secret_root/backup_age_identity.txt}
fast_secret_path=$(sed -n 's/^FAST_TOKEN_SECRET_HOST_FILE=//p' .env | tail -n 1)
fast_secret_path=${fast_secret_path:-$secret_root/fast_token_secret}
dummy_scram_secret_path=$(sed -n 's/^DUMMY_SCRAM_SECRET_HOST_FILE=//p' .env | tail -n 1)
dummy_scram_secret_path=${dummy_scram_secret_path:-$secret_root/dummy_scram_secret}
abuse_secret_path=$(sed -n 's/^ABUSE_STATE_HMAC_KEY_HOST_FILE=//p' .env | tail -n 1)
abuse_secret_path=${abuse_secret_path:-$secret_root/abuse_state_hmac_key}
abuse_previous_secret_path=$(sed -n 's/^ABUSE_STATE_HMAC_PREVIOUS_KEY_HOST_FILE=//p' .env | tail -n 1)
api_control_secret_path=$(sed -n 's/^API_CONTROL_SECRET_HOST_FILE=//p' .env | tail -n 1)
api_control_secret_path=${api_control_secret_path:-$secret_root/api_control_secret}
api_control_previous_secret_path=$(sed -n 's/^API_CONTROL_PREVIOUS_SECRET_HOST_FILE=//p' .env | tail -n 1)
metrics_secret_path=$(sed -n 's/^METRICS_BEARER_TOKEN_HOST_FILE=//p' .env | tail -n 1)
metrics_secret_path=${metrics_secret_path:-$secret_root/metrics_bearer_token}
prometheus_metrics_secret_path=$(sed -n 's/^PROMETHEUS_METRICS_BEARER_TOKEN_HOST_FILE=//p' .env | tail -n 1)
prometheus_metrics_secret_path=${prometheus_metrics_secret_path:-$secret_root/prometheus_metrics_bearer_token}
web_admin_gateway_path=$(sed -n 's/^WEB_ADMIN_GATEWAY_TOKEN_HOST_FILE=//p' .env | tail -n 1)
web_admin_gateway_path=${web_admin_gateway_path:-$secret_root/web_admin_gateway_token}
caddy_admin_gateway_path=$(sed -n 's/^CADDY_ADMIN_GATEWAY_TOKEN_HOST_FILE=//p' .env | tail -n 1)
caddy_admin_gateway_path=${caddy_admin_gateway_path:-$secret_root/caddy_admin_gateway_token}
dialback_secret_path=$(sed -n 's/^DIALBACK_SECRET_HOST_FILE=//p' .env | tail -n 1)
dialback_secret_path=${dialback_secret_path:-$secret_root/dialback_secret}

check_secret_file() {
    checked_path=$1
    checked_name=$2
    checked_owner=$3
    [ -s "$checked_path" ] || {
        fail "missing production secret: $checked_name"
        return
    }
    if [ ! -f "$checked_path" ] || [ -L "$checked_path" ]; then
        fail "$checked_name must be a regular non-symlink file"
        return
    fi
    [ "$(stat -c '%h' "$checked_path")" = "1" ] \
        || fail "$checked_name must have exactly one hard link"
    [ "$(stat -c '%a' "$checked_path")" = "600" ] \
        || fail "$checked_name must have mode 0600"
    [ "$(stat -c '%u:%g' "$checked_path")" = "$checked_owner" ] \
        || fail "$checked_name must be owned by UID/GID $checked_owner"
}

check_secret_file "$postgres_bootstrap_secret_path" postgres_bootstrap_password 70:70
check_secret_file "$migrator_password_path" northstar_migrator_password 70:70
check_secret_file "$runtime_password_path" northstar_runtime_password 70:70
check_secret_file "$storage_password_path" northstar_storage_password 70:70
check_secret_file "$command_password_path" northstar_command_password 70:70
check_secret_file "$auth_password_path" northstar_auth_password 70:70
check_secret_file "$backup_password_path" northstar_backup_password 70:70
check_secret_file "$migrator_database_url_path" migrator_database_url 10001:10001
check_secret_file "$runtime_database_url_path" runtime_database_url 10001:10001
check_secret_file "$storage_database_url_path" storage_database_url 10001:10001
check_secret_file "$command_database_url_path" command_database_url 10001:10001
check_secret_file "$auth_database_url_path" auth_database_url 10001:10001
check_secret_file "$backup_database_url_path" backup_database_url 10001:10001
check_secret_file "$backup_signing_key_path" backup_signing_ed25519.pem 10001:10001
check_secret_file "$backup_verify_key_path" backup_signing_ed25519.pub.pem 10001:10001
check_secret_file "$backup_age_recipients_path" backup_age_recipients.txt 10001:10001
check_secret_file "$backup_age_identity_path" backup_age_identity.txt 10001:10001
check_secret_file "$fast_secret_path" fast_token_secret 10001:10001
check_secret_file "$dummy_scram_secret_path" dummy_scram_secret 10001:10001
check_secret_file "$abuse_secret_path" abuse_state_hmac_key 10001:10001
check_secret_file "$api_control_secret_path" api_control_secret 10001:10001
check_secret_file "$metrics_secret_path" metrics_bearer_token 10001:10001
check_secret_file "$prometheus_metrics_secret_path" prometheus_metrics_bearer_token 65534:65534
check_secret_file "$web_admin_gateway_path" web_admin_gateway_token 10001:10001
check_secret_file "$caddy_admin_gateway_path" caddy_admin_gateway_token 0:0

check_runtime_secret_material() {
    checked_path=$1
    checked_name=$2
    [ -s "$checked_path" ] || return
    python3 - "$checked_path" "$checked_name" <<'PY' || fail "$checked_name must contain 32 to 4096 UTF-8 bytes without NUL after trailing CR/LF removal"
import pathlib
import sys

value = pathlib.Path(sys.argv[1]).read_bytes().decode("utf-8").rstrip("\r\n")
encoded = value.encode("utf-8")
if not 32 <= len(encoded) <= 4096 or b"\x00" in encoded:
    raise SystemExit(1)
PY
}
check_runtime_secret_material "$fast_secret_path" fast_token_secret
check_runtime_secret_material "$dummy_scram_secret_path" dummy_scram_secret
runtime_secret_material_equal() {
    python3 - "$1" "$2" <<'PY'
import pathlib
import sys

def load(path):
    return pathlib.Path(path).read_bytes().decode("utf-8").rstrip("\r\n")

raise SystemExit(0 if load(sys.argv[1]) == load(sys.argv[2]) else 1)
PY
}
if [ -s "$metrics_secret_path" ] && [ -s "$prometheus_metrics_secret_path" ] \
    && ! cmp -s "$metrics_secret_path" "$prometheus_metrics_secret_path"; then
    fail "Northstar and Prometheus metrics bearer-token copies must match"
fi
if [ -s "$web_admin_gateway_path" ] && [ -s "$caddy_admin_gateway_path" ] \
    && ! cmp -s "$web_admin_gateway_path" "$caddy_admin_gateway_path"; then
    fail "Northstar and Caddy administration gateway-token copies must match"
fi
if [ -n "$api_control_previous_secret_path" ]; then
    check_secret_file "$api_control_previous_secret_path" api_control_previous_secret 10001:10001
    if [ -s "$api_control_secret_path" ] && [ -s "$api_control_previous_secret_path" ] \
        && cmp -s "$api_control_secret_path" "$api_control_previous_secret_path"; then
        fail "api_control_previous_secret must differ from the current key"
    fi
fi
if [ -n "$abuse_previous_secret_path" ]; then
    check_secret_file "$abuse_previous_secret_path" abuse_state_hmac_previous_key 10001:10001
    if [ -s "$abuse_secret_path" ] && [ -s "$abuse_previous_secret_path" ] \
        && cmp -s "$abuse_secret_path" "$abuse_previous_secret_path"; then
        fail "abuse_state_hmac_previous_key must differ from the current key"
    fi
fi
if [ -s "$abuse_secret_path" ] && [ -s "$fast_secret_path" ] \
    && cmp -s "$abuse_secret_path" "$fast_secret_path"; then
    fail "abuse_state_hmac_key must not reuse fast_token_secret"
fi
if [ -s "$dummy_scram_secret_path" ] && [ -s "$fast_secret_path" ] \
    && runtime_secret_material_equal "$dummy_scram_secret_path" "$fast_secret_path"; then
    fail "dummy_scram_secret must not reuse fast_token_secret"
fi
if [ -s "$dummy_scram_secret_path" ] && [ -s "$abuse_secret_path" ] \
    && runtime_secret_material_equal "$dummy_scram_secret_path" "$abuse_secret_path"; then
    fail "dummy_scram_secret must not reuse abuse_state_hmac_key"
fi
if [ -s "$api_control_secret_path" ] && [ -s "$fast_secret_path" ] \
    && cmp -s "$api_control_secret_path" "$fast_secret_path"; then
    fail "api_control_secret must not reuse fast_token_secret"
fi
if [ -s "$dummy_scram_secret_path" ] && [ -s "$api_control_secret_path" ] \
    && runtime_secret_material_equal "$dummy_scram_secret_path" "$api_control_secret_path"; then
    fail "dummy_scram_secret must not reuse api_control_secret"
fi
if [ -s "$api_control_secret_path" ] && [ -s "$abuse_secret_path" ] \
    && cmp -s "$api_control_secret_path" "$abuse_secret_path"; then
    fail "api_control_secret must not reuse abuse_state_hmac_key"
fi
dialback_enabled=$(sed -n 's/^DIALBACK_ENABLED=//p' .env | tail -n 1)
if [ "${dialback_enabled:-true}" != "false" ]; then
    check_secret_file "$dialback_secret_path" dialback_secret 10001:10001
    if [ -s "$abuse_secret_path" ] && [ -s "$dialback_secret_path" ] \
        && cmp -s "$abuse_secret_path" "$dialback_secret_path"; then
        fail "abuse_state_hmac_key must not reuse dialback_secret"
    fi
    if [ -s "$api_control_secret_path" ] && [ -s "$dialback_secret_path" ] \
        && cmp -s "$api_control_secret_path" "$dialback_secret_path"; then
        fail "api_control_secret must not reuse dialback_secret"
    fi
    if [ -s "$dummy_scram_secret_path" ] && [ -s "$dialback_secret_path" ] \
        && runtime_secret_material_equal "$dummy_scram_secret_path" "$dialback_secret_path"; then
        fail "dummy_scram_secret must not reuse dialback_secret"
    fi
fi

verify_role_url() {
    checked_url=$1
    checked_password=$2
    checked_role=$3
    checked_name=$4
    if [ -s "$checked_url" ] && [ -s "$checked_password" ]; then
        role_password=$(tr -d '\r\n' < "$checked_password")
        role_url=$(tr -d '\r\n' < "$checked_url")
        expected_role_url="postgres://$checked_role:${role_password}@postgres:5432/xmpp"
        [ "$role_url" = "$expected_role_url" ] \
            || fail "$checked_name does not match its role password and Compose endpoint"
        unset role_password role_url expected_role_url
    fi
}
verify_role_url "$migrator_database_url_path" "$migrator_password_path" northstar_migrator migrator_database_url
verify_role_url "$runtime_database_url_path" "$runtime_password_path" northstar_runtime runtime_database_url
verify_role_url "$storage_database_url_path" "$storage_password_path" northstar_storage storage_database_url
verify_role_url "$command_database_url_path" "$command_password_path" northstar_commands command_database_url
verify_role_url "$auth_database_url_path" "$auth_password_path" northstar_auth auth_database_url
verify_role_url "$backup_database_url_path" "$backup_password_path" northstar_backup backup_database_url

if [ -s "$backup_signing_key_path" ] && [ -s "$backup_verify_key_path" ]; then
    signing_probe=$(mktemp)
    signing_signature=$(mktemp)
    printf '%s\n' northstar-deployment-check > "$signing_probe"
    openssl pkeyutl -sign -rawin -inkey "$backup_signing_key_path" \
        -in "$signing_probe" -out "$signing_signature" >/dev/null 2>&1 \
        || fail "backup signing private key is not a usable Ed25519 key"
    openssl pkeyutl -verify -rawin -pubin -inkey "$backup_verify_key_path" \
        -in "$signing_probe" -sigfile "$signing_signature" >/dev/null 2>&1 \
        || fail "backup signing and verification keys do not match"
    rm -f -- "$signing_probe" "$signing_signature"
fi
if [ -s "$backup_age_recipients_path" ] && [ -s "$backup_age_identity_path" ]; then
    if ! command -v age >/dev/null 2>&1; then
        fail "age is required to validate the production backup encryption identity"
    else
        age_probe=$(mktemp)
        age_ciphertext=$(mktemp)
        age_plaintext=$(mktemp)
        printf '%s\n' northstar-deployment-check > "$age_probe"
        age -R "$backup_age_recipients_path" -o "$age_ciphertext" "$age_probe" >/dev/null 2>&1 \
            || fail "backup age recipients are invalid"
        age -d -i "$backup_age_identity_path" -o "$age_plaintext" "$age_ciphertext" >/dev/null 2>&1 \
            || fail "backup age identity cannot decrypt the configured recipients"
        cmp -s "$age_probe" "$age_plaintext" \
            || fail "backup age encryption self-test changed plaintext"
        rm -f -- "$age_probe" "$age_ciphertext" "$age_plaintext"
    fi
fi

# An upgrade keeps .env, so its image references may still name the old release.
release=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
for name in NORTHSTAR_SERVER_IMAGE_REF NORTHSTAR_DATABASE_GRANTS_IMAGE_REF NORTHSTAR_BACKUP_IMAGE_REF; do
    reference=$(sed -n "s/^$name=//p" .env | tail -n 1)
    tag=$(printf '%s\n' "${reference%%@*}" | sed -n 's/^.*:\([0-9][0-9.]*\)$/\1/p')
    [ -z "$tag" ] || [ "$tag" = "$release" ] \
        || fail "$name names release $tag, but this directory contains release $release"
done

if command -v docker >/dev/null 2>&1; then
    docker compose config --quiet \
        || fail "the Compose configuration is not valid"
    if [ -n "$abuse_previous_secret_path" ]; then
        docker compose -f docker-compose.yml \
            -f deploy/docker-compose.abuse-key-rotation.yml config --quiet \
            || fail "the abuse-key rotation configuration is not valid"
    fi
    if [ -n "$api_control_previous_secret_path" ]; then
        docker compose -f docker-compose.yml \
            -f deploy/docker-compose.api-control-key-rotation.yml config --quiet \
            || fail "the control-key rotation configuration is not valid"
    fi
else
    fail "Docker is required because this check validates the Compose deployment profile"
fi

if [ "$failures" -ne 0 ]; then
    echo "deployment check failed with $failures problem(s)" >&2
    exit 1
fi

echo "deployment check passed"
