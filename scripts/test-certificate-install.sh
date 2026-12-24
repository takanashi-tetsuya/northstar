#!/usr/bin/env bash
# Exercise install-certificate.sh on a disposable project directory with a
# private CA and a recording stand-in for docker. Needs root for ownership.
set -Eeuo pipefail
trap 'status=$?; printf "certificate installation fixture failed at line %s\n" "$LINENO" >&2; cat "${work_dir:-}/output" >&2; exit "$status"' ERR

if [[ "$(id -u)" -ne 0 ]]; then
  echo "certificate installation tests require root to verify container ownership" >&2
  exit 77
fi
source_project="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work_dir="$(mktemp -d /tmp/northstar-certificate-install.XXXXXX)"
cleanup() {
  case "$work_dir" in
    /tmp/northstar-certificate-install.*) rm -rf -- "$work_dir" ;;
  esac
}
trap cleanup EXIT

project="$work_dir/project"
mkdir -p "$project/scripts" "$project/certs" "$work_dir/bin" "$work_dir/live"
cp "$source_project/scripts/install-certificate.sh" \
  "$source_project/scripts/verify-production-certificate.sh" "$project/scripts/"
printf 'XMPP_DOMAIN=xmpp.example.test\nTLS_KEY_HOST_PATH=certs/private.key\n' >"$project/.env"
cat >"$work_dir/bin/docker" <<'DOCKER'
#!/bin/sh
echo "$PWD: $*" >>"$DOCKER_CALLS"
case " $* " in
  *" ps "*) [ -z "${RUNNING:-}" ] || echo 0123456789ab ;;
esac
DOCKER
chmod 755 "$work_dir/bin/docker"
export PATH="$work_dir/bin:$PATH" DOCKER_CALLS="$work_dir/calls"

openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 397 \
  -subj '/CN=Northstar regression root' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash' \
  -keyout "$work_dir/root.key" -out "$work_dir/root.crt" >/dev/null 2>&1
issue() {
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 \
    -subj "/CN=$2" -keyout "$work_dir/$1.key" -out "$work_dir/$1.csr" >/dev/null 2>&1
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    'authorityKeyIdentifier=keyid,issuer' 'subjectKeyIdentifier=hash' \
    'extendedKeyUsage=serverAuth' "subjectAltName=DNS:$2" >"$work_dir/$1.ext"
  openssl x509 -req -in "$work_dir/$1.csr" -CA "$work_dir/root.crt" \
    -CAkey "$work_dir/root.key" -CAcreateserial -days 90 -sha256 \
    -extfile "$work_dir/$1.ext" -out "$work_dir/$1.crt" >/dev/null 2>&1
}
issue first xmpp.example.test
issue second xmpp.example.test
issue other other.example.test
install_certificate() {
  (cd / && sh "$project/scripts/install-certificate.sh" "$@") >"$work_dir/output" 2>&1
}
installed() {
  cmp -s "$work_dir/$1.crt" "$project/certs/server.crt" \
    && cmp -s "$work_dir/$1.key" "$project/certs/private.key"
}

# The first installation creates both files; no server runs yet.
install_certificate "$work_dir/first.crt" "$work_dir/first.key" "$work_dir/root.crt"
installed first
[[ "$(stat -c '%u:%g:%a' "$project/certs/private.key")" == 10001:10001:400 ]]
[[ "$(stat -c '%u:%g:%a' "$project/certs/server.crt")" == 0:0:644 ]]
! grep -Fq HUP "$DOCKER_CALLS"

# A renewal keeps the files that the container has mounted, and signals it.
export RUNNING=1
identity="$(stat -c '%i' "$project/certs/private.key" "$project/certs/server.crt")"
ln -s "$work_dir/second.crt" "$work_dir/live/fullchain.pem"
ln -s "$work_dir/second.key" "$work_dir/live/privkey.pem"
install_certificate "$work_dir/live/fullchain.pem" "$work_dir/live/privkey.pem" "$work_dir/root.crt"
installed second
[[ "$(stat -c '%i' "$project/certs/private.key" "$project/certs/server.crt")" == "$identity" ]]
[[ "$(stat -c '%u:%g:%a' "$project/certs/private.key")" == 10001:10001:400 ]]
grep -Fxq "$project: compose exec -T xmpp sh -c kill -HUP 1" "$DOCKER_CALLS"
! grep -Fq "compose kill" "$DOCKER_CALLS"

# A refused certificate changes nothing and signals nobody.
: >"$DOCKER_CALLS"
! install_certificate "$work_dir/other.crt" "$work_dir/other.key" "$work_dir/root.crt"
! install_certificate "$work_dir/first.crt" "$work_dir/second.key" "$work_dir/root.crt"
# certbot passes the files through its environment; no public root signed them.
! RENEWED_LINEAGE="$work_dir/live" install_certificate
! install_certificate
installed second
[[ ! -s "$DOCKER_CALLS" ]]

echo "certificate installation tests passed"
