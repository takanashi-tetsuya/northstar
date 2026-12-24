#!/usr/bin/env sh
# Give the Compose deployment a new XMPP certificate, and let a running server
# load it. The files are checked first; a refused certificate changes nothing.
#
#   install-certificate.sh FULLCHAIN PRIVATE_KEY [CA_FILE]
#
# As a certbot deploy hook the script takes both files from RENEWED_LINEAGE.
set -eu
set +x
umask 077

usage="usage: install-certificate.sh FULLCHAIN PRIVATE_KEY [CA_FILE]"
if [ "$#" -eq 0 ] && [ -n "${RENEWED_LINEAGE:-}" ]; then
    set -- "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem"
fi
new_certificate=${1:?$usage}
new_key=${2:?$usage}
ca_file=${3:-}

fail() {
    echo "certificate installation failed: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "run this script as root"
for file in "$new_certificate" "$new_key"; do
    [ -f "$file" ] || fail "no such file: $file"
done
new_certificate=$(realpath -- "$new_certificate")
new_key=$(realpath -- "$new_key")
[ -z "$ca_file" ] || ca_file=$(realpath -- "$ca_file")

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"
[ -f .env ] || fail ".env is missing in $project_dir"
setting() {
    value=$(sed -n "s/^$1=//p" .env | tail -n 1)
    printf '%s' "${value:-$2}"
}
domain=$(setting XMPP_DOMAIN localhost)
certificate=$(setting TLS_CERT_HOST_PATH certs/server.crt)
key=$(setting TLS_KEY_HOST_PATH certs/server.key)
for target in "$certificate" "$key"; do
    [ ! -L "$target" ] || fail "$target must not be a symbolic link"
    [ ! -e "$target" ] || [ -f "$target" ] || fail "$target is not a regular file"
    [ -d "$(dirname -- "$target")" ] || fail "the directory of $target is missing"
done

# certbot publishes symbolic links; the check wants regular files.
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
cat -- "$new_certificate" >"$work/fullchain.pem"
cat -- "$new_key" >"$work/key.pem"
sh scripts/verify-production-certificate.sh \
    "$work/fullchain.pem" "$work/key.pem" "$domain" ${ca_file:+"$ca_file"}

# A container keeps the file that existed when it was created, so a rename
# would leave it with the old certificate. Write into the existing files.
[ -e "$key" ] || install -m 0400 /dev/null "$key"
[ -e "$certificate" ] || install -m 0644 /dev/null "$certificate"
cat -- "$work/key.pem" >"$key"
cat -- "$work/fullchain.pem" >"$certificate"
chown 10001:10001 "$key"
chmod 0400 "$key"
chmod 0644 "$certificate"
echo "installed the certificate for $domain"

if [ -n "$(docker compose ps --quiet --status running xmpp)" ]; then
    # Not "docker compose kill": Docker takes any signal it sends itself for a
    # manual stop and would not start the server again after a reboot.
    docker compose exec -T xmpp sh -c 'kill -HUP 1' </dev/null
    echo "asked the running server to load it"
fi
