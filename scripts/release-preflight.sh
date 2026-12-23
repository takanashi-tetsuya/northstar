#!/usr/bin/env sh
set -eu
set +x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"

failures=0
fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

node scripts/test-release-preflight-sensitive-files.mjs \
    || fail "tracked sensitive-file policy self-test failed"
node scripts/check-tracked-sensitive-files.mjs --include-untracked \
    || fail "source control contains sensitive/runtime files"
node scripts/check-process-isolation.mjs \
    || fail "test tooling contains broad process termination that could stop unrelated applications"
node scripts/check-parser-fuzz-coverage.mjs \
    || fail "parser fuzz targets do not exercise their declared production parser boundaries"

sh scripts/check-migration-versions.sh \
    || fail "database migration version validation failed"
sh scripts/check-compose-config-mapping.sh \
    || fail "Compose security/protocol configuration mapping validation failed"
bash scripts/check-database-role-boundaries.sh \
    || fail "database role and secret-isolation validation failed"
sh scripts/test-log-security.sh \
    || fail "log permission and container rotation validation failed"
node scripts/check-architecture-boundaries.mjs \
    || fail "application-service architecture boundary validation failed"
node scripts/check-port-methods.mjs \
    || fail "port methods without a production caller"
node scripts/check-plugin-architecture.mjs \
    || fail "XEP plugin dependency, capability, and ownership boundary validation failed"
node scripts/test-plugin-architecture.mjs \
    || fail "XEP plugin architecture gate self-test failed"
node scripts/check-documentation-consistency.mjs \
    || fail "documentation and protocol traceability validation failed"
node scripts/check-outbound-xml-construction.mjs \
    || fail "outbound XML construction validation failed"
node scripts/verify-crypto-artifacts.mjs \
    || fail "browser cryptographic artifact provenance validation failed"
node scripts/verify-libomemo-rebuild-qualification.mjs --self-test --ci \
    || fail "browser cryptographic artifact provenance validation failed"
node scripts/verify-swagger-ui-artifacts.mjs \
    || fail "self-hosted Swagger UI artifact validation failed"
node scripts/check-abuse.mjs \
    || fail "anti-abuse browser invariants failed"
node scripts/check-avatar-editor.mjs \
    || fail "avatar editor invariants failed"
node scripts/check-omemo.mjs \
    || fail "OMEMO browser invariants failed"
node scripts/check-omemo-recovery.mjs \
    || fail "OMEMO one-time device-transfer invariants failed"
node scripts/check-outbox-delivery.mjs \
    || fail "browser encrypted-outbox settlement invariants failed"
node scripts/check-history.mjs \
    || fail "browser message history invariants failed"
node scripts/check-rooms.mjs \
    || fail "browser group chat invariants failed"
node scripts/check-web-auth.mjs \
    || fail "browser authentication invariants failed"
node scripts/omemo-security-tests.mjs \
    || fail "OMEMO security behavior model failed"
node scripts/omemo-axolotl-tests.mjs \
    || fail "OMEMO 0.3 compatibility tests failed"
node scripts/check-i18n.mjs \
    || fail "recommended-language localization inventory failed"
node scripts/check-locales.mjs \
    || fail "generated static language packs are incomplete"

cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features --locked
cargo test --workspace --all-targets --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
if command -v cargo-audit >/dev/null 2>&1; then
    cargo audit || fail "RustSec dependency audit failed"
else
    fail "cargo-audit is required for release preflight"
fi
if command -v cargo-deny >/dev/null 2>&1; then
    cargo deny --all-features --locked check || fail "dependency policy check failed"
else
    fail "cargo-deny is required for release preflight"
fi

grep -F 'license = "AGPL-3.0-only"' Cargo.toml >/dev/null \
    || fail "Cargo.toml license metadata is not AGPL-3.0-only"
grep -F 'GNU AFFERO GENERAL PUBLIC LICENSE' LICENSE >/dev/null \
    || fail "LICENSE is not the full GNU Affero GPL text"
grep -F 'repository = "https://github.com/takanashi-tetsuya/northstar"' Cargo.toml >/dev/null \
    || fail "Cargo.toml repository metadata is missing or incorrect"
package_version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)
[ -n "$package_version" ] || fail "Cargo.toml package version could not be read"
grep -F "channel = \"1.97.1\"" rust-toolchain.toml >/dev/null \
    || fail "rust-toolchain.toml does not pin the release toolchain"
release_toolchain=$(sed -n 's/^channel = "\([^"]*\)"/\1/p' rust-toolchain.toml)
[ -n "$release_toolchain" ] || fail "rust-toolchain.toml release channel could not be read"
release_toolchain_regex=$(printf '%s\n' "$release_toolchain" | sed 's/[.]/\\./g')
grep -E "^FROM rust:${release_toolchain}-bookworm@sha256:[0-9a-f]{64} AS builder$" Dockerfile >/dev/null \
    || fail "Dockerfile builder tag does not identify the pinned Rust $release_toolchain toolchain"
grep -F "RUN rustc --version | grep -E '^rustc ${release_toolchain_regex} '" Dockerfile >/dev/null \
    || fail "Dockerfile does not verify the pinned Rust $release_toolchain compiler"
for image_file in Dockerfile deploy/backup.Dockerfile deploy/database-grants.Dockerfile; do
    grep -F "ARG NORTHSTAR_VERSION=$package_version" "$image_file" >/dev/null \
        || fail "$image_file OCI version does not match Cargo.toml"
    grep -F 'org.opencontainers.image.licenses="AGPL-3.0-only"' "$image_file" >/dev/null \
        || fail "$image_file does not declare the project license"
    grep -F 'LICENSE THIRD_PARTY_NOTICES.md /usr/share/licenses/northstar/' "$image_file" >/dev/null \
        || fail "$image_file does not install project license notices"
done
unpinned_actions=$(grep -ERn '^[[:space:]]*uses:[[:space:]]+[^@[:space:]]+@' .github/workflows \
    | grep -Ev '@[0-9a-f]{40}([[:space:]]*#.*)?$' || true)
[ -z "$unpinned_actions" ] \
    || fail "GitHub Actions must use a full immutable commit SHA:\n$unpinned_actions"
unpinned_build_images=$(grep -H '^FROM ' Dockerfile deploy/backup.Dockerfile deploy/database-grants.Dockerfile \
    | grep -Ev '@sha256:[0-9a-f]{64}([[:space:]]|$)' || true)
[ -z "$unpinned_build_images" ] \
    || fail "Dockerfile base images must use immutable sha256 digests:\n$unpinned_build_images"
unpinned_compose_images=$(grep -E '^[[:space:]]+image:' docker-compose.yml \
    | grep -Ev '@sha256:[0-9a-f]{64}([[:space:]]|$)' || true)
[ -z "$unpinned_compose_images" ] \
    || fail "Compose images must use immutable sha256 digests:\n$unpinned_compose_images"
unpinned_ci_images=$(grep -EH '^[[:space:]]+image:' .github/workflows/*.yml \
    | grep -Ev '@sha256:[0-9a-f]{64}([[:space:]]|$)' || true)
[ -z "$unpinned_ci_images" ] \
    || fail "CI service images must use immutable sha256 digests:\n$unpinned_ci_images"
mutable_rust_toolchains=$(grep -En 'rustup (toolchain install|default) stable|toolchain:[[:space:]]*stable' \
    .github/workflows/*.yml || true)
[ -z "$mutable_rust_toolchains" ] \
    || fail "CI Rust toolchains must use an explicit release:\n$mutable_rust_toolchains"

if [ "${1:-}" = "--production" ]; then
    sh scripts/check-deployment.sh || fail "deployment check failed"
    docker run --rm --entrypoint /bin/promtool \
        -v "$project_dir/deploy/monitoring:/etc/northstar-monitoring:ro" \
        prom/prometheus:v3.12.0@sha256:69f5241418838263316593f7274a304b095c40bcf22e57272865da91bd60a8ac \
        check rules /etc/northstar-monitoring/alerts.yml \
        || fail "Prometheus alert-rule syntax validation failed"
fi

if [ "$failures" -ne 0 ]; then
    echo "release preflight failed with $failures problem(s)" >&2
    exit 1
fi

echo "release preflight passed"
