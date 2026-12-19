#!/usr/bin/env bash
# Repository conformance database suite, core partition: the abuse, auth, message, operations and pubsub
# tests listed in repository-conformance-db-wsl.sh, each in its own isolated
# schema and role.
set -euo pipefail

NORTHSTAR_REPOSITORY_CONFORMANCE_PARTITION=core \
  exec bash "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/repository-conformance-db-wsl.sh" "$@"
