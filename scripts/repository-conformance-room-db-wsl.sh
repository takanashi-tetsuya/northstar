#!/usr/bin/env bash
# Repository conformance database suite, room partition: the room, roster, session, archive and time_codec
# tests listed in repository-conformance-db-wsl.sh, each in its own isolated
# schema and role.
set -euo pipefail

NORTHSTAR_REPOSITORY_CONFORMANCE_PARTITION=room \
  exec bash "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/repository-conformance-db-wsl.sh" "$@"
