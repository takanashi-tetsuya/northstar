#!/usr/bin/env python3
"""Fail when an ignored Rust test is not run by any suite script.

Database and runtime tests are `#[ignore]`d so that `cargo test` stays
hermetic; a suite script under scripts/ then runs them with `--ignored`
against its own fixture. A new ignored test that no script names is never
run by CI, and nothing reports it. This gate reads the ignored tests from
`cargo test -- --list --ignored --format terse` on standard input and
requires each one to be claimed:

* its full path appears in a script or workflow, or
* a path that is not itself a test appears in a script or workflow and
  prefixes the test: it names a module (`a::b`), or ends in `::` or `_` as
  a cargo name filter does (`tls::tests::generated_`), or
* its own name, at least 20 characters long, appears in a script or
  workflow (scripts that run one test by its bare name), or
* it matches one of the reviewed exceptions below.

Each exception must still match at least one ignored test, so a stale entry
fails instead of silently widening.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Single-segment filters that scripts pass to cargo test as a prefix.
PREFIX_FILTERS = {
    "omemo_recovery": "scripts/omemo-runtime-wsl.sh",
}

# Ignored tests that no CI suite runs on purpose.
EXCEPTIONS = {
    # Manual lock contention measurements (WP-674 in
    # docs/architecture/engineering-structure.zh-TW.md).
    "pubsub::integration::lock_measure::": "manual contention measurement",
    # Diagnostic replay of a frozen evidence record, run by hand.
    "stage4_replay::diagnose_frozen_s06_serialization": "manual diagnostic",
    # Saved-case entry points that read one JSON case from fd0. Only the
    # Stage 4 and direct saved-case tools fed them; those tools are kept at
    # the tag archive/stage4-evidence-2026-12-12.
    "stage4_replay::replay_saved_case": "fd0 saved-case entry, archived driver",
    "xmpp::protocol::messaging::saved_case::replay_saved_case": "fd0 saved-case entry, archived driver",
}

TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z0-9_]+)*(?:::)?")


def claim_sources() -> list[Path]:
    paths = [p for p in (ROOT / "scripts").rglob("*") if p.is_file()]
    paths += [p for p in (ROOT / ".github" / "workflows").glob("*") if p.is_file()]
    return [
        p
        for p in paths
        if "__pycache__" not in p.parts
        and "fixtures" not in p.parts
        and p.name != Path(__file__).name
    ]


def main() -> int:
    tests = sorted(
        {
            line[: -len(": test")].strip()
            for line in sys.stdin.read().splitlines()
            if line.endswith(": test")
        }
    )
    if not tests:
        print("no ignored tests were listed on standard input", file=sys.stderr)
        return 1

    tokens: set[str] = set()
    for path in claim_sources():
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        tokens.update(TOKEN.findall(text))

    for token, script in PREFIX_FILTERS.items():
        if token not in TOKEN.findall((ROOT / script).read_text()):
            print(f"{script} no longer passes the filter {token}", file=sys.stderr)
            return 1

    test_set = set(tests)
    module_prefixes = [
        token
        for token in tokens
        if "::" in token and token not in test_set
    ] + list(PREFIX_FILTERS)

    unclaimed = []
    used_exceptions: set[str] = set()
    for test in tests:
        exception = next((e for e in EXCEPTIONS if test.startswith(e)), None)
        if exception is not None:
            used_exceptions.add(exception)
            continue
        if test in tokens:
            continue
        if any(
            test.startswith(prefix)
            and (
                prefix.endswith(("::", "_"))
                or test[len(prefix) :].startswith("::")
                or prefix in PREFIX_FILTERS
            )
            for prefix in module_prefixes
        ):
            continue
        name = test.rsplit("::", 1)[-1]
        if len(name) >= 20 and name in tokens:
            continue
        unclaimed.append(test)

    stale = sorted(set(EXCEPTIONS) - used_exceptions)
    if stale:
        for exception in stale:
            print(f"exception matches no ignored test: {exception}", file=sys.stderr)
        return 1
    if unclaimed:
        print("ignored tests that no suite script runs:", file=sys.stderr)
        for test in unclaimed:
            print(f"  {test}", file=sys.stderr)
        print(
            "add each test to the suite script for its fixture, or to a reviewed "
            "exception in scripts/check-ignored-test-suites.py",
            file=sys.stderr,
        )
        return 1
    print(f"every one of {len(tests)} ignored tests is run by a suite script")
    return 0


if __name__ == "__main__":
    sys.exit(main())
