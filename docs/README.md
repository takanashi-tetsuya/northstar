# Northstar documentation

Start with the [installation guide](INSTALL.md) for release packages or the
[project README](../README.md) for a source checkout.

## Status map

Each kind of project state has one authoritative document. Other documents link
to it instead of restating it.

| State | Authoritative document |
| --- | --- |
| Product limitations, accepted boundaries and release gates | [Known limitations](KNOWN_ISSUES.md) |
| Supported RFC and XEP profiles | [XMPP compatibility matrix](XEP_MATRIX.md) |
| Implementation and test evidence per issue and Core profile | [Implementation and test coverage](TRACEABILITY.md) |
| Database schema version | The newest file in [`migrations/`](../migrations/) |
| Published releases and their dates | [GitHub Releases](https://github.com/takanashi-tetsuya/northstar/releases) |
| Source layout, module ownership, line budgets and structural work packages | [Engineering structure](architecture/engineering-structure.zh-TW.md) |
| Target workspace architecture and the restructure from S16 on | [Target architecture](architecture/target-architecture.zh-TW.md) |
| Remaining semantic boundary work and the release qualification gates | [Modularization execution plan](MODULARIZATION_EXECUTION_PLAN.md) |
| Order, work-package split and working rules of the next stages (S46 on) | [Restructure roadmap](architecture/next-steps-roadmap.zh-TW.md) |
| Experimental architecture rebuild, Stages 0–6 | [Experimental rebuild ledger](architecture/experimental-rebuild-plan.zh-TW.md) |
| Branches, pushes and the local VM lab | [Development handoff](HANDOFF.md) |

## Deployment

- [Production operations](PRODUCTION_OPERATIONS.md): configuration, TLS, migrations and recovery.
- [Upgrade from 0.2.0](UPGRADE_FROM_0.2.0.md): stopping, migrating, new database logins and what users notice.
- [Database roles](DATABASE_ROLES.md): migrator, runtime, storage, command and backup permissions.
- [Known limitations](KNOWN_ISSUES.md): current issues and deployment constraints.
- [Core and maintenance processes](SUBSERVERS.md): separate processes over shared PostgreSQL.
- [Monitoring](../deploy/monitoring/README.md) and [alert delivery](../deploy/monitoring/ALERTING_RUNBOOK.md).
- [Experimental clustering](CLUSTERING.md), [capacity limits](DEPLOYMENT_CAPACITY.md) and [upload storage](UPLOAD_STORAGE.md).

## Architecture and protocols

- [Architecture overview](architecture/overview.md): deployment, authentication and message delivery.
- [Implementation architecture](ARCHITECTURE.md): module ownership and persistence boundaries.
- [Process responsibilities](PROGRAM_RESPONSIBILITIES.md): runtime, worker and database ownership.
- [XMPP compatibility matrix](XEP_MATRIX.md): supported RFC and XEP profiles.
- [OpenAPI specification](openapi.yaml): the HTTP API served by the binary.
- [PubSub event delivery](PUBSUB_EVENT_OUTBOX.md), [SASL2/FAST/Bind2](SASL2_FAST_BIND2_EVIDENCE.md) and [external components](COMPONENT_PROTOCOL_EVIDENCE.md).

## Repository layout

| Directory | Contents |
| --- | --- |
| `src/` | Main Rust server, in the layer directories of the [engineering structure](architecture/engineering-structure.zh-TW.md) |
| `crates/` | Shared workspace libraries and protocol modules |
| `web/` | Browser client, administration UI and translations |
| `migrations/` | Versioned PostgreSQL migrations |
| `catalog/` | Machine-readable catalogs: crates, data ownership, source budgets and layers, runtime experiments, topics, key classes and restore order |
| `deploy/` | Containers, Compose overlays, proxy and monitoring configuration |
| `scripts/` | Development, operations and validation scripts; see [the script guide](../scripts/README.md) |
| `tools/` | Rust validation and administration tools |
| `tests/`, `fuzz/` | Test fixtures and parser fuzzing |
| `third_party/` | Vendored dependencies, licenses and provenance |
| `docs/` | Guides, release notes and historical records |

Local startup helpers live in `scripts/dev/`. Run them from any directory; they
use the checkout's `.env` and run in the foreground. Database setup and migrations
remain explicit steps in the project README.

Build output belongs in `target/`; local maintenance records belong in the
ignored `.local/` directory. Keep private configuration and runtime data out of Git.

## Security and data

- [Security policy](../.github/SECURITY.md) and vulnerability reporting.
- [Identity](IDENTITY_AUDIT.md), [anti-abuse and moderation](ABUSE_AND_MODERATION_PRODUCTION_AUDIT.md), and [PoW action intent](POW_INTENT_V2.md).
- [Data lifecycle and legal hold](DATA_LIFECYCLE.md).
- [Backup and restore security](BACKUP_SECURITY.md).
- [Manual security validation](MANUAL_SECURITY_VALIDATION.md): tests requiring an authorized disposable environment.

## Browser client

- [Localization](LOCALIZATION.md).
- [Browser cryptography dependencies](WEB_CRYPTO_SUPPLY_CHAIN.md).
- [OMEMO device transfer](OMEMO_DEVICE_TRANSFER.md).

## Development and releases

- [Contributing](../.github/CONTRIBUTING.md): setup, checks and pull requests.
- [Crate tiers and XEP switches](LIBRARY_SPLIT_LEDGER.md), [modularization status](MODULARIZATION_PROGRESS_REPORT.md) and [execution plan](MODULARIZATION_EXECUTION_PLAN.md).
- [Implementation and test coverage](TRACEABILITY.md).
- [Release checklist](RELEASE_CHECKLIST.md) and [release responsibilities](governance/release-roles.md).
- [Changelog](../CHANGELOG.md), [0.3 summary](changelog/v0.3.md) and [0.3.0 release notes](releases/0.3.0.md); for 0.2.0, the [detailed history](changelog/v0.2.md) and [release notes](releases/0.2.0.md).
- [Published releases](https://github.com/takanashi-tetsuya/northstar/releases).

Update the compatibility matrix when protocol behavior changes and the OpenAPI
specification when the HTTP API changes. Record current issues in
`KNOWN_ISSUES.md` and run `node scripts/check-documentation-consistency.mjs`
after editing documentation.

## Historical records

Validation records in [`evidence/`](evidence/) identify the commit and environment
tested. Dated handoffs live in [`handoff/`](handoff/); retired reports and plans
live in [`archive/`](archive/). They describe the state at the time they were
written. Use the current guides above for deployment decisions.
