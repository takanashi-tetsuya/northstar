# Northstar implementation and evidence traceability

This index links selected current engineering/release controls and every `Core`
protocol profile to implementation, schema, automated harness and authoritative
documentation. The sole current backlog authority is
[KNOWN_ISSUES.md](KNOWN_ISSUES.md); archived plans and reports are historical
inputs only and never create current issue IDs or release claims. This index is
a navigation and consistency artifact: an `Implemented` row means the code
exists in this checkout, not that an external interoperability, production-load
or disaster-recovery exercise has been performed. `Verified-local` is used only
when a repository-local automated evidence path exists; the final release
record must still name the exact commit and results actually executed.

Allowed lifecycle states are `Confirmed`, `Planned`, `Implemented`,
`Verified-local`, `Verified-external`, `Accepted-boundary` and `Historical`.
The CI documentation gate validates current issue IDs only from
`KNOWN_ISSUES.md`, validates the rows present in this index, and requires every
`Core` row in the XEP matrix to appear exactly once here. Historical plans are
checked only for an explicit archive banner.

## Issue index

| Issue | State | Implementation / schema | Automated evidence | Authoritative documentation |
| --- | --- | --- | --- | --- |
| DOC-001 | Implemented | [messaging.rs](../crates/contexts/message/northstar-message-xmpp/src/messaging.rs) | [documentation gate](../scripts/check-documentation-consistency.mjs) | [known issues](KNOWN_ISSUES.md) |
| DOC-002 | Implemented | [cluster.rs](../crates/edges/northstar-cluster/src/lib.rs), [PubSub outbox](../crates/contexts/pubsub/northstar-pubsub-postgres/src/outbox.rs) | [documentation gate](../scripts/check-documentation-consistency.mjs) | [clustering](CLUSTERING.md) |
| DOC-003 | Implemented | [pubsub.rs](../crates/contexts/pubsub/northstar-pubsub-xmpp/src/pubsub.rs) | [PubSub wire harness](../scripts/pubsub-wire-wsl.sh) | [XEP matrix](XEP_MATRIX.md) |
| DOC-004 | Implemented | [S2S outbox](../crates/contexts/federation/northstar-federation-postgres/src/lib.rs) | [S2S database harness](../scripts/s2s-db-wsl.sh) | [production operations](PRODUCTION_OPERATIONS.md) |
| DOC-005 | Implemented | [cluster runtime](../crates/edges/northstar-cluster/src/lib.rs) | [cluster harness](../scripts/cluster-wsl.sh) | [clustering](CLUSTERING.md) |
| DOC-006 | Implemented | [load harness](../scripts/load-1000-production-wsl.py) | [production-envelope runner](../scripts/load-1000-production-wsl.sh) | [README](../README.md) |
| DOC-007 | Implemented | [abuse authority](../crates/contexts/abuse/northstar-abuse-postgres/src/keys.rs), [configuration](../crates/platform/northstar-config/src/lib.rs) | [key deployment harness](../scripts/abuse-key-deployment-db-wsl.sh) | [abuse audit](ABUSE_AND_MODERATION_PRODUCTION_AUDIT.md) |
| DB-MANIFEST | Implemented | [migration 0126](../migrations/0126_mix_delivery_release_journal.sql), [migration 0127](../migrations/0127_sm_resume_authority_notifications.sql), [migration 0128](../migrations/0128_mix_capacity_authorities.sql), [migration 0129](../migrations/0129_pubsub_collection_edge_update_semantics.sql), [migration 0130](../migrations/0130_personal_message_admission_scope_lookup.sql), [migration 0131](../migrations/0131_upload_capacity_nowait.sql), [migration 0132](../migrations/0132_pubsub_collection_edge_path.sql), [migration 0133](../migrations/0133_mix_delivery_wake_notifications.sql), [migration 0134](../migrations/0134_mix_delivery_route_wake_generation.sql), [migration 0135](../migrations/0135_mix_transport_handoffs.sql), [migration 0136](../migrations/0136_sm_mix_teardown_release.sql), [migration 0137](../migrations/0137_mix_cluster_transport_handoffs.sql), [migration 0138](../migrations/0138_sm_mix_teardown_catalog.sql), [migration 0139](../migrations/0139_upload_cleanup_conflict_target.sql), [migration 0140](../migrations/0140_upload_projection_release_order.sql), [migration 0141](../migrations/0141_upload_cleanup_capability_rehardening.sql), [migration 0142](../migrations/0142_upload_projection_capacity_rehardening.sql), [migration 0143](../migrations/0143_upload_snapshot_plan_cache.sql), [migration 0144](../migrations/0144_account_revocation_outbox.sql), [migration 0145](../migrations/0145_webauthn_passkeys.sql), [migration 0146](../migrations/0146_upload_durable_state_probe.sql), [migration 0147](../migrations/0147_upload_storage_role_catalog_health.sql), [migration 0148](../migrations/0148_cluster_muc_admin_batch_kind.sql), [migration 0149](../migrations/0149_upload_storage_migration_journal.sql), [migration 0150](../migrations/0150_auth_generation_lock_capability.sql), [migration 0151](../migrations/0151_enabled_user_name_lock_capability.sql), [migration 0152](../migrations/0152_mix_mam_authoritative_page_index.sql), [migration 0153](../migrations/0153_admin_tls_reload_command_capability.sql), [migration 0154](../migrations/0154_admin_panic_disconnect_command_capability.sql), [migration 0155](../migrations/0155_direct_spool_revision_wakes.sql), [migration 0156](../migrations/0156_admin_registration_command_capability.sql), [migration 0157](../migrations/0157_sm_recovery_retention.sql), [migration 0158](../migrations/0158_sm_cleanup_claim_alias.sql), [migration 0159](../migrations/0159_mix_source_retractions.sql), [migration 0160](../migrations/0160_s2s_outbox_enqueue_generation.sql), [migration 0161](../migrations/0161_archive_display_overlays.sql), [migration 0162](../migrations/0162_user_row_lock_capabilities.sql), [migration 0163](../migrations/0163_mix_delivery_recipient_account.sql), [migration 0164](../migrations/0164_retraction_intent_account_incarnation.sql), [migration 0165](../migrations/0165_blocklist_revisions.sql), [migration 0166](../migrations/0166_account_lifecycle_floors.sql), [migration 0167](../migrations/0167_mix_role_account_incarnation.sql), [migration 0168](../migrations/0168_pep_subscription_account_incarnation.sql), [migration 0169](../migrations/0169_public_registration_admissions.sql), [migration 0170](../migrations/0170_account_compromise_revocation.sql), [migration 0171](../migrations/0171_session_live_binding_fence.sql), [migration 0172](../migrations/0172_upload_owner_active_admission.sql), [migration 0173](../migrations/0173_fast_token_capabilities.sql), [migration 0174](../migrations/0174_api_session_capabilities.sql), [migration 0175](../migrations/0175_login_epoch_capabilities.sql), [migration 0176](../migrations/0176_account_deletion_lease_capabilities.sql), [migration 0177](../migrations/0177_invitation_capabilities.sql), [migration 0178](../migrations/0178_omemo_recovery_capabilities.sql), [migration 0179](../migrations/0179_push_capabilities.sql), [migration 0180](../migrations/0180_mam_preference_capabilities.sql), [migration 0181](../migrations/0181_offline_replay_lease_capabilities.sql), [migration 0182](../migrations/0182_sm_resume_queue_capabilities.sql), [migration 0183](../migrations/0183_bosh_delivery_fence_capabilities.sql), [migration 0184](../migrations/0184_admission_ledger_trigger_definers.sql), [migration 0185](../migrations/0185_offline_message_admission_capabilities.sql), [migration 0186](../migrations/0186_offline_replay_lease_renew_instant.sql), [migration 0187](../migrations/0187_personal_message_admission_capabilities.sql), [migration 0188](../migrations/0188_admin_service_message_delivery_capabilities.sql), [migration 0189](../migrations/0189_admin_service_message_claim_purge_index.sql), [migration 0190](../migrations/0190_foreign_key_referencing_indexes.sql), [migration 0191](../migrations/0191_drop_redundant_message_indexes.sql), [migration 0192](../migrations/0192_pep_subscriber_bare_index.sql), [migration 0193](../migrations/0193_s2s_outbox_usage_counters.sql), [migration 0194](../migrations/0194_personal_retraction_capabilities.sql), [migration 0195](../migrations/0195_muc_nick_comparison_keys.sql), [migration 0196](../migrations/0196_mix_delivery_recipient_capabilities.sql), [migration 0197](../migrations/0197_offline_message_capabilities.sql), [migration 0198](../migrations/0198_personal_archive_capabilities.sql), [migration 0199](../migrations/0199_sm_suspended_helpers_private.sql), [migration 0200](../migrations/0200_table_lock_capabilities.sql), [migration 0201](../migrations/0201_message_capability_tightening.sql), [migration 0202](../migrations/0202_muc_capabilities.sql), [migration 0203](../migrations/0203_cluster_muc_outbox_capabilities.sql), [migration 0204](../migrations/0204_cluster_muc_occupancy_capabilities.sql), [migration 0205](../migrations/0205_cluster_muc_occupancy_fixes.sql), [migration 0206](../migrations/0206_pep_capabilities.sql), [embedded migrator](../crates/platform/northstar-postgres/src/lib.rs) | [migration version gate](../scripts/check-migration-versions.sh), [capability-manifest gate](../scripts/check-database-capability-manifest.py), [runtime row-lock gate](../scripts/check-runtime-row-locks.py), [documentation gate](../scripts/check-documentation-consistency.mjs) | [database roles](DATABASE_ROLES.md), [release checklist](RELEASE_CHECKLIST.md) |
| CAPS-OBS | Implemented | [capability observation authority](../crates/edges/northstar-stream/src/protocol/caps.rs), [application state](../src/node.rs), [federated lifecycle](../crates/edges/northstar-s2s/src/inbound.rs) | [architecture gate](../scripts/check-architecture-boundaries.mjs), [protocol integration harness](../scripts/integration-wsl.sh) | [architecture](ARCHITECTURE.md), [production operations](PRODUCTION_OPERATIONS.md) |
| CORE-XML | Confirmed | [structural builder](../crates/kernel/northstar-xml-builder/src/lib.rs) | [outbound XML gate](../scripts/check-outbound-xml-construction.mjs), [parser harness](../scripts/parser-robustness-wsl.sh) | [known issues](KNOWN_ISSUES.md) |
| CORE-JID | Implemented | [identity audit](../crates/contexts/workflows/northstar-data-tools/src/identity_audit.rs), [canonical JID](../crates/kernel/northstar-xmpp-types/src/jid.rs) | [identity audit harness](../scripts/identity-audit-db-wsl.sh) | [identity audit](IDENTITY_AUDIT.md) |
| DUR-C2S | Implemented | [durable delivery fence](../crates/contexts/session/northstar-session-application/src/outbound.rs), [migration 0083](../migrations/0083_sm_durable_delivery_fences.sql) | [SM database harness](../scripts/sm-db-wsl.sh), [offline replay harness](../scripts/offline-replay-db-wsl.sh) | [architecture](ARCHITECTURE.md) |
| DUR-SM-AUTH | Implemented | [SM application service](../crates/contexts/session/northstar-session-application/src/sm.rs), [SM repository adapter](../crates/contexts/workflows/northstar-workflows/src/sm_repository.rs), [authority listener](../crates/contexts/workflows/northstar-workflows/src/authority_listener.rs), [SM persistence](../crates/contexts/workflows/northstar-workflows/src/sm.rs), [migration 0127](../migrations/0127_sm_resume_authority_notifications.sql) | [SM database harness](../scripts/sm-db-wsl.sh), [architecture gate](../scripts/check-architecture-boundaries.mjs) | [architecture](ARCHITECTURE.md), [production operations](PRODUCTION_OPERATIONS.md) |
| DUR-S2S-NOSTORE | Implemented | [S2S routing](../crates/edges/northstar-s2s/src/outbound.rs) | [federation harness](../scripts/federation-wsl.sh) | [production operations](PRODUCTION_OPERATIONS.md) |
| DUR-PUBSUB | Implemented | [event outbox](../crates/contexts/pubsub/northstar-pubsub-postgres/src/outbox.rs), [migration 0085](../migrations/0085_pubsub_event_outbox.sql) | [outbox database harness](../scripts/pubsub-outbox-db-wsl.sh) | [outbox design](PUBSUB_EVENT_OUTBOX.md) |
| MIX-CAPACITY | Implemented | [MIX application service](../crates/contexts/room/northstar-room-application/src/mix_service.rs), [MIX repository](../crates/contexts/room/northstar-room-postgres/src/mix.rs), [release journal](../migrations/0126_mix_delivery_release_journal.sql), [exact authorities](../migrations/0128_mix_capacity_authorities.sql) | [MIX database harness](../scripts/mix-family-db-wsl.sh), [architecture gate](../scripts/check-architecture-boundaries.mjs) | [architecture](ARCHITECTURE.md), [production operations](PRODUCTION_OPERATIONS.md), [release checklist](RELEASE_CHECKLIST.md) |
| MIX-ROLE | Implemented | [role authority](../crates/contexts/room/northstar-room-postgres/src/mix/role_authority.rs), [account deletion projection](../crates/contexts/workflows/northstar-workflows/src/account_lifecycle/delete_projection.rs), [migration 0167](../migrations/0167_mix_role_account_incarnation.sql) | [role incarnation tests](../tools/northstar-db-it/src/room/mix_role_incarnation.rs), [MIX database harness](../scripts/mix-family-db-wsl.sh), [migration check](../scripts/check-migration-versions.sh) | [production operations](PRODUCTION_OPERATIONS.md), [database roles](DATABASE_ROLES.md), [release checklist](RELEASE_CHECKLIST.md) |
| SEC-POW | Implemented | [anti-abuse service](../crates/contexts/abuse/northstar-abuse-application/src/guard.rs), [migration 0084](../migrations/0084_pow_intent_v2.sql) | [PoW gate](../scripts/check-abuse.mjs), [database harness](../scripts/message-pow-db-wsl.sh) | [PoW v2 design](POW_INTENT_V2.md) |
| SEC-BACKUP | Implemented | [backup verifier](../scripts/backup-security.py), [restore state machine](../scripts/restore-backup.sh), [private dump validator](../scripts/validate-backup-dump-local.sh) | Runtime revalidation pending for the current commit: [offline fault harness](../scripts/backup-security-offline.sh), [isolated disaster-recovery harness](../scripts/backup-restore-wsl.sh), [static database-role boundary](../scripts/check-database-role-boundaries.sh) | [backup security](BACKUP_SECURITY.md), [production operations](PRODUCTION_OPERATIONS.md), [known issues](KNOWN_ISSUES.md) |
| ARCH-SVC | Implemented | [worker composition](../src/node/workers.rs), [cluster listener runtime](../crates/edges/northstar-cluster/src/listener.rs), [application state](../src/node.rs) | [port-method gate](../scripts/check-port-methods.mjs), [gate self-test](../scripts/test-port-methods.mjs), [architecture and worker-capture boundary](../scripts/check-architecture-boundaries.mjs) | [architecture](ARCHITECTURE.md), [production operations](PRODUCTION_OPERATIONS.md) |
| CLU-POLICY | Implemented | [cluster failure state machine](../crates/edges/northstar-cluster/src/lib.rs), [configuration](../crates/platform/northstar-config/src/lib.rs) | Experimental: pure policy/recovery-order models plus [cluster harness](../scripts/cluster-wsl.sh); runtime execution remains a release gate | [clustering](CLUSTERING.md) |
| CLU-SIGN | Implemented | [signed envelopes](../crates/platform/northstar-security/src/cluster_bus.rs), [key/instance/replay authority](../crates/contexts/session/northstar-session-postgres/src/cluster_keys.rs), [migration 0088](../migrations/0088_cluster_key_authority.sql), [persistent replay migration 0095](../migrations/0095_cluster_replay_fence.sql) | Experimental: pure tamper/replay/ACL/key-overlap/instance-fence models plus [cluster harness](../scripts/cluster-wsl.sh); runtime execution remains a release gate | [clustering](CLUSTERING.md) |
| CLU-MUC | Implemented | [MUC application service](../crates/contexts/room/northstar-room-application/src/muc_service.rs), [MUC authority/outbox](../crates/contexts/room/northstar-room-postgres/src/cluster_muc.rs), [migration 0089](../migrations/0089_cluster_muc_authority.sql), [admin batch migration 0148](../migrations/0148_cluster_muc_admin_batch_kind.sql) | [PostgreSQL room fixtures](../scripts/muc-db-wsl.sh), [standalone protocol suite](../scripts/test-muc-phase7.py), and [two-node cluster suite](../scripts/cluster-wsl.py) cover ordered admin batches, whole-batch rollback, exact occupancy renewal, replay conflicts and cross-node delivery | [clustering](CLUSTERING.md), [known issues](KNOWN_ISSUES.md) |
| CLU-STORAGE | Implemented | [upload store](../crates/contexts/upload/northstar-upload-storage/src/lib.rs), [direct-final S3 backend](../crates/contexts/upload/northstar-upload-storage/src/s3.rs), [durable cleanup/scrub worker](../crates/contexts/upload/northstar-upload-application/src/worker.rs), [migration 0091](../migrations/0091_shared_upload_storage.sql) | Runtime qualification pending: pure fake-store crash/late-appearance/node-A→node-B/client-swap tests plus an ignored [loopback MinIO fixture](../scripts/lib/isolated-minio-fixture.sh); target-provider two-node, kill-point, rotation, lifecycle and restore runs remain release gates | [upload storage contract](UPLOAD_STORAGE.md), [clustering](CLUSTERING.md) |
| ARCH-MIGRATE-STORAGE | Implemented; runtime qualification pending | [offline migration command](../crates/contexts/upload/northstar-upload-storage/src/storage_migration.rs), [migration journal](../crates/contexts/upload/northstar-upload-postgres/src/migration.rs), [migration 0149](../migrations/0149_upload_storage_migration_journal.sql) | [PostgreSQL journal fixture](../crates/contexts/upload/northstar-upload-postgres/src/migration.rs), [local/S3 migration harness](../scripts/test-storage-migration-wsl.sh) | [upload storage contract](UPLOAD_STORAGE.md), [production operations](PRODUCTION_OPERATIONS.md) |
| ARCH-RESTORE-OUTCOME | Implemented; runtime qualification pending | [restore outcome marker](../deploy/postgres-init/lib/ensure-northstar-restore-outcome-marker.sql), [restore recovery](../scripts/restore-recovery.py), [migration 0149](../migrations/0149_upload_storage_migration_journal.sql) | [recovery tests](../scripts/test-restore-recovery.py), [disaster-recovery harness](../scripts/backup-restore-wsl.sh) | [backup security](BACKUP_SECURITY.md), [production operations](PRODUCTION_OPERATIONS.md) |
| CLU-QUOTA | Implemented | [capacity ledger](../crates/contexts/session/northstar-session-postgres/src/capacity.rs), [migration 0090](../migrations/0090_deployment_capacity_ledger.sql), [configuration](../crates/platform/northstar-config/src/lib.rs) | pure shard/authority/error tests and ignored isolated-PostgreSQL global/owner/lease fixture; multi-node crash run remains a release gate | [capacity design](DEPLOYMENT_CAPACITY.md) |
| CLU-KEY | Implemented | [key authority](../crates/contexts/abuse/northstar-abuse-postgres/src/keys.rs), [migration 0082](../migrations/0082_abuse_key_deployment.sql) | [key deployment harness](../scripts/abuse-key-deployment-db-wsl.sh) | [abuse audit](ABUSE_AND_MODERATION_PRODUCTION_AUDIT.md) |
| CLU-TEST | Implemented | [cluster harness](../scripts/cluster-wsl.py), [MUC fixture](../scripts/muc-cluster-wsl.sh) | Experimental source-defined Redis/PG direction, signature tamper/replay/version, instance/key lease and CLU-MUC recovery cases; execution remains a separately authorized isolated release gate | [clustering](CLUSTERING.md), [known issues](KNOWN_ISSUES.md) |
| FED-REVOCATION | Implemented | [CRL classification and certificate-session registry](../crates/platform/northstar-security/src/crl.rs), [OCSP response validation](../crates/platform/northstar-security/src/ocsp.rs), [atomic generation/reload](../crates/platform/northstar-security/src/tls.rs), [C2S lifecycle](../crates/edges/northstar-stream/src/protocol.rs), [S2S lifecycle](../crates/edges/northstar-s2s/src) | pure exact-cancellation/classification/pin-policy tests, [generated CRL fixture](../scripts/generate-crl-fixture-wsl.sh) and [OCSP TLS fixture](../scripts/test-ocsp-stapling.sh); external CA rotation and peer interoperability remain release gates | [production operations](PRODUCTION_OPERATIONS.md) |
| FED-CERT | Implemented | [TLS policy](../crates/platform/northstar-security/src/tls.rs), [per-connection binding selection](../crates/edges/northstar-c2s/src/lib.rs) | [TLS unit tests](../crates/platform/northstar-security/src/tls.rs), [TLS security harness](../scripts/test-certificate-security.sh) | [production operations](PRODUCTION_OPERATIONS.md); external RSA/ECDSA/Ed25519 TLS matrix remains a release gate |
| FED-S2S | Accepted-boundary | [S2S implementation](../crates/edges/northstar-s2s/src) | [federation harness](../scripts/federation-wsl.sh) | [XEP matrix](XEP_MATRIX.md) |
| FED-COMPONENT | Accepted-boundary | [component implementation](../crates/edges/northstar-s2s/src/components.rs) | [component harness](../scripts/component-runtime-wsl.sh) | [component evidence](COMPONENT_PROTOCOL_EVIDENCE.md) |
| FED-BOSH | Accepted-boundary | [BOSH implementation](../crates/edges/northstar-bosh/src/lib.rs), [bounded ACK ownership migration](../migrations/0096_bosh_ack_ownership_bounds.sql) | [transport conformance](../scripts/transport-conformance.py) plus pure count/byte/age models | [production operations](PRODUCTION_OPERATIONS.md) |
| DATA-RETENTION | Implemented | [policy and hold-aware retention worker](../crates/contexts/operations/northstar-operations-application/src/retention_worker.rs), [data lifecycle storage](../crates/contexts/operations/northstar-operations-postgres/src/data_lifecycle.rs) | [retention database harness](../scripts/retention-db-wsl.sh) | [data lifecycle contract](DATA_LIFECYCLE.md); ignored PostgreSQL fixture remains an explicit release gate |
| DATA-HOLD | Implemented | [typed hold storage, frozen export leases and keyset/hash continuation](../crates/contexts/operations/northstar-operations-postgres/src/data_lifecycle.rs), [signed scope-bound governance API](../crates/edges/northstar-http/src/data_lifecycle.rs), [lease migration](../migrations/0092_governance_export_pagination.sql) | [retention database harness](../scripts/retention-db-wsl.sh), pure cursor/chain tests | [data lifecycle contract](DATA_LIFECYCLE.md); external legal authority is a deployment boundary |
| DATA-AUDIT | Implemented | [immutable bounded audit storage, fixed high-water lease and chained keyset export](../crates/contexts/operations/northstar-operations-postgres/src/data_lifecycle.rs), [signed scope-bound governance API](../crates/edges/northstar-http/src/data_lifecycle.rs), [lease migration](../migrations/0092_governance_export_pagination.sql) | [retention database harness](../scripts/retention-db-wsl.sh), pure cursor/chain tests | [data lifecycle contract](DATA_LIFECYCLE.md); chain roots require independent WORM/KMS anchoring |
| API-MAM | Implemented | [history API](../crates/edges/northstar-http/src/users.rs) | [MAM database harness](../scripts/mam-db-wsl.sh) | [OpenAPI](openapi.yaml) |
| API-DOCS | Implemented | [HTTP router](../crates/edges/northstar-http/src/lib.rs), [pinned Swagger UI](../third_party/swagger-ui/README.md) | [Swagger artifact gate](../scripts/verify-swagger-ui-artifacts.mjs) | [OpenAPI](openapi.yaml) |
| OPS-METRICS | Implemented | [metrics registry](../crates/platform/northstar-telemetry/src/metrics.rs) | [metrics unit tests](../crates/platform/northstar-telemetry/src/metrics.rs) | [production operations](PRODUCTION_OPERATIONS.md) |
| OPS-ALERT | Planned | [Prometheus rules](../deploy/monitoring/alerts.yml) | [release preflight](../scripts/release-preflight.sh) | [receiver qualification runbook](../deploy/monitoring/ALERTING_RUNBOOK.md) |
| UPLOAD-DELETE | Implemented | [upload API](../crates/edges/northstar-http/src/upload.rs), [upload storage](../crates/contexts/upload/northstar-upload-postgres/src/lib.rs) | [upload database harness](../scripts/upload-db-wsl.sh) | [OpenAPI](openapi.yaml) |
| UPLOAD-SCAN | Accepted-boundary | [upload API](../crates/edges/northstar-http/src/upload.rs) | [upload archive verifier](../scripts/verify-upload-archive.py) | [current DESIGN-UPLOAD-SCAN boundary](KNOWN_ISSUES.md), [upload storage contract](UPLOAD_STORAGE.md) |
| ADMIN-AMBIGUITY | Implemented | [operation runtime](../crates/contexts/operations/northstar-operations-xmpp/src/operation_runtime.rs), [operations API](../crates/edges/northstar-http/src/operations.rs) | [operation database harness](../scripts/api-operations-db-wsl.sh) | [OpenAPI](openapi.yaml) |
| WEB-KEY-MIGRATION | Implemented | [one-time transfer crypto](../web/omemo-recovery.mjs), [browser device fence](../web/omemo.js), [server authority](../crates/contexts/auth/northstar-auth-postgres/src/omemo_recovery.rs), [migration 0093](../migrations/0093_omemo_recovery_transfer.sql) | [package/authentication gate](../scripts/check-omemo-recovery.mjs), [OMEMO static gate](../scripts/check-omemo.mjs), ignored isolated-PostgreSQL single-consumer fixture; two-browser runtime remains a release gate | [device-transfer threat model](OMEMO_DEVICE_TRANSFER.md) |
| WEB-INTEROP | Planned | [browser client](../web/client.js) | [browser E2E](../scripts/web-e2e.cjs) | [current EXT-CLIENT gate](KNOWN_ISSUES.md), [release checklist](RELEASE_CHECKLIST.md) |
| WEB-SUPPLY-CHAIN | Accepted-boundary | [vendored source and qualification record](../third_party/libomemo.js/README.md) | [archive/WASM audit](../scripts/audit-libomemo-source.mjs), [fail-closed qualification gate](../scripts/verify-libomemo-rebuild-qualification.mjs), [offline two-builder runner](../scripts/rebuild-libomemo-hermetic.mjs) | [supply-chain policy](WEB_CRYPTO_SUPPLY_CHAIN.md); npm and tag signatures verify, but compiler and source-build evidence do not support a reproducible-source claim |

## Core protocol evidence

Each row points to the narrowest repository harness that includes the named
profile. Record the tested commit, exit result and environment with release
evidence.

| Standard | Automated evidence |
| --- | --- |
| RFC 7395 | [transport conformance](../scripts/transport-conformance.py) |
| XEP-0124 | [transport conformance](../scripts/transport-conformance.py) |
| XEP-0206 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0030 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0004 | [PubSub wire harness](../scripts/pubsub-wire-wsl.py) |
| XEP-0016 | [privacy database harness](../scripts/privacy-db-wsl.sh) |
| XEP-0048 | [profile storage harness](../scripts/profile-storage-runtime-wsl.py) |
| XEP-0049 | [profile storage harness](../scripts/profile-storage-runtime-wsl.py) |
| XEP-0050 | [authentication/admin harness](../scripts/auth-admin-db-wsl.sh) |
| XEP-0059 | [MAM database harness](../scripts/mam-db-wsl.sh) |
| XEP-0060 | [PubSub database harness](../scripts/pubsub-db-wsl.sh) |
| XEP-0163 | [OMEMO runtime harness](../scripts/omemo-runtime-wsl.py) |
| XEP-0248 | [PubSub database harness](../scripts/pubsub-db-wsl.sh) |
| XEP-0077 | [message PoW wire harness](../scripts/message-pow-wire-wsl.py) |
| XEP-0084 | [profile storage harness](../scripts/profile-storage-runtime-wsl.py) |
| XEP-0082 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0092 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0114 | [component runtime harness](../scripts/component-runtime-wsl.py) |
| XEP-0157 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0115 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0133 | [authentication/admin harness](../scripts/auth-admin-db-wsl.sh) |
| XEP-0153 | [profile storage harness](../scripts/profile-storage-runtime-wsl.py) |
| XEP-0184 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0185 | [federation harness](../scripts/federation-wsl.py) |
| XEP-0191 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0198 | [SM database harness](../scripts/sm-db-wsl.sh) |
| XEP-0199 | [1,000-session harness](../scripts/load-1000-production-wsl.py) |
| XEP-0202 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0203 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0215 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0223 | [PubSub wire harness](../scripts/pubsub-wire-wsl.py) |
| XEP-0220 | [federation harness](../scripts/federation-wsl.py) |
| XEP-0227 | [PIE database harness](../scripts/pie-db-wsl.sh) |
| XEP-0237 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0280 | [cluster harness](../scripts/cluster-wsl.py) |
| XEP-0313 | [MAM database harness](../scripts/mam-db-wsl.sh) |
| XEP-0320 | [Jingle full-JID gate](../scripts/test-jingle-full-jid-gate.py) |
| XEP-0334 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0352 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0353 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0359 | [message restart harness](../scripts/message-family-restart-wsl.py) |
| XEP-0363 | [upload database harness](../scripts/upload-db-wsl.sh) |
| XEP-0369 | [MIX runtime harness](../scripts/mix-runtime-wsl.py) |
| XEP-0386 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0388 | [integration harness](../scripts/integration-wsl.py) |
| XEP-0398 | [profile storage harness](../scripts/profile-storage-runtime-wsl.py) |
| XEP-0402 | [profile storage harness](../scripts/profile-storage-runtime-wsl.py) |
| XEP-0403 | [MIX runtime harness](../scripts/mix-runtime-wsl.py) |
| XEP-0404 | [MIX runtime harness](../scripts/mix-runtime-wsl.py) |
| XEP-0405 | [MIX federation harness](../scripts/mix-federation-runtime-wsl.py) |
| XEP-0406 | [MIX database harness](../scripts/mix-family-db-wsl.sh) |
| XEP-0407 | [MIX runtime harness](../scripts/mix-runtime-wsl.py) |
| XEP-0410 | [MUC database harness](../scripts/muc-db-wsl.sh) |
| XEP-0421 | [MUC database harness](../scripts/muc-db-wsl.sh) |
| XEP-0424 | [message restart harness](../scripts/message-family-restart-wsl.py) |
| XEP-0425 | [MUC database harness](../scripts/muc-db-wsl.sh) |
| XEP-0440 | [authentication/admin harness](../scripts/auth-admin-db-wsl.sh) |
| XEP-0441 | [MAM database harness](../scripts/mam-db-wsl.sh) |
| XEP-0478 | [parser robustness harness](../scripts/parser-robustness-wsl.sh) |
| XEP-0484 | [authentication/admin harness](../scripts/auth-admin-db-wsl.sh) |

## Evidence interpretation

- Repository unit and fixture paths are automated-local evidence only after
  their result is captured for the exact checkout.
- A PostgreSQL, Redis, browser, Gajim, federation, load or restore script is not
  silently executed by this index.
- Standards marked `Partial`, `Experimental` or `Pass-through` remain governed
  by the exact scope in the XEP matrix and are not promoted by omission here.
- External DNS, certificates, independent peers, target hardware, notification
  receivers and third-party audit evidence must be recorded outside the source
  tree and linked from the release record.
