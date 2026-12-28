# Northstar release checklist

This checklist prepares one exact Northstar artifact for one target deployment.
It does not turn repository-local test coverage into a public production
guarantee. Record every result against the commit, binary/image digest,
configuration generation and environment.

The current development line is `0.3.0`. Do not assign `1.0.0` until one exact
artifact and target environment have completed every applicable checkbox in
this document, all release-blocking known issues are closed, and the retained
evidence has been reviewed.

The tag workflow prepares artifacts and a **draft** GitHub Release. It does not
make that draft a reviewed public release. Linux AMD64 is the supported
production baseline; Windows AMD64 artifacts are for development and evaluation.

If only draft preparation failed, dispatch `Release preparation` from `main`
with `resume_tag` and the original `artifact_run_id`. Recovery requires the
original build and runtime checks to have passed and verifies the retained
artifact and its provenance before uploading. It then repeats fresh Windows
and Linux downloads. The tag and built artifacts stay unchanged; the draft
notes link both the original build and the recovery run.

## CI coverage

PRs and pushes to `main` run the complete source checks, including database
and security invariants, parser fuzzing, the 1,000-session production envelope,
cluster faults and raw 1,000-session load. Both listener fixtures run five
rounds with 50 pairs and retain their observer and cleanup checks.

Manual runs default to the same 5-round verification as pull requests. Weekly
runs and the manual `scheduled_stress` option use 20 rounds. The manual `extended_stress`
option selects 100 rounds for endurance investigations. These profiles use
the same protocol cases, pair concurrency and worker/recovery deadlines.

Development branch pushes use PR validation. Release tags qualify the exact
commit against successful `main` CI, then rebuild and verify Windows, Linux
and Docker artifacts and their provenance. They do not repeat source CI.

## 1. Freeze and identify the artifact

- [ ] Working tree changes have been reviewed and intentionally included or
  excluded; no unrelated local file is mistaken for release content.
- [ ] Every required new `src/`, `migrations/`, `scripts/`, `deploy/`, `docs/`,
  `third_party/`, `web/` and `fuzz/` file is tracked; a clean clone builds and
  passes the same gates. Do not create a release from only the repository's
  previously tracked subset.
- [ ] `Cargo.toml`, `Cargo.lock`, OpenAPI, Docker/Compose defaults, README files,
  security policy and both changelogs consistently use `0.3.0`; the stable tag
  is exactly `v0.3.0`, while file and OCI versions omit the leading `v`.
- [ ] `Cargo.lock` is committed and the release build uses `--locked`.
- [ ] Record the exact tag commit, Rust `1.97.1`, the package target triples
  `x86_64-unknown-linux-gnu` and `x86_64-pc-windows-msvc`, and the workflow run
  URL. Do not place a guessed hash or a different run's hash in release notes.
- [ ] The workflow produced exactly these four `0.3.0` binary assets:
  `northstar-0.3.0-linux-amd64.tar.gz`,
  `northstar-0.3.0-linux-amd64`,
  `northstar-0.3.0-windows-amd64.zip`, and
  `northstar-0.3.0-windows-amd64.exe`.
- [ ] The complete Linux tarball and Windows ZIP contain the matching
  `xmpp-server`/`xmpp-server.exe`, `web/`, `third_party/swagger-ui/dist/`,
  `.env.example`, `README.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, and the
  Swagger UI `LICENSE`/`NOTICE`. Raw binaries are not described as complete
  standalone distributions.
- [ ] Archives also contain `.env.development.example`, `docs/INSTALL.md`,
  `README.zh-TW.md` and `PACKAGE-MANIFEST.json`; the manifest identifies the
  exact source/target and hashes every distributed file. Windows packages link
  the Visual C++ runtime statically.
- [ ] Both README files describe the native distribution. Local links resolve
  inside the archive; online documentation links use the matching release tag.
- [ ] Independent native runners download and extract the packages, migrate
  a private PostgreSQL 17 cluster, reach readiness within 15 seconds, and serve
  the matching client, administration and Swagger assets. The application image
  passes the same test through its real entrypoint and UID 10001.
- [ ] `SHA256SUMS` verifies all four binary assets, `IMAGE_DIGESTS` and
  `RELEASE-EVIDENCE.json`; the
  checksum file and packages have GitHub build-provenance attestations. Record
  checksums only from the successful tag run.
- [ ] `IMAGE_DIGESTS` contains exactly one immutable `name@sha256:digest`
  reference for each Linux AMD64 image:
  `ghcr.io/takanashi-tetsuya/northstar`,
  `ghcr.io/takanashi-tetsuya/northstar-backup`, and
  `ghcr.io/takanashi-tetsuya/northstar-database-grants`.
- [ ] Set `NORTHSTAR_VCS_REF` to that exact commit before the production Compose
  build and verify the OCI source, revision, version and license labels. Each
  distributed image contains `LICENSE` and `THIRD_PARTY_NOTICES.md` under
  `/usr/share/licenses/northstar/`.
- [ ] `LICENSE`, `THIRD_PARTY_NOTICES.md` and dependency policy agree.
- [ ] `docs/KNOWN_ISSUES.md` and `docs/XEP_MATRIX.md` have been reviewed for this
  exact artifact.

## 2. Protect secrets and database authority

- [ ] No `.env`, private certificate/key, secret, database dump, upload, log,
  PID file or generated credential is tracked.
- [ ] Production uses mounted `*_FILE` secrets outside the source checkout.
- [ ] PostgreSQL bootstrap superuser, migrator owner, runtime, command and
  backup identities are distinct as described in `DATABASE_ROLES.md`.
- [ ] The long-running process cannot create/alter schema, disable triggers or
  write command-authority tables directly.
- [ ] `DIALBACK_SECRET_FILE`, `FAST_TOKEN_SECRET_FILE`,
  `DUMMY_SCRAM_SECRET_FILE`, `ABUSE_STATE_HMAC_KEY_FILE` and
  `API_CONTROL_SECRET_FILE` are independent, backed up and rotation-ready.
- [ ] Bootstrap administrator credentials are removed from the runtime stack
  immediately after first-login rotation.

## 3. Rehearse migration and rollback

- [ ] Restore a recent production-shaped backup into an isolated environment.
- [ ] Treat migration `0126` as a stopped-writer boundary: stop and verify the
  absence of every runtime, MIX worker and maintenance writer before migration;
  never roll pre-`0126` and post-`0126` processes together. Startup ledger
  attestation blocks an old binary from restarting, not one left running.
- [ ] Keep all runtimes stopped through migration `0127`, which atomically
  replaces the SM claim projection and installs its version/notification
  authority. Reconcile exact grants before starting the new binary.
- [ ] Keep all runtimes stopped through migration `0128`, which installs exact
  owner-maintained MIX-PAM counters/capabilities and independently committed
  MIX delivery reclamation. Verify the startup counter audit and exact grants.
- [ ] Keep all runtimes stopped through migration `0129`, which replaces the
  PubSub collection-edge trigger with prospective quota/cycle/depth checks.
  Verify an at-capacity metadata update succeeds while a second child and a
  move into a full collection are rejected.
- [ ] Keep all runtimes and maintenance writers stopped through migration
  `0130`. It replaces the raw canonical-scope unique index used by durable
  personal-message admission with fixed-width discriminators and adds the
  exact candidate indexes used by account deletion. A pre-`0130` binary cannot
  infer the replacement `ON CONFLICT` target, so this is not a rolling-upgrade
  boundary. Apply the migration, run exact grant reconciliation, then start
  only the matching binary. Verify a maximum-length valid canonical scope is
  admitted, while an exact replay still requires the full scope and payload
  evidence rather than trusting an index discriminator.
- [ ] Apply migration `0131` as an online capacity-admission hardening, without
  labeling it a stopped-writer migration. Verify the private owner-only ledger
  primitive and its trigger helper have no workload-role grant; with the
  authority ledger held, generic capacity work returns retryable `55P03` rather
  than waiting on an application-pool connection, while the established
  `FALSE` and `in_progress` outcomes retain their semantic meanings.
- [ ] Apply forward repair migration `0132` and verify
  `check_pubsub_collection_edge()` remains `SECURITY INVOKER` with its
  schema-local catalog-first `search_path`; it must not be promoted to a
  runtime-executable privileged capability.
- [ ] Apply migrations `0133` through `0138`; verify MIX delivery notifications
  contain only the installation schema, runtime cannot directly execute their
  `SECURITY INVOKER` trigger helper, a route wake advances the persisted
  recipient generation without replacing the fenced claim/lease authority,
  SM/BOSH entries retain typed MIX sources, and cross-node MIX delivery creates
  a node/request fence before reporting socket/SM/BOSH ownership.
- [ ] Apply forward repair migration `0139`; verify expired-upload cleanup
  admission preserves its existing owner-only, schema-pinned capability while
  using the queue primary-key conflict target unambiguously. Run exact grant
  reconciliation; do not treat this as a stopped-writer boundary.
- [ ] Apply forward repair migration `0140`; verify batched upload-projection
  deletion releases one logical retained owner and all physical locators while
  retaining the exact owner-only `BEFORE DELETE` trigger authority.
- [ ] Apply forward hardening migration `0141`; verify the existing expired
  cleanup-admission capability has the exact installation-schema
  `SECURITY DEFINER` path and no `PUBLIC` execute privilege.
- [ ] Apply forward hardening migration `0142`; verify both upload-projection
  capacity trigger functions have the exact installation-schema
  `SECURITY DEFINER` path and no `PUBLIC` execute privilege.
- [ ] Apply migration `0146`; verify the disabled-upload probe reads durable
  state through its pinned schema while runtime cannot read upload tables.
- [ ] Apply migration `0147` after all old processes stop; reconcile the
  `northstar_storage` role and prove it can execute only upload capabilities,
  while the runtime role retains only the disabled-state probe and two
  administrator dead-letter routines. Mount its independent URL for enabled
  and draining uploads; prove disabled mode opens no storage connection.
- [ ] Apply migration `0148` before deploying MUC batch writers. Verify older
  subject events and the new administrative batch kind both pass the ledger
  constraint, then deploy nodes that can render batch events before enabling
  batch writes.
- [ ] Apply migration `0149` before offline upload migration. Reconcile grants:
  the migrator owns the journal and restore markers, backup can read them,
  and runtime, storage and command roles cannot access them. Confirm storage
  cutover requires stopped nodes
  and drained upload work; backup must reject an active migration run.
- [ ] Apply migration `0150` and reconcile grants before starting runtime
  nodes. Verify the runtime role can lock a current enabled account generation
  through `northstar_lock_auth_generation` but cannot update `users` directly.
- [ ] Apply migration `0151` and reconcile grants before starting runtime
  nodes. Verify `northstar_lock_enabled_user_name` accepts an enabled matching
  account and rejects a disabled or mismatched account without direct `users`
  UPDATE privilege.
- [ ] Apply migration `0152` before MIX MAM traffic. Check adjacent pages whose
  events share a timestamp; the authoritative stanza ID must order both the
  results and their RSM cursors.
- [ ] Apply migration `0153` and reconcile grants before starting the server.
  Verify `northstar_commands` can execute only the fixed TLS reload functions
  and runtime cannot execute them.
- [ ] Apply migration `0154` and reconcile grants before starting the server.
  Verify the command role can execute the fixed panic-disconnect functions,
  while runtime has no access to them or their underlying tables.
- [ ] Apply migration `0155` and reconcile grants before starting cluster
  nodes. Verify direct-spool wakes commit with their messages, remain pending
  when no eligible route exists, and are acknowledged only after the recipient
  spool is empty. Runtime must not access the wake table directly.
- [ ] Apply migration `0156` and reconcile grants before starting the server.
  Verify only the command role can execute the three registration functions;
  a successful request commits `registration_closed`, one audit entry and an
  encrypted 200 replay together.
- [ ] Apply [migration `0157`](../migrations/0157_sm_recovery_retention.sql) only
  with claim writers and old startup binaries stopped. Resolve all legacy claim
  pairs through their existing owners before the authority gate; do not clear
  or relabel expired claims to bypass it. Verify exact retained lease/allocation
  identity, Resume versus Teardown purpose and matching grants before restart.
- [ ] Apply [migration `0158`](../migrations/0158_sm_cleanup_claim_alias.sql) as
  the forward cleanup-alias correction, preserving the `0157` checksum. Verify
  cleanup through the final runtime role, the existing auth lease-lock case,
  independent maintenance readiness and protocol/federation startup; source
  checks alone do not establish those PostgreSQL outcomes.
- [ ] Apply [migration `0159`](../migrations/0159_mix_source_retractions.sql)
  with every server process stopped. Reconcile exact grants and verify that
  runtime holds only `SELECT, INSERT` on `mix_source_retractions` before
  starting updated binaries; never run old and new readers or writers together.
- [ ] Apply [migration `0160`](../migrations/0160_s2s_outbox_enqueue_generation.sql)
  with every S2S outbox writer stopped. Reconcile exact grants and verify that
  runtime holds only `SELECT, UPDATE` on `s2s_outbox_enqueue_generation` before
  starting updated binaries; never run old and new writers together.
- [ ] Apply [migration `0161`](../migrations/0161_archive_display_overlays.sql)
  with every server process stopped and no export request in flight. Reconcile
  exact grants and verify that runtime holds only `SELECT, INSERT` on the three
  display-change tables, `USAGE, SELECT` on `archive_display_change_seq` and
  `EXECUTE` on `northstar_lock_legal_hold_export(uuid,uuid,bool)` before
  starting updated binaries; never run old and new processes together.
- [ ] Apply [migration `0162`](../migrations/0162_user_row_lock_capabilities.sql)
  with every server process stopped. Reconcile exact grants and verify that
  runtime holds `EXECUTE` on the three `northstar_lock_user_rows_*(uuid[])`
  capabilities and still has no table or column `UPDATE` on `users` before
  starting updated binaries; never run old and new processes together.
- [ ] Apply [migration `0163`](../migrations/0163_mix_delivery_recipient_account.sql)
  with MIX delivery quiesced on every node. Expect `ACCESS EXCLUSIVE` on both
  delivery tables for the length of the recipient backfill, then start only
  updated binaries; an older worker does not check the bound account.
- [ ] Apply [migration `0164`](../migrations/0164_retraction_intent_account_incarnation.sql)
  with every old server process stopped: it drops the address-only retraction
  identity index that older binaries use as their conflict target. Start only
  updated binaries.
- [ ] Apply [migration `0165`](../migrations/0165_blocklist_revisions.sql)
  after draining every old blocklist writer; an older process changes the
  blocklist without advancing its revision. Start only updated binaries.
- [ ] Apply [migration `0166`](../migrations/0166_account_lifecycle_floors.sql);
  it retires deletion intents left on accounts that were re-enabled, so a
  later disable does not resume those deletions.
- [ ] Apply [migration `0167`](../migrations/0167_mix_role_account_incarnation.sql),
  then list channels with `owner_frozen_at` set: their owner grants could not
  be tied to a current account, and a server administrator must assign owners.
- [ ] Apply [migration `0168`](../migrations/0168_pep_subscription_account_incarnation.sql);
  existing PEP subscriptions stay unbound and count only for an account created
  no later than the subscription.
- [ ] Apply [migration `0169`](../migrations/0169_public_registration_admissions.sql);
  the hourly registration limit then counts only public registrations,
  seeded from the last hour of `user.register` audit entries. Processes that
  are still running keep registering through the same capability.
- [ ] Apply [migration `0170`](../migrations/0170_account_compromise_revocation.sql),
  reconcile exact grants and verify that runtime holds `EXECUTE` on
  `northstar_user_revoke_compromised_credentials_api(uuid,int8,bytea,uuid)`.
  Older processes do not call it and keep running.
- [ ] Apply [migration `0171`](../migrations/0171_session_live_binding_fence.sql),
  reconcile exact grants and verify that runtime holds `EXECUTE` on
  `northstar_session_check_live_binding(uuid,uuid,text)`. Older processes
  keep fencing privacy selection through the binding publication capability.
- [ ] Apply [migration `0172`](../migrations/0172_upload_owner_active_admission.sql)
  and upgrade every node together: older processes treat the typed
  owner-inactive refusal and `55P03` reservation contention as internal
  errors.
- [ ] Apply [migration `0173`](../migrations/0173_fast_token_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the six
  `northstar_fast_*` capabilities and no privilege on `fast_tokens`, and
  upgrade every node together: older processes write `fast_tokens` directly
  and their FAST logins fail after grant reconciliation.
- [ ] Apply [migration `0174`](../migrations/0174_api_session_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the five
  `northstar_api_session_*` capabilities and only `SELECT` on
  `api_sessions`, and upgrade every node together: older processes write and
  lock `api_sessions` directly and their REST logins fail after grant
  reconciliation.
- [ ] Apply [migration `0175`](../migrations/0175_login_epoch_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the three
  `northstar_login_epoch_*` capabilities, only `SELECT` on
  `user_agent_login_epochs` and no privilege on the epoch sequences and
  stages, and upgrade every node together: older processes write the epoch
  tables directly and their user-agent logins fail after grant
  reconciliation.
- [ ] Apply [migration `0176`](../migrations/0176_account_deletion_lease_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the five
  `northstar_account_deletion_*` lease capabilities and only `SELECT` on
  `account_deletion_requests`, and upgrade every node together: older
  processes update and lock the requests directly and their deletion
  finalizers fail after grant reconciliation.
- [ ] Apply [migration `0177`](../migrations/0177_invitation_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the three
  `northstar_invitation_*` capabilities and only `SELECT` on
  `invitation_tokens`, and upgrade every node together: older processes write
  and lock invitations directly and their invitation administration fails
  after grant reconciliation.
- [ ] Apply [migration `0178`](../migrations/0178_omemo_recovery_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the five
  `northstar_omemo_recovery_*` capabilities and only `SELECT` on
  `omemo_recovery_counters`, `omemo_recovery_transfers` and
  `omemo_recovery_poll_capabilities`, and upgrade every node together: older
  processes write and lock recovery rows directly and their OMEMO recovery
  requests and recovery cleanup fail after grant reconciliation.
- [ ] Apply [migration `0179`](../migrations/0179_push_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the seven
  `northstar_push_*` capabilities, only `SELECT` on `push_subscriptions` and
  `push_delivery_attempts` and nothing on `push_enable_rate_limits`, and
  upgrade every node together: older processes write push rows directly and
  their push registrations and settlement fail after grant reconciliation.
- [ ] Apply [migration `0180`](../migrations/0180_mam_preference_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on
  `northstar_mam_preferences_replace` and only `SELECT` on `mam_preferences`
  and `mam_preference_jids`, and upgrade every node together.
- [ ] Apply [migration `0181`](../migrations/0181_offline_replay_lease_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the three
  `northstar_offline_replay_lease_*` capabilities and no privilege on
  `offline_replay_leases`, and upgrade every node together: older processes
  write leases directly and their offline replay fails after grant
  reconciliation.
- [ ] Apply [migration `0182`](../migrations/0182_sm_resume_queue_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on
  `northstar_sm_queue_append_suspended` and `northstar_sm_queue_replace` and
  only `SELECT` on `sm_resume_stanzas`, and upgrade every node together:
  older processes write queues directly and their stream management fails
  after grant reconciliation.
- [ ] Apply [migration `0183`](../migrations/0183_bosh_delivery_fence_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the six
  `northstar_bosh_fence*` capabilities and only `SELECT` on
  `bosh_delivery_fences`, and upgrade every node together: older processes
  write fences directly and their BOSH delivery of spooled messages fails
  after grant reconciliation.
- [ ] Apply [migration `0184`](../migrations/0184_admission_ledger_trigger_definers.sql)
  and verify that the five admission ledger trigger functions are schema-owner
  `SECURITY DEFINER` routines with the pinned search path and no `EXECUTE`
  grant to any login.
- [ ] Apply [migration `0185`](../migrations/0185_offline_message_admission_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the three
  `northstar_offline_admission*` capabilities, only `SELECT` on
  `offline_message_admissions` and no privilege on
  `offline_message_admission_capacity`, and upgrade every node together:
  older processes write admissions directly and fail to spool messages that
  carry an identity after grant reconciliation.
- [ ] Apply [migration `0186`](../migrations/0186_offline_replay_lease_renew_instant.sql)
  and verify that `northstar_offline_replay_lease_renew` keeps its runtime
  `EXECUTE` grant and pinned search path.
- [ ] Apply [migration `0187`](../migrations/0187_personal_message_admission_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on the four
  `northstar_personal_admission*` capabilities and only `SELECT` on
  `personal_message_admissions`, and upgrade every node together: older
  processes write admissions directly and fail to accept messages that carry
  an identity, delete accounts and expire delivery tombstones after grant
  reconciliation.
- [ ] Apply [migration `0188`](../migrations/0188_admin_service_message_delivery_capabilities.sql),
  reconcile exact grants, verify that runtime holds `EXECUTE` on
  `northstar_admin_service_messages_claim` and
  `northstar_admin_service_message_complete` and only `SELECT` on
  `admin_service_message_deliveries`, and upgrade every node together: older
  processes write deliveries directly and stop delivering service messages
  after grant reconciliation.
- [ ] Apply [migration `0189`](../migrations/0189_admin_service_message_claim_purge_index.sql)
  and [migration `0190`](../migrations/0190_foreign_key_referencing_indexes.sql),
  and verify that `northstar_admin_service_messages_claim` keeps its runtime
  `EXECUTE` grant and pinned search path. Their index builds block writes to
  each indexed table while it builds.
- [ ] Apply [migration `0191`](../migrations/0191_drop_redundant_message_indexes.sql),
  which drops six redundant indexes on `message_archive`, `muc_messages` and
  `offline_messages`; each drop briefly locks its table.
- [ ] Apply [migration `0192`](../migrations/0192_pep_subscriber_bare_index.sql),
  which indexes the bare PEP subscriber JID; its build blocks writes to
  `pep_subscriptions` while it runs.
- [ ] Apply [migration `0193`](../migrations/0193_s2s_outbox_usage_counters.sql),
  which adds the S2S outbox usage counters; it blocks writes to `s2s_outbox`
  while it counts the stored rows.
- [ ] Apply [migration `0194`](../migrations/0194_personal_retraction_capabilities.sql),
  which moves personal retraction writes behind capabilities; reconcile exact
  grants and upgrade every node together.
- [ ] Apply [migration `0218`](../migrations/0218_abuse_challenge_capabilities.sql),
  which moves anti-abuse actor states, challenges and issue windows behind
  capabilities; check that `MODERATION_RETENTION_DAYS` is 0 or at least 30,
  reconcile exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0222`](../migrations/0222_abuse_message_admission_capabilities.sql),
  which moves rated-message proof admissions and their shard capacity
  behind capabilities; reconcile exact grants right after it and upgrade
  every node together.
- [ ] Apply [migration `0223`](../migrations/0223_abuse_key_deployment_capabilities.sql),
  which moves the anti-abuse key deployment authority and its history behind
  capabilities; reconcile exact grants right after it and upgrade every node
  together.
- [ ] Apply [migration `0224`](../migrations/0224_audit_log_capabilities.sql),
  which moves the runtime's audit log writes behind a capability; reconcile
  exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0228`](../migrations/0228_pubsub_subscription_capabilities.sql),
  which moves PubSub affiliations, subscriptions and the digest queue behind
  capabilities; reconcile exact grants right after it and upgrade every node
  together.
- [ ] Apply [migration `0215`](../migrations/0215_pubsub_node_capabilities.sql),
  which moves PubSub nodes, items, collection edges and redirects behind
  capabilities; reconcile exact grants right after it and upgrade every node
  together.
- [ ] Apply [migration `0213`](../migrations/0213_api_idempotency_capabilities.sql),
  which moves API idempotency records and the admission capacity row behind
  capabilities; reconcile exact grants right after it and upgrade every node
  together.
- [ ] Apply [migration `0216`](../migrations/0216_api_operation_capabilities.sql),
  which moves the API operation journal, kinds and targets behind
  capabilities; reconcile exact grants right after it and upgrade every node
  together.
- [ ] Apply [migration `0227`](../migrations/0227_admin_runtime_setting_capabilities.sql),
  which moves admin runtime settings behind capabilities; reconcile exact
  grants right after it and upgrade every node together.
- [ ] Apply [migration `0229`](../migrations/0229_cluster_authority_capabilities.sql),
  which moves cluster key authority and node-instance leases behind
  capabilities; reconcile exact grants right after it and upgrade every node
  together.
- [ ] Apply [migration `0232`](../migrations/0232_deployment_capacity_capabilities.sql),
  which moves startup deployment capacity reconciliation behind a capability;
  reconcile exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0210`](../migrations/0210_governance_export_lease_capabilities.sql),
  which moves governance export leases and legal hold export display cutoffs
  behind capabilities and serializes account retention policy changes;
  reconcile exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0209`](../migrations/0209_legal_hold_retention_capabilities.sql),
  which moves account retention policies and legal hold creation behind
  capabilities; reconcile exact grants right after it and upgrade every node
  together.
- [ ] Apply [migration `0211`](../migrations/0211_mix_channel_capabilities.sql),
  which moves MIX channels, roles, access lists, invitations and MUC mirrors
  behind capabilities; reconcile exact grants right after it and upgrade every
  node together.
- [ ] Apply [migration `0212`](../migrations/0212_roster_presence_capabilities.sql),
  which moves rosters and pending presence subscriptions behind capabilities;
  reconcile exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0226`](../migrations/0226_s2s_outbox_capabilities.sql),
  which moves the S2S outbox and its generation row behind capabilities;
  reconcile exact grants right after it, verify that runtime holds only
  `SELECT` on both tables, and upgrade every node together.
- [ ] Apply [migration `0225`](../migrations/0225_pubsub_outbox_capabilities.sql),
  which moves the PubSub event outbox behind capabilities; reconcile exact
  grants right after it and upgrade every node together.
- [ ] Apply [migration `0221`](../migrations/0221_profile_storage_capabilities.sql),
  which moves vCards and private XML storage behind capabilities; reconcile
  exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0219`](../migrations/0219_privacy_capabilities.sql),
  which moves XEP-0016 privacy lists, default lists and active selections
  behind capabilities; reconcile exact grants right after it and upgrade every
  node together.
- [ ] Apply [migration `0217`](../migrations/0217_blocklist_capabilities.sql),
  which moves XEP-0191 blocklists and their revision journal behind
  capabilities; reconcile exact grants right after it and upgrade every node
  together.
- [ ] Apply [migration `0214`](../migrations/0214_mix_participant_capabilities.sql),
  which moves MIX participants, subscriptions, preferences and registered
  nicknames behind capabilities; reconcile exact grants right after it and
  upgrade every node together.
- [ ] Apply [migration `0220`](../migrations/0220_mix_event_capabilities.sql),
  which moves MIX channel events behind capabilities and makes nickname
  changes honour registered nicknames; reconcile exact grants right after it
  and upgrade every node together.
- [ ] Apply [migration `0230`](../migrations/0230_mix_delivery_capabilities.sql),
  which moves the MIX delivery queue (events, recipient sequences, the
  capacity ledger, dead letters and remote-node hand-off fences) behind
  capabilities; reconcile exact grants right after it and upgrade every node
  together.
- [ ] Apply [migration `0231`](../migrations/0231_mix_replay_capabilities.sql),
  which moves MIX business-intent replay, federated MIX IQ results and MIX
  source retraction facts behind capabilities; reconcile exact grants right
  after it and upgrade every node together.
- [ ] Apply [migration `0233`](../migrations/0233_mix_pam_membership_capabilities.sql),
  which moves the MIX PAM membership projection and its subscriptions behind
  capabilities; reconcile exact grants right after it and upgrade every node
  together.
- [ ] Apply [migration `0234`](../migrations/0234_mix_pam_operation_capabilities.sql),
  which moves the MIX PAM operation journal behind capabilities; reconcile
  exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0235`](../migrations/0235_pubsub_node_subscription_limit.sql),
  which makes PubSub self-subscription keep the node's 10,000-subscription
  limit; it keeps every grant, and every node is upgraded together.
- [ ] Apply [migration `0236`](../migrations/0236_admin_session_bearer_binding.sql),
  which binds the REST administrator and owner capabilities to the caller's
  API session bearer; reconcile exact grants right after it and upgrade every
  node together.
- [ ] Apply [migration `0237`](../migrations/0237_admin_session_bearer_binding_rest.sql),
  which binds the remaining REST administrator capabilities to the caller's
  API session bearer and makes the administrator SHARE barriers private;
  reconcile exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0238`](../migrations/0238_owner_session_bearer_binding.sql),
  which binds the account owner's REST capabilities and the session hold to
  the caller's API session bearer; reconcile exact grants right after it,
  upgrade every node together, then run role reconciliation once so the
  runtime role logs no bound parameters (or confirm statement logging is off).
- [ ] Before [migration `0239`](../migrations/0239_auth_issuance_grants.sql),
  create the `auth_database_url` secret and mount it as
  `AUTH_DATABASE_URL_FILE`; apply the migration, run role reconciliation right
  after the last migration (it creates the `northstar_auth` role and applies
  the exact grants) and upgrade every node together.
- [ ] Apply [migration `0240`](../migrations/0240_stream_credentials.sql),
  which binds XEP-0133 command sessions to stream credentials from the
  authentication login; reconcile exact grants right after it and upgrade
  every node together.
- [ ] Apply [migration `0241`](../migrations/0241_api_operation_actor_binding.sql),
  which binds the API operation journal's enqueue and cancels to the
  administrator's bearer; reconcile exact grants right after it and upgrade
  every node together.
- [ ] Apply [migration `0242`](../migrations/0242_registration_authority.sql),
  which makes registration consume a `northstar_auth` grant and moves the
  invitation requirement and hourly limit into `registration_policy`;
  reconcile exact grants right after it, upgrade every node together, and
  confirm the started nodes applied the configured registration policy.
- [ ] Apply [migration `0243`](../migrations/0243_muc_actor_stream_binding.sql),
  which binds C2S MUC changes to the actor's stream credential and records
  the hosted XMPP domain from the migrator; reconcile exact grants right
  after it, upgrade every node together, and confirm `deployment_xmpp_domain`
  holds the deployment's domain.
- [ ] Apply [migration `0244`](../migrations/0244_pubsub_pep_actor_stream_binding.sql),
  which binds C2S PEP and PubSub changes to the actor's stream credential and
  drops the 24 old signatures; reconcile exact grants right after it and
  upgrade every node together.
- [ ] Apply [migration `0245`](../migrations/0245_mix_actor_stream_binding.sql),
  which binds C2S MIX changes to the actor's stream credential and drops the
  18 old signatures; reconcile exact grants right after it and upgrade every
  node together.
- [ ] Apply [migration `0246`](../migrations/0246_abuse_report_bearer_binding.sql),
  which binds abuse report and appeal creation to the reporter's REST bearer,
  drops the two old signatures and makes two report row locks private;
  reconcile exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0258`](../migrations/0258_muc_members_only_registration.sql),
  which keeps strangers from registering as members of a members-only room, and
  check the member lists of private rooms.
- [ ] Apply [migration `0259`](../migrations/0259_remote_muc_room_limits.sql),
  which limits the MUC rooms that users of other servers can create; grants do
  not change. Upgrade every node together.
- [ ] Apply [migration `0256`](../migrations/0256_own_password_change.sql),
  which lets an XMPP client change the password of its own account with
  separated database roles; reconcile exact grants right after it. Nodes can
  be upgraded one by one.
- [ ] Apply [migration `0257`](../migrations/0257_abandoned_session_leases.sql),
  which lets clients back in at once after a crash of a single server;
  reconcile exact grants right after it. Nodes can be upgraded one by one.
- [ ] Apply [migration `0260`](../migrations/0260_abuse_actor_states_on_charge.sql),
  which stores an anti-abuse state only when something is charged to it.
  Grants do not change. Nodes can be upgraded one by one.
- [ ] Apply [migration `0261`](../migrations/0261_account_enumeration_and_passkey_authority.sql),
  which closes a denial and an enumeration of Passkey logins and registrations
  and protects stored Passkey keys. Nodes can be upgraded one by one.
- [ ] Apply [migration `0262`](../migrations/0262_pubsub_publisher_shares.sql),
  which gives each publisher a share of the PubSub event outbox and lets node
  owners add only their own subscriptions; reconcile exact grants right after
  it. Nodes can be upgraded one by one.
- [ ] Apply [migration `0263`](../migrations/0263_mix_peer_controls.sql),
  which applies block lists to the senders of MIX messages, removes
  participants with a withdrawn allowance, limits the lists of a channel and
  drops one old signature; reconcile exact grants right after it and upgrade
  every node together.
- [ ] Apply [migration `0264`](../migrations/0264_roster_log_size.sql),
  which limits the size of the roster change log of an account and rewrites that
  table once. Grants do not change. Nodes can be upgraded one by one.
- [ ] Apply [migration `0265`](../migrations/0265_pubsub_outbox_claim_once.sql),
  which stops two nodes of a cluster from sending the same PubSub or PEP
  notification. Grants do not change. Nodes can be upgraded one by one.
- [ ] Apply [migration `0266`](../migrations/0266_stranger_shares.sql),
  which gives strangers a part of the offline queue, charges deliveries to the
  subscriber that caused them and drops one old signature; reconcile exact
  grants right after it and upgrade every node together.
- [ ] Apply [migration `0267`](../migrations/0267_stranger_share_corrections.sql),
  which corrects two functions of `0266`. Grants do not change.
- [ ] Apply [migration `0268`](../migrations/0268_replaced_and_suspended_streams.sql),
  which replaces two functions and adds `northstar_sm_queue_append_resource` and
  `northstar_sm_account_streams` for the runtime role; reconcile exact grants
  right after it. Nodes can be upgraded one by one.
- [ ] Apply [migration `0269`](../migrations/0269_suspended_room_occupants.sql),
  which adds `northstar_cluster_muc_occupancy_adopt_suspended` for the runtime
  role; reconcile exact grants right after it.
- [ ] Apply [migration `0270`](../migrations/0270_account_streams_lookup.sql),
  which replaces the body of `northstar_sm_account_streams`. Grants do not
  change. Nodes can be upgraded one by one.
- [ ] Apply [migration `0255`](../migrations/0255_admin_password_reset.sql),
  which adds the password reset by an administrator; reconcile exact grants
  right after it. Nodes can be upgraded one by one.
- [ ] Apply [migration `0254`](../migrations/0254_sm_roster_version.sql),
  which records the roster version of resumable streams; reconcile exact
  grants right after it. Nodes can be upgraded one by one.
- [ ] Apply [migration `0253`](../migrations/0253_presence_liveness.sql),
  which adds the bounded session lease liveness read; reconcile exact grants
  right after it. Nodes can be upgraded one by one.
- [ ] Apply [migration `0252`](../migrations/0252_muc_private_outbox.sql),
  which adds the bounded MUC private delivery outbox; reconcile exact grants
  right after it. Nodes can be upgraded one by one.
- [ ] Apply [migration `0251`](../migrations/0251_roster_reconcile_heads.sql),
  which adds the bounded roster and subscription reconcile read; reconcile
  exact grants right after it. Nodes can be upgraded one by one.
- [ ] Apply [migration `0250`](../migrations/0250_muc_groupchat_sequence.sql),
  which numbers MUC groupchat per room for refilling lost cluster envelopes;
  reconcile exact grants right after it. Nodes can be upgraded one by one.
- [ ] Apply [migration `0249`](../migrations/0249_federation_peer_credentials_pubsub_mix.sql),
  which makes remote PubSub, PEP and MIX actors present the peer-domain
  credential; grants are unchanged and every node must be upgraded together.
- [ ] Apply [migration `0248`](../migrations/0248_federation_peer_credentials.sql),
  which records the peer-domain credential the authentication login issues
  for each verified S2S or component connection and makes remote MUC actors
  present it; reconcile exact grants right after it, upgrade every node
  together and confirm that each node's auth pool connects (without it
  federated MUC is refused).
- [ ] Apply [migration `0247`](../migrations/0247_hosted_domain_fold.sql),
  which folds spellings of the hosted domain before deciding that an actor is
  remote and refuses remote domains that are not in canonical form; grants
  are unchanged and nodes may be upgraded one at a time. Confirm the database
  encoding is `UTF8` (`SHOW server_encoding`): in any other encoding the
  migration fails to apply.
- [ ] Apply [migration `0207`](../migrations/0207_pep_subscription_fixes.sql),
  which makes a PEP subscription insert take its node's lock; grants are
  unchanged.
- [ ] Apply [migration `0208`](../migrations/0208_abuse_report_capabilities.sql),
  which moves abuse reports, evidence and appeals behind capabilities;
  reconcile exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0206`](../migrations/0206_pep_capabilities.sql),
  which moves PEP nodes, items and subscriptions behind capabilities; reconcile
  exact grants right after it and upgrade every node together.
- [ ] Apply [migration `0205`](../migrations/0205_cluster_muc_occupancy_fixes.sql),
  which makes a cluster MUC join lock its room and revokes outcasts when a
  configuration is applied; grants are unchanged.
- [ ] Apply [migration `0204`](../migrations/0204_cluster_muc_occupancy_capabilities.sql),
  which moves cluster MUC occupancies behind capabilities; reconcile exact
  grants right after it and upgrade every node together.
- [ ] Apply [migration `0203`](../migrations/0203_cluster_muc_outbox_capabilities.sql),
  which moves the cluster MUC operation journal, outbox, delivery items, dead
  letters and their capacity ledgers behind capabilities; reconcile exact
  grants right after it and upgrade every node together.
- [ ] Apply [migration `0202`](../migrations/0202_muc_capabilities.sql),
  which moves the first eight MUC tables behind capabilities; reconcile exact
  grants right after it and upgrade every node together.
- [ ] Apply [migration `0201`](../migrations/0201_message_capability_tightening.sql),
  which drops the actorless offline clear and `SHARE` barrier functions and
  the personal display write functions; reconcile exact grants right after it
  and upgrade every node together.
- [ ] Apply [migration `0200`](../migrations/0200_table_lock_capabilities.sql),
  which adds the six runtime table-lock capabilities; reconcile exact grants
  and upgrade every node together.
- [ ] Apply [migration `0199`](../migrations/0199_sm_suspended_helpers_private.sql),
  which makes the three suspended-session helpers private; reconcile exact
  grants right after it and upgrade every node together.
- [ ] Apply [migration `0198`](../migrations/0198_personal_archive_capabilities.sql),
  which moves personal archive writes and locks behind runtime capabilities;
  reconcile exact grants and upgrade every node together.
- [ ] Apply [migration `0197`](../migrations/0197_offline_message_capabilities.sql),
  which moves offline message writes and locks behind runtime capabilities;
  reconcile exact grants and upgrade every node together.
- [ ] Apply [migration `0196`](../migrations/0196_mix_delivery_recipient_capabilities.sql),
  which moves MIX delivery recipient and BOSH fence writes behind runtime
  capabilities; reconcile exact grants and upgrade every node together.
- [ ] Apply [migration `0195`](../migrations/0195_muc_nick_comparison_keys.sql),
  which adds MUC nickname comparison keys; its index builds block writes to
  the MUC affiliation and occupancy tables while they run, and `migrate` then
  fills the keys of existing rows.
- [ ] Run `cargo run --release --locked -- migrate` using only the migrator
  identity and verify every migration from `0001` through the current
  repository maximum, with `0021` as the sole intentional gap.
- [ ] Start the final runtime identity and prove startup performs only ledger,
  checksum and authority verification.
- [ ] Budget one additional PostgreSQL connection per process for the
  supervised `sm-authority-listener`; verify listener restart makes readiness
  degrade and recovery wakes Pending resume claims for an authoritative
  recheck without periodic polling.
- [ ] Exercise the documented rollback/forward-fix decision; never rewrite a
  migration that has been published or applied.
- [ ] Preserve pre-migration backup, encryption/signature keys and recovery
  evidence until the rollout observation window closes.

## 4. TLS, DNS and network exposure

- [ ] Public certificate SAN covers the XMPP domain and served chain/key pass
  `verify-production-certificate.sh`.
- [ ] Certificate renewal and atomic reload have an owner and alert.
- [ ] A/AAAA plus `_xmpp-client._tcp` and `_xmpp-server._tcp` SRV records are
  correct; Direct TLS/DANE records are published only when actually supported.
- [ ] Public firewall exposes only intended client/federation/HTTPS ports.
- [ ] PostgreSQL, Redis, metrics, readiness, Grafana and component listeners
  remain private or explicitly authenticated.
- [ ] Caddy/proxy preserves the reviewed WebSocket/BOSH HTTPS assertion and
  blocks public `/readyz` and `/metrics`.

## 5. Capacity, storage and recovery

- [ ] MIX delivery and PAM capacity audits match the target database. Prove an
  actual hard-cap rejection is distinct from lock contention and that complete,
  independently committed reconciliation makes released capacity visible
  without a fixed retry count, GC page size or worker interval.
- [ ] Exercise XEP-0115 exact-owner replacement/teardown, cache eviction,
  complete `+notify` projection, hint-queue saturation, failed-effect recovery
  and local/federated fairness. A cache or hint limit may affect latency only;
  federated resource exhaustion must reject presence before routing instead of
  silently accepting incomplete PEP/OMEMO/MIX work.
- [ ] Local upload storage is used only for one process; a cluster uses the
  qualified shared object-store profile.
- [ ] Backups fail closed without signing and age encryption; off-host copies
  include PostgreSQL, required local upload bytes or the S3 provider snapshot,
  key-generation state and restore-floor state.
- [ ] A clean-machine restore drill verifies every object version/size/SHA-256
  and records RPO/RTO.
- [ ] Monitoring covers queue capacity, worker health, database pool, outbox,
  abuse-key authority, TLS expiry/reload, storage cleanup and backup age.

## 6. Repository-local gates

Run the non-adversarial baseline:

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features --locked
cargo test --workspace --all-targets --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
node scripts/check-architecture-boundaries.mjs
node scripts/check-port-methods.mjs
node scripts/check-documentation-consistency.mjs
node scripts/check-outbound-xml-construction.mjs
node scripts/check-parser-fuzz-coverage.mjs
node scripts/check-tracked-sensitive-files.mjs --include-untracked
node scripts/verify-crypto-artifacts.mjs
```

- [ ] Save complete output and record ignored tests separately; ignored is not
  equivalent to passed.
- [ ] Install reviewed `cargo-audit` and `cargo-deny` binaries, then run
  `release-preflight.sh --production` only after supplying the intended
  production paths. This is the Compose production profile and fails if Docker
  or a required certificate, secret, role URL or policy tool is unavailable.
- [ ] A `main` or `codex/release-*` push dry run of
  `.github/workflows/release.yml` built and verified both AMD64 targets and all
  three images without publishing GHCR images or creating a GitHub Release.
  Dry-run workflow artifacts are evidence for that commit only and are not
  public release downloads.

## 7. Authorized manual gates

- [ ] Do not use `scripts/release-runtime-validation.sh` as an unattended
  aggregate. Review, authorize and execute each applicable runtime harness
  separately in a disposable isolated environment, then record its exact target,
  side effects, artifact, configuration and result.
- [ ] Complete the applicable isolated items in
  `MANUAL_SECURITY_VALIDATION.md`; do not run its cybersecurity-sensitive
  commands against production or an unauthorized target.
- [ ] On staging, test at least two independent native clients plus the browser
  client: registration/login, roster, OMEMO single/MUC/multi-device trust,
  Carbons, CSI, SM resume, MAM, upload, reports/appeals and account revocation.
- [ ] Test federation with authorized independent implementations and record
  DNS, certificate, implementation/version and stable stanza IDs.
- [ ] Verify the actual alert receiver, escalation path, backup destination and
  restore operator—not only the local Prometheus rules.
- [ ] Treat experimental Redis clustering as blocked unless every applicable
  `EXT-CLUSTER` condition in `KNOWN_ISSUES.md` is closed for this artifact.

## 8. Rollout and abort criteria

- [ ] Deploy migrations first, then one final release binary or exact
  `name@sha256:digest` image; do not run an old binary against a schema outside
  its documented compatibility window.
- [ ] Keep the service attached to the supervisor and confirm `/healthz`, the
  private `/readyz`, private metrics and critical-worker readiness.
- [ ] Observe authentication failures, queue growth, database saturation,
  outbox retries, storage reconciliation and TLS/federation errors before
  opening registration or broad federation.
- [ ] Abort on migration/checksum/authority drift, missing secret files,
  unexpected public listener, critical worker failure, unbounded backlog,
  unexplained message loss/duplication, or inability to restore the backup.
- [ ] Rollback follows the recorded data-compatible procedure; never bypass a
  fail-closed check merely to make readiness green.

## 9. Tag, draft and publication

- [ ] Treat pushing `v0.3.0` as an external publication action: the tag workflow
  pushes the three GHCR images before it prepares the draft GitHub Release. Do
  not push the tag merely to discover whether the release is ready.
- [ ] Finalize version-specific release notes in `CHANGELOG.md` and
  `docs/changelog/v0.3.md`, remove `Unreleased` markers, and identify `0.3.0` as the
  current package version in `README.md`. Publication status/date belong to the
  GitHub Release, so preparing an immutable tag/draft never requires claiming
  that an unpublished release is already public.
- [ ] Confirm the reviewed release commit is the intended protected-branch
  commit, create the immutable `v0.3.0` tag at that commit, verify
  `v0.3.0^{commit}`, and push only that tag. Never move or reuse a published tag.
- [ ] Wait for the complete tag-triggered `Release preparation` workflow. It
  must finish successfully and create or update a **draft**, not an already
  public GitHub Release.
- [ ] From clean Windows and Linux runners, download the draft's four binary
  assets, `SHA256SUMS`, `RELEASE-EVIDENCE.json`, and `IMAGE_DIGESTS`.
  The workflow verifies every downloaded asset's provenance, exact file set,
  checksums and source identity, then runs the extracted native version check.
  For an independent manual check, run `sha256sum --check SHA256SUMS` over the
  complete set; on Windows independently compare `Get-FileHash -Algorithm
  SHA256` output with each applicable checksum entry.
- [ ] Verify GitHub build provenance for the four binary assets,
  `IMAGE_DIGESTS`, `RELEASE-EVIDENCE.json` and `SHA256SUMS`.
  Provenance is not replaced by downloading a checksum from the
  same Release.
- [ ] Extract both complete archives into empty directories, confirm their
  required runtime/license contents, confirm the extracted executable matches
  the corresponding raw asset, and run `xmpp-server --version` or
  `xmpp-server.exe --version`; each must report `0.3.0`.
- [ ] Pull all three `IMAGE_DIGESTS` references by digest. Verify architecture,
  image digest, SBOM/provenance, source/revision/version/license labels,
  non-root user, health check/entrypoint where applicable, and anonymous pull
  visibility if public access is intended.
- [ ] Render `docker-compose.yml` with `deploy/docker-compose.release.yml` using
  Docker Compose `2.24.4` or newer and all three digest refs. Confirm `migrate`
  and `xmpp` use `northstar`, `backup` and `restore` use `northstar-backup`,
  `database-grants` uses `northstar-database-grants`, and none retains `build:`.
- [ ] Review the draft title/body and generated notes. They must state that
  Linux AMD64 is the production baseline, Windows AMD64 is development/evaluation
  only, raw binaries require the matching runtime assets, and no unverified
  checksum, digest or test result is presented as fact.
- [ ] The complete tag workflow has succeeded, including both fresh-download
  jobs and `Mark verified draft ready for manual publication`. The Release is
  still a draft and its body links the exact successful CI and build run.
- [ ] Publish the draft manually only after every required gate is approved.
  Record the publication URL/date, exact tag commit, workflow run, package
  checksums, image digests, attestations, exceptions and approver.
- [ ] After publication, repeat fresh public download, checksum/provenance and
  intended GHCR pull checks. If any gate fails, keep the draft unpublished; do
  not move the tag or silently replace evidence from the failed run.

## 10. Ship decision

Release only when all required boxes have evidence. Single-node Linux AMD64 is
the supported production baseline. Remaining standard/platform/cryptographic
trust boundaries may be accepted only with the exact wording in
`KNOWN_ISSUES.md`; missing target-environment or external evidence must remain
an explicit release exception signed by the operator.
