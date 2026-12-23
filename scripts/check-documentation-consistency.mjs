import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { workspaceMemberDirectories } from './lib/workspace-members.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const currentDocuments = [
  'README.md',
  'docs/README.zh-TW.md',
  '.github/CONTRIBUTING.md',
  'CHANGELOG.md',
  '.github/SECURITY.md',
  'docs/architecture/overview.md',
  'docs/XEP_MATRIX.md',
  'docs/changelog/v0.2.md',
  'docs/changelog/v0.3.md',
  'docs/README.md',
  'docs/ARCHITECTURE.md',
  'docs/PROGRAM_RESPONSIBILITIES.md',
  'docs/KNOWN_ISSUES.md',
  'docs/BACKUP_SECURITY.md',
  'docs/PRODUCTION_OPERATIONS.md',
  'docs/DATABASE_ROLES.md',
  'docs/DEPLOYMENT_CAPACITY.md',
  'docs/OMEMO_DEVICE_TRANSFER.md',
  'docs/RELEASE_CHECKLIST.md',
  'docs/CLUSTERING.md',
  'docs/LOCAL_VM_FEDERATION_MATRIX.md',
  'docs/LOCAL_VM_CLIENT_MATRIX.md',
  'docs/ABUSE_AND_MODERATION_PRODUCTION_AUDIT.md',
  'docs/DATA_LIFECYCLE.md',
  'docs/WEB_CRYPTO_SUPPLY_CHAIN.md',
  'docs/COMPONENT_PROTOCOL_EVIDENCE.md',
  'docs/SASL2_FAST_BIND2_EVIDENCE.md',
  'docs/LOCALIZATION.md',
  'docs/TRACEABILITY.md',
  'docs/archive/README.md',
  'deploy/monitoring/README.md',
  'deploy/monitoring/ALERTING_RUNBOOK.md',
];
const historicalDocuments = [
  'docs/archive/CHANGELOG.md',
  'docs/archive/KNOWN_ISSUES_RESOLUTION_PLAN_ZH.md',
  'docs/archive/NORTHSTAR_HANDOFF_REFERENCE_ZH.md',
  'docs/archive/V1.1_VALIDATION_REPORT_ZH.md',
  'docs/archive/SEVEN_TASK_IMPLEMENTATION_AND_VALIDATION_REPORT_ZH.md',
];

function read(relativePath) {
  return fs.readFileSync(path.join(root, relativePath), 'utf8');
}

for (const relativePath of [...currentDocuments, ...historicalDocuments]) {
  if (!fs.existsSync(path.join(root, relativePath))) {
    throw new Error(`document traceability target is missing: ${relativePath}`);
  }
}

for (const relativePath of historicalDocuments) {
  const opening = read(relativePath).slice(0, 1_200).toLowerCase();
  if (!(opening.includes('histor') || opening.includes('历史')) || !opening.includes('当前')) {
    throw new Error(`${relativePath} is not clearly marked as a historical snapshot`);
  }
}

const cargoManifest = read('Cargo.toml');
const packageSection = cargoManifest.split(/^\[dependencies\]/m, 1)[0];
const packageVersion = packageSection.match(/^version = "([^"]+)"$/m)?.[1];
if (!packageVersion) throw new Error('Cargo.toml package version is missing');
const releaseSeries = packageVersion.replace(/\.[^.]*$/, '');
const openApiVersion = read('docs/openapi.yaml').match(/^  version: ([^\s]+)$/m)?.[1];
if (openApiVersion !== packageVersion) {
  throw new Error(`OpenAPI version ${openApiVersion ?? 'missing'} does not match Cargo ${packageVersion}`);
}
for (const relativePath of [
  'Dockerfile',
  'deploy/backup.Dockerfile',
  'deploy/database-grants.Dockerfile',
]) {
  if (!read(relativePath).includes(`ARG NORTHSTAR_VERSION=${packageVersion}`)) {
    throw new Error(`${relativePath} OCI version does not match Cargo ${packageVersion}`);
  }
}
for (const [relativePath, marker] of [
  ['.env.example', `NORTHSTAR_VERSION=${packageVersion}`],
  ['docker-compose.yml', `NORTHSTAR_VERSION:-${packageVersion}`],
  [`docs/changelog/v${releaseSeries}.md`, `**Package version:** \`${packageVersion}\``],
  [`docs/releases/${packageVersion}.md`, `Northstar ${packageVersion} `],
]) {
  if (!read(relativePath).includes(marker)) {
    throw new Error(`${relativePath} does not carry release version ${packageVersion}`);
  }
}

const releaseWorkflow = read('.github/workflows/release.yml');
const releaseCompose = read('deploy/docker-compose.release.yml');
const releaseAssetMarkers = [
  `northstar-\${RELEASE_VERSION}-linux-amd64.tar.gz`,
  `northstar-\${RELEASE_VERSION}-linux-amd64`,
  `northstar-\${RELEASE_VERSION}-windows-amd64.zip`,
  `northstar-\${RELEASE_VERSION}-windows-amd64.exe`,
];
for (const marker of releaseAssetMarkers) {
  if (!releaseWorkflow.includes(marker)) {
    throw new Error(`release workflow is missing package marker: ${marker}`);
  }
}
for (const marker of [
  'x86_64-unknown-linux-gnu',
  'x86_64-pc-windows-msvc',
  'matrix.image }}',
  'northstar-backup',
  'northstar-database-grants',
  'SHA256SUMS',
  'IMAGE_DIGESTS',
  '--draft',
]) {
  if (!releaseWorkflow.includes(marker)) {
    throw new Error(`release workflow is missing required behavior: ${marker}`);
  }
}
if (releaseWorkflow.includes('type=raw,value=latest')) {
  throw new Error('draft release preparation must not advance the mutable latest image tag');
}
for (const image of [
  `ghcr.io/takanashi-tetsuya/northstar:${packageVersion}`,
  `ghcr.io/takanashi-tetsuya/northstar-backup:${packageVersion}`,
  `ghcr.io/takanashi-tetsuya/northstar-database-grants:${packageVersion}`,
]) {
  if (!releaseCompose.includes(image) || !read('.env.example').includes(image)) {
    throw new Error(`release Compose and environment example must agree on ${image}`);
  }
}
if (!releaseCompose.includes('build: !reset null')) {
  throw new Error('release Compose override must remove checkout-local image builds');
}
if (!read('.github/SECURITY.md').includes(`\`${packageVersion.split('.').slice(0, 2).join('.')}.x\``)) {
  throw new Error('SECURITY.md does not identify the supported release line');
}
if (read('crates/edges/northstar-s2s/src/dns.rs').includes('User-Agent: Northstar-XMPP/1.1')) {
  throw new Error('XEP-0487 HTTP identity retains a stale hard-coded release version');
}
const pinnedToolchain = read('rust-toolchain.toml').match(/^channel = "([^"]+)"$/m)?.[1];
const minimumRust = packageSection.match(/^rust-version = "([^"]+)"$/m)?.[1];
if (!pinnedToolchain || !minimumRust || !pinnedToolchain.startsWith(`${minimumRust}.`)) {
  throw new Error('release toolchain must be a patch release of Cargo.toml rust-version');
}
if (!read('.github/workflows/ci.yml').includes(`toolchain: ${pinnedToolchain}`)) {
  throw new Error(`CI does not use the pinned Rust ${pinnedToolchain} release toolchain`);
}
const escapedPinnedToolchain = pinnedToolchain.replaceAll('.', '\\.');
const applicationDockerfile = read('Dockerfile');
if (
  !new RegExp(
    `^FROM rust:${escapedPinnedToolchain}-bookworm@sha256:[0-9a-f]{64} AS builder$`,
    'm',
  ).test(applicationDockerfile)
) {
  throw new Error(`Docker builder tag does not identify pinned Rust ${pinnedToolchain}`);
}
if (
  !applicationDockerfile.includes(
    `RUN rustc --version | grep -E '^rustc ${escapedPinnedToolchain} '`,
  )
) {
  throw new Error(`Docker build does not verify pinned Rust ${pinnedToolchain}`);
}

const staleStatements = new Map([
  [
    'README.md',
    [
      'Explicit XEP-0334 `no-store` is therefore declined for this reliability-required direct-message path',
    ],
  ],
  [
    'docs/KNOWN_ISSUES.md',
    [
      'Reliability-required direct messages carrying `no-store` are declined rather than silently persisted',
      'Generic PubSub is local to a Northstar deployment and is not federated by this cluster layer',
    ],
  ],
  [
    'docs/BACKUP_SECURITY.md',
    [
      'keeps one already-open target session',
      'Once only the restore session remains',
    ],
  ],
]);
for (const [relativePath, statements] of staleStatements) {
  const source = read(relativePath);
  for (const statement of statements) {
    if (source.includes(statement)) {
      throw new Error(`${relativePath} retains a superseded statement: ${statement}`);
    }
  }
}

const backupSecurity = read('docs/BACKUP_SECURITY.md');
const normalizedBackupSecurity = backupSecurity.replace(/\s+/g, ' ');
for (const marker of [
  'exactly four',
  'three recorded target PIDs',
  'transaction-level advisory lock',
  '`pg_current_xact_id()`',
  '`pg_xact_status()`',
  '`xid8`',
  'Destructive SQL is not',
  'synchronous',
  '`committed` or',
  '`aborted`',
  '`in progress`',
  '`NULL`',
]) {
  if (!normalizedBackupSecurity.includes(marker)) {
    throw new Error(`BACKUP_SECURITY.md is missing the current restore boundary: ${marker}`);
  }
}

const detailedResponsibilityModel = read('docs/PROGRAM_RESPONSIBILITIES.md');
for (const section of [
  '## Responsibility dimensions',
  '### Binary mode matrix',
  '## Runtime process topology and failure ownership',
  '### Asynchronous ownership tree',
  '## Application-service capability registry',
  '## State classes and single sources of truth',
  '## Failure ownership matrix',
  '### PostgreSQL connection and pool responsibilities',
  '## Private process-capability inventory',
  '## Secret and key authority ledger',
  '## Configuration authority classes',
  '## Observability and audit responsibilities',
  '## Verification responsibility matrix',
]) {
  if (!detailedResponsibilityModel.includes(section)) {
    throw new Error(`program responsibility model is missing required section: ${section}`);
  }
}
for (const implementedBoundary of [
  'optional application bootstrap-admin password',
  'does **not** globally erase the',
  'file publication and audit insertion are not one atomic boundary',
  'does not attest the PostgreSQL role name/capability manifest',
  'Redis mTLS client private key',
  'process-local random secret in every environment',
  'Axum\'s graceful-server',
]) {
  if (!detailedResponsibilityModel.includes(implementedBoundary)) {
    throw new Error(
      `program responsibility model hides or loses an implemented boundary: ${implementedBoundary}`,
    );
  }
}
for (const obsoleteRestoreClaim of [
  'northstar.restore_commit',
  'marker must be cleared',
  'database-level outcome marker',
]) {
  for (const relativePath of [
    'docs/BACKUP_SECURITY.md',
    'docs/PRODUCTION_OPERATIONS.md',
    'docs/PROGRAM_RESPONSIBILITIES.md',
    'docs/ARCHITECTURE.md',
    'docs/KNOWN_ISSUES.md',
  ]) {
    if (read(relativePath).includes(obsoleteRestoreClaim)) {
      throw new Error(`${relativePath} retains obsolete restore claim: ${obsoleteRestoreClaim}`);
    }
  }
}

const knownIssues = read('docs/KNOWN_ISSUES.md');
for (const phrase of [
  '`no-store`',
  'volatile',
  'PostgreSQL',
  'Cross-domain PubSub',
  '1,000-session',
  'key ID',
]) {
  if (!knownIssues.includes(phrase)) {
    throw new Error(`KNOWN_ISSUES.md is missing the current boundary phrase: ${phrase}`);
  }
}
const normalizedKnownIssues = knownIssues.replace(/\s+/g, ' ');
for (const restoreMarker of [
  '註冊並核驗四個後端 PID',
  '目標庫只允許後三個已登記 PID',
]) {
  if (!normalizedKnownIssues.includes(restoreMarker)) {
    throw new Error(`KNOWN_ISSUES.md is missing the current four-session restore boundary: ${restoreMarker}`);
  }
}
for (const staleRestoreClaim of [
  '控制、主替换与补偿使用三个独立',
  'independently supervised process',
]) {
  if (normalizedKnownIssues.includes(staleRestoreClaim)) {
    throw new Error(`KNOWN_ISSUES.md retains a stale restore responsibility claim: ${staleRestoreClaim}`);
  }
}

const currentIssueIds = new Set();
for (const line of knownIssues.split(/\r?\n/)) {
  const match = line.match(/^\|\s*([A-Z][A-Z0-9-]+)\s*\|/);
  if (!match || match[1] === 'ID') continue;
  if (currentIssueIds.has(match[1])) {
    throw new Error(`duplicate current known-issue ID: ${match[1]}`);
  }
  currentIssueIds.add(match[1]);
}
if (currentIssueIds.size < 25) {
  throw new Error(`unexpectedly small current known-issue index: ${currentIssueIds.size} rows`);
}

const migrationFiles = fs
  .readdirSync(path.join(root, 'migrations'))
  .filter((name) => name.endsWith('.sql'))
  .sort();
const migrationVersions = new Set();
for (const name of migrationFiles) {
  const match = name.match(/^(\d{4})_[a-z0-9_]+\.sql$/);
  if (!match) throw new Error(`non-canonical migration filename: ${name}`);
  if (migrationVersions.has(match[1])) {
    throw new Error(`duplicate migration version in documentation gate: ${match[1]}`);
  }
  migrationVersions.add(match[1]);
}
const currentMigration = [...migrationVersions].sort().at(-1);
if (!currentMigration) throw new Error('documentation gate found no migrations');
const currentMigrationFile = migrationFiles.at(-1);
// A bare number can name an unrelated XEP. Require the actual current SQL
// migration link in each operational document instead of accepting that match.
const currentMigrationLink = `(../migrations/${currentMigrationFile})`;
for (const relativePath of [
  'docs/PRODUCTION_OPERATIONS.md',
  'docs/DATABASE_ROLES.md',
  'docs/RELEASE_CHECKLIST.md',
  'docs/TRACEABILITY.md',
]) {
  if (!read(relativePath).includes(currentMigrationLink)) {
    throw new Error(`${relativePath} does not link current migration ${currentMigrationFile}`);
  }
}
// The migration count and range change with every migration, so the docs do
// not restate them. KNOWN_ISSUES.md links migrations/ and names the
// intentional gaps derived from it; a hand-written count or range fails.
const firstMigration = [...migrationVersions].sort()[0];
const migrationGaps = [];
for (let version = Number(firstMigration); version < Number(currentMigration); version += 1) {
  const padded = String(version).padStart(4, '0');
  if (!migrationVersions.has(padded)) migrationGaps.push(`\`${padded}\``);
}
const migrationChainStatement =
  '遷移鏈見[`migrations/`](../migrations/)' +
  (migrationGaps.length > 0 ? `，保留刻意缺號${migrationGaps.join('、')}` : '');
if (!knownIssues.replace(/\s+/g, '').includes(migrationChainStatement)) {
  throw new Error(`KNOWN_ISSUES.md does not state the migration chain as ${migrationChainStatement}`);
}
for (const [relativePath, pattern] of [
  ['docs/KNOWN_ISSUES.md', /遷移鏈為|共\s*\d+\s*項/],
  ['docs/RELEASE_CHECKLIST.md', /\ball\s+\d+\s+migrations\b|repository\s+maximum\s+`\d{4}`/],
]) {
  if (pattern.test(read(relativePath))) {
    throw new Error(`${relativePath} hand-writes the migration count or range; derive it from migrations/`);
  }
}

// docs/README.md maps each kind of project state to its one authoritative
// document; the handoff links that map instead of restating the states.
const statusMap = read('docs/README.md').split('\n## Status map\n')[1]?.split('\n## ', 1)[0];
if (!statusMap) throw new Error('docs/README.md is missing its status map');
for (const authority of [
  '(KNOWN_ISSUES.md)',
  '(XEP_MATRIX.md)',
  '(TRACEABILITY.md)',
  '(../migrations/)',
  '(https://github.com/takanashi-tetsuya/northstar/releases)',
  '(architecture/engineering-structure.zh-TW.md)',
  '(MODULARIZATION_EXECUTION_PLAN.md)',
  '(architecture/experimental-rebuild-plan.zh-TW.md)',
  '(HANDOFF.md)',
]) {
  if (!statusMap.includes(authority)) {
    throw new Error(`docs/README.md status map does not link ${authority}`);
  }
}
if (!read('docs/HANDOFF.md').includes('(README.md#status-map)')) {
  throw new Error('docs/HANDOFF.md does not link the status map in docs/README.md');
}

const architecture = read('docs/ARCHITECTURE.md').replace(/\s+/g, ' ');
const architectureBudget =
  '`ServerNode=0` public fields and, across the production protocol tree (excluding `#[cfg(test)]` code), ' +
  '`0 db authority references / 0 db domain-model references / 0 state.pool / 0 sqlx:: / 0 PgPool`';
if (!architecture.includes(architectureBudget)) {
  throw new Error('docs/ARCHITECTURE.md does not state the current 0/0/0/0/0/0 architecture budget');
}
if (!knownIssues.replace(/\s+/g, ' ').includes('`ServerNode=0 public fields`')) {
  throw new Error('KNOWN_ISSUES.md does not state the current ServerNode public-field count');
}
const responsibilityModel = read('docs/PROGRAM_RESPONSIBILITIES.md');
for (const marker of [
  '## Executable programs and deployment identities',
  '## Runtime layers',
  '### `ServerNode` capability boundary',
  '## Source ownership map',
  '## End-to-end authority hand-offs',
  '## Process and operation lifecycles',
  '## Domain responsibility matrix',
  '## Database identities',
  '## Restore child-session responsibilities',
  '## Placement rules for new work',
  '## Residual coupling and reduction order',
  'All fields are private',
  'Session cleanup, some workers and transport entry points',
  '`challenge_issue_service()`',
  '`tls_context()`',
  '`federation_outbox()`',
]) {
  if (!responsibilityModel.includes(marker)) {
    throw new Error(`PROGRAM_RESPONSIBILITIES.md is missing reviewed boundary: ${marker}`);
  }
}

const matrix = read('docs/XEP_MATRIX.md');
const allowedStatuses = new Set(['Core', 'Partial', 'Pass-through', 'Experimental']);
const seenStandards = new Set();
let matrixRows = 0;
for (const line of matrix.split(/\r?\n/)) {
  if (!/^\|\s*(?:RFC|XEP-)/.test(line)) continue;
  const cells = line
    .split('|')
    .slice(1, -1)
    .map((cell) => cell.trim());
  if (cells.length !== 3) throw new Error(`malformed XEP matrix row: ${line}`);
  const [standard, status, scope] = cells;
  if (seenStandards.has(standard)) throw new Error(`duplicate XEP matrix row: ${standard}`);
  if (!allowedStatuses.has(status)) throw new Error(`unknown XEP matrix status for ${standard}: ${status}`);
  if (scope.length < 40) throw new Error(`XEP matrix scope is too vague for ${standard}`);
  seenStandards.add(standard);
  matrixRows += 1;
}
if (matrixRows < 25) throw new Error(`unexpectedly small XEP matrix: ${matrixRows} rows`);

const traceability = read('docs/TRACEABILITY.md');
const allowedEvidenceStates = new Set([
  'Confirmed',
  'Planned',
  'Implemented',
  'Verified-local',
  'Verified-external',
  'Accepted-boundary',
  'Historical',
]);
const tracedIssues = new Map();
for (const line of traceability.split(/\r?\n/)) {
  const match = line.match(/^\|\s*([A-Z][A-Z0-9-]+)\s*\|\s*([A-Za-z-]+)\s*\|/);
  if (!match || match[1] === 'Issue') continue;
  const [, issueId, state] = match;
  if (tracedIssues.has(issueId)) throw new Error(`duplicate traceability issue: ${issueId}`);
  if (!allowedEvidenceStates.has(state)) {
    throw new Error(`invalid traceability state for ${issueId}: ${state}`);
  }
  if (['Implemented', 'Verified-local', 'Verified-external'].includes(state)) {
    if (!['../src/', '../crates/', '../scripts/'].some((prefix) => line.includes(prefix))) {
      throw new Error(`implemented issue lacks code/test evidence: ${issueId}`);
    }
  }
  tracedIssues.set(issueId, state);
}
const tracedCoreStandards = new Set();
let inCoreEvidence = false;
for (const line of traceability.split(/\r?\n/)) {
  if (line === '## Core protocol evidence') {
    inCoreEvidence = true;
    continue;
  }
  if (inCoreEvidence && line.startsWith('## ')) break;
  if (!inCoreEvidence) continue;
  const match = line.match(/^\|\s*((?:RFC\s+\d+)|(?:XEP-\d+))\s*\|\s*(.+)\s*\|$/);
  if (!match || match[1] === 'Standard') continue;
  if (tracedCoreStandards.has(match[1])) {
    throw new Error(`duplicate Core protocol evidence row: ${match[1]}`);
  }
  if (!match[2].includes('../scripts/')) {
    throw new Error(`Core protocol evidence lacks a repository harness: ${match[1]}`);
  }
  tracedCoreStandards.add(match[1]);
}
for (const line of matrix.split(/\r?\n/)) {
  if (!/^\|\s*(?:RFC|XEP-)/.test(line)) continue;
  const cells = line.split('|').slice(1, -1).map((cell) => cell.trim());
  if (cells[1] === 'Core' && !tracedCoreStandards.has(cells[0])) {
    throw new Error(`Core protocol lacks traceability evidence: ${cells[0]}`);
  }
}
for (const standard of tracedCoreStandards) {
  const matrixLine = matrix
    .split(/\r?\n/)
    .find((line) => line.startsWith(`| ${standard} |`));
  if (!matrixLine || !matrixLine.includes('| Core |')) {
    throw new Error(`traceability lists a standard that is not currently Core: ${standard}`);
  }
}

function markdownFilesUnder(relativeDirectory) {
  const absoluteDirectory = path.join(root, relativeDirectory);
  const results = [];
  for (const entry of fs.readdirSync(absoluteDirectory, { withFileTypes: true })) {
    const relativePath = path.join(relativeDirectory, entry.name);
    if (entry.isDirectory()) results.push(...markdownFilesUnder(relativePath));
    else if (entry.isFile() && entry.name.endsWith('.md')) results.push(relativePath);
  }
  return results;
}

const markdownDocuments = [
  'README.md',
  '.github/CONTRIBUTING.md',
  'CHANGELOG.md',
  '.github/SECURITY.md',
  ...markdownFilesUnder('docs'),
  'deploy/monitoring/README.md',
  'deploy/monitoring/ALERTING_RUNBOOK.md',
];
for (const relativePath of markdownDocuments) {
  const source = read(relativePath);
  for (const match of source.matchAll(/\[[^\]]*\]\(([^)]+)\)/g)) {
    let target = match[1].trim().replace(/^<|>$/g, '');
    if (/^(?:https?:|mailto:|#)/i.test(target)) continue;
    target = target.split('#', 1)[0];
    if (target.length === 0) continue;
    const resolved = path.resolve(root, path.dirname(relativePath), decodeURIComponent(target));
    if (!fs.existsSync(resolved)) {
      throw new Error(`${relativePath} contains a broken local link: ${match[1]}`);
    }
  }
}

// S4 moved these root modules into layer directories (see section 5.2 of
// docs/architecture/engineering-structure.zh-TW.md, which records the moves).
// Current documents name the new paths; dated records under evidence/, archive/,
// handoff/, changelog/ and releases/ keep the paths of their time, and links
// pinned to a commit keep that commit's paths.
const retiredRootModules = [
  'abuse', 'account_recovery', 'capacity_maintenance', 'cluster_security', 'components',
  'config', 'connection_actors', 'crl', 'error', 'identity_audit', 'logging',
  'mam_pubsub_parsing', 'metrics', 'ocsp', 'operation_runtime', 'outbound', 'password_work',
  'pie', 'retention', 'subscription_cleanup', 'subservers', 'test_activation', 'tls',
  'transport_parsing', 'upload_worker', 'workers',
];
const retiredRootPath = new RegExp(
  `(?<![\\w/.-])src/(?:${retiredRootModules.join('|')})(?:\\.rs\\b|/)`,
);
const crateMigrationNotes = workspaceMemberDirectories(root)
  .map((directory) => `${directory}/MIGRATION.md`)
  .filter((relativePath) => fs.existsSync(path.join(root, relativePath)));
let currentPathDocuments = 0;
for (const relativePath of [...markdownDocuments, ...crateMigrationNotes]) {
  if (/^docs\/(?:evidence|archive|handoff|changelog|releases)\//.test(relativePath)) continue;
  if (['CHANGELOG.md', 'docs/architecture/engineering-structure.zh-TW.md'].includes(relativePath)) {
    continue;
  }
  const source = read(relativePath)
    .replace(/https?:\/\/\S+/g, '')
    .replace(/(?:\.\.\/)+src\//g, 'src/');
  const retired = source.match(retiredRootPath);
  if (retired) {
    throw new Error(`${relativePath} names ${retired[0]}, a root module path retired by S4`);
  }
  currentPathDocuments += 1;
}

console.log(
  `Documentation consistency checks passed: ${matrixRows} protocol rows and ` +
    `${markdownDocuments.length} Markdown documents checked; ` +
    `${currentIssueIds.size} current known issues validated, ${tracedIssues.size} trace rows and ` +
    `${tracedCoreStandards.size} Core profiles traced; current migration ${currentMigration}; ` +
    `${currentPathDocuments} current documents free of retired root paths`,
);
