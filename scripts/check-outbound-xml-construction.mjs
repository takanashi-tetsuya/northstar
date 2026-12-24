import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { productionModuleFiles, roleSplitFiles } from './lib/source-module.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// This is a monotonic per-module baseline. Keys are module entry files
// and budgets apply to the whole production module. Every tracked
// outbound producer has moved behind XmlElement/validated-fragment
// boundaries and therefore has a zero raw-literal budget. Static parser
// literals still require the exact allowlist below.
const BASELINE = new Map([
  ['crates/contexts/message/northstar-message-core/src/validation.rs', 0],
  ['crates/edges/northstar-stream/src/protocol.rs', 0],
  ['crates/edges/northstar-stream/src/protocol/caps.rs', 0],
  ['crates/edges/northstar-stream/src/protocol/csi.rs', 0],
  ['crates/contexts/operations/northstar-operations-xmpp/src/commands.rs', 0],
  ['crates/edges/northstar-stream/src/protocol/discovery.rs', 0],
  ['crates/contexts/message/northstar-message-xmpp/src/protocol_session.rs', 0],
  ['crates/contexts/message/northstar-message-xmpp/src/extdisco.rs', 0],
  ['crates/contexts/message/northstar-message-core/src/jingle.rs', 0],
  ['crates/contexts/archive/northstar-archive-xmpp/src/lib.rs', 0],
  ['crates/contexts/room/northstar-room-application/src/mix_muc.rs', 0],
  ['crates/contexts/message/northstar-message-xmpp/src/retractions.rs', 0],
  ['crates/edges/northstar-stream/src/protocol/sasl2.rs', 0],
  ['crates/contexts/upload/northstar-upload-xmpp/src/lib.rs', 0],
  ['crates/contexts/message/northstar-message-xmpp/src/messaging.rs', 0],
  ['crates/contexts/room/northstar-muc-xmpp/src/protocol_session.rs', 0],
  ['crates/contexts/room/northstar-muc-xmpp/src/muc.rs', 0],
  ['crates/contexts/room/northstar-mix-xmpp/src/lib.rs', 0],
  ['crates/contexts/pubsub/northstar-pubsub-xmpp/src/lib.rs', 0],
  ['crates/contexts/roster/northstar-roster-xmpp/src/lib.rs', 0],
  ['crates/contexts/room/northstar-muc-xmpp/src/federated_muc.rs', 0],
  ['crates/edges/northstar-stream/src/protocol/misc.rs', 0],
  ['crates/edges/northstar-stream/src/protocol/sm.rs', 0],
  ['crates/contexts/room/northstar-room-application/src/mix_service.rs', 0],
  ['crates/contexts/room/northstar-room-postgres/src/mix.rs', 0],
  ['crates/edges/northstar-s2s/src/components.rs', 0],
  ['crates/edges/northstar-cluster/src/lib.rs', 0],
  ['crates/contexts/message/northstar-message-xmpp/src/federated_message.rs', 0],
  ['crates/edges/northstar-s2s/src/inbound.rs', 0],
  ['crates/edges/northstar-s2s/src/outbound.rs', 0],
  ['crates/edges/northstar-s2s/src/sm.rs', 0],
  ['crates/edges/northstar-stream/src/protocol/ibr.rs', 0],
  ['crates/edges/northstar-stream/src/wire/ibr.rs', 0],
  ['crates/edges/northstar-stream/src/wire/sasl2.rs', 0],
]);

// This entry's directory holds independently owned modules, so it checks
// the file and its role-split children listed in catalog/source-role-splits.json.
// Its other modules (protocol/dispatch.rs, protocol/iq_routes.rs, …) fall under
// the repository-wide production scope below with a zero budget.
const FILE_SCOPED_ENTRIES = new Set(['crates/edges/northstar-stream/src/protocol.rs']);

// Child modules excluded from an entry's budget. Empty since the scanner
// masks test-support fixtures: mix_service's foreground.rs and outbox.rs had
// findings only inside such fixtures.
const EXCLUDED_CHILD_MODULES = new Map([]);

// Repository-wide production scope (ARCH-XML, roadmap 5.9). Every production
// Rust file under src/ and crates/**/src/ that no BASELINE entry covers must
// have zero findings unless it is listed here with a per-file maximum and the
// reason its remaining constructions are acceptable. A new file, or a file
// that is not listed, therefore has a zero budget: new generation points are
// gated by default. Budgets are monotonic; lower one when a file improves.
// The inventory behind each reason is in
// docs/architecture/engineering-structure.zh-TW.md section 5.79.
const OUTSIDE_BASELINE = new Map([
  ['crates/contexts/auth/northstar-auth-core/src/api_session.rs', [1, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/contexts/auth/northstar-auth-core/src/entropy/issuance.rs', [2, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/contexts/auth/northstar-auth-core/src/entropy/lifecycle.rs', [1, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/contexts/federation/northstar-federation-core/src/dialback.rs', [3, 'parser-only: restores the stream prefix binding of a received features frame so it can be parsed; never emitted']],
  ['crates/contexts/federation/northstar-federation-core/src/wire.rs', [5, 'parser-only stream completion and prefix repair of received frames, plus a reviewed root-namespace rewrite whose target is a server namespace constant']],
  ['crates/contexts/pubsub/northstar-pubsub-postgres/src/pubsub/disco.rs', [1, 'SQL comparison operator inside a dynamically ordered query; no XML']],
  ['crates/contexts/upload/northstar-upload-storage/src/lib.rs', [1, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/contexts/workflows/northstar-data-tools/src/pie.rs', [3, 'kept special-purpose serializer node_to_xml for imported PIE elements; invariants and hostile-input tests in pie/serializer_tests.rs']],
  ['crates/contexts/workflows/northstar-workflows/src/identity_migration/profile_identity.rs', [1, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/edges/northstar-http/src/system.rs', [1, 'static API documentation HTML page; no runtime input']],
  ['crates/kernel/northstar-xep-0045/src/xml.rs', [2, 'kept crate-private builder; escape and QName invariants pinned by xml_hostile_tests.rs']],
  ['crates/kernel/northstar-xep-0059/src/error.rs', [4, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0059/src/xml.rs', [2, 'kept crate-private builder; escape and QName invariants pinned by xml_hostile_tests.rs']],
  ['crates/kernel/northstar-xep-0060/src/parser.rs', [4, 'kept serializer serialize_pubsub_item (validated QNames, namespace tracking, crate escapes) and a parser-only wrapper']],
  ['crates/kernel/northstar-xep-0060/src/xml.rs', [3, 'kept crate-private builder; escape and QName invariants pinned by xml_hostile_tests.rs']],
  ['crates/kernel/northstar-xep-0085/src/lib.rs', [5, 'static chat-state constants; no runtime input']],
  ['crates/kernel/northstar-xep-0092/src/lib.rs', [7, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0115/src/canonical.rs', [4, 'XEP-0115 verification string, which uses < as a field separator; not XML']],
  ['crates/kernel/northstar-xep-0115/src/wire.rs', [2, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0184/src/lib.rs', [1, 'static receipt request constant; no runtime input']],
  ['crates/kernel/northstar-xep-0198/src/wire.rs', [1, 'static <r/> constant; no runtime input']],
  ['crates/kernel/northstar-xep-0199/src/lib.rs', [2, 'static ping constant and diagnostic text']],
  ['crates/kernel/northstar-xep-0202/src/lib.rs', [7, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0215/src/model.rs', [1, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0308/src/lib.rs', [1, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0313/src/builder.rs', [3, 'static extended-form constant and the reviewed stanza-id rewrite reassert_archive_stanza_id (regression-tested)']],
  ['crates/kernel/northstar-xep-0313/src/parser.rs', [4, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0313/src/xml.rs', [3, 'kept crate-private builder; escape and QName invariants pinned by xml_hostile_tests.rs']],
  ['crates/kernel/northstar-xep-0333/src/lib.rs', [1, 'static markable constant; no runtime input']],
  ['crates/kernel/northstar-xep-0352/src/wire.rs', [3, 'static CSI constants; no runtime input']],
  ['crates/kernel/northstar-xep-0357/src/subscription.rs', [3, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0357/src/summary.rs', [2, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0357/src/wire.rs', [5, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0357/src/xml.rs', [3, 'kept crate-private builder; escape and QName invariants pinned by xml_hostile_tests.rs']],
  ['crates/kernel/northstar-xep-0380/src/lib.rs', [1, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0444/src/lib.rs', [1, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-0461/src/lib.rs', [1, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xep-core/src/lib.rs', [1, 'diagnostic text only (error, Debug or redaction strings); emits no XML']],
  ['crates/kernel/northstar-xml-builder/src/lib.rs', [4, 'the structured boundary itself (XmlElement, ValidatedXmlFragment); hostile-input tests in hostile_input_tests.rs']],
  ['crates/kernel/northstar-xml-builder/src/rewrite.rs', [1, 'structured boundary: reviewed attribute and child rewrites of parsed stanzas']],
  ['crates/kernel/northstar-xml-builder/src/stream.rs', [1, 'structured boundary: the XML declaration constant']],
  ['crates/kernel/northstar-xml-framing/src/lib.rs', [3, 'stream parser and framer, plus diagnostic text']],
]);

// Static protocol constants may be exempted only by an exact file, line and
// literal match plus a reason. Exemptions must be parser input, never outbound
// stanzas; the line-bound match deliberately fails closed if moved.
const STATIC_LITERAL_ALLOWLIST = [
  {
    file: 'crates/edges/northstar-stream/src/protocol/sasl2.rs',
    line: 23,
    literal: '</stream:stream>',
    reason: 'parser-only synthetic close used to validate a stream opening element',
  },
];

// Reviewed text rewrites inside baseline modules: exact file and literal.
// Each normalizes or edits already parsed input and is not an outbound
// producer of new markup. An entry whose literal no longer occurs in its
// file's production code is stale and fails the gate, so exemptions cannot
// outlive the code they were reviewed for. The PubSub namespace removals in
// northstar-pubsub-xmpp (events.rs, pubsub.rs) left this list when they moved
// to parsed start-tag ranges (xml-builder remove_default_namespace_declarations).
const REVIEWED_TEXT_REWRITES = [
  {
    file: 'crates/contexts/federation/northstar-federation-core/src/dialback.rs',
    literal: "<db:{name} xmlns:db='{DIALBACK_NS}'",
    reason: 'parser-only: binds the dialback prefix of a received element so it can be parsed',
  },
  {
    file: 'crates/edges/northstar-s2s/src/outbound/transport.rs',
    literal: '<{FEATURES_QNAME}',
    reason: 'parser-only: matches the received stream features opening',
  },
  {
    file: 'crates/edges/northstar-s2s/src/outbound/transport.rs',
    literal: "{opening_prefix} xmlns:stream='{}'",
    reason: 'parser-only: binds the stream prefix of a received features frame so it can be parsed',
  },
];

const XML_TAG = /<(?:[!?/])?[A-Za-z_][A-Za-z0-9_.:-]*(?:\s|\/?>)/;
// Markup whose name or namespace is interpolated (`<{name}`, `</{name}>`,
// ` xmlns='{ns}'`) and bare tag punctuation used to assemble a tag piecewise.
const INTERPOLATED_XML = /<\/?\{|\sxmlns(?::[A-Za-z_][A-Za-z0-9_.-]*)?=['"]\{/;
const TAG_PUNCTUATION = /^<\/?$/;
const CHAR_TAG_OPEN = /\.push\(\s*'<'\s*\)/g;

function productionSource(source) {
  // Test modules use descriptive names (`legacy_tests`, `security_tests`, …)
  // as well as `tests`; none of their fixture XML is an outbound production
  // construction site. Mask each complete module rather than truncating at
  // the first one: Rust permits production items after a test module and the
  // old truncation hid exactly such an outbound vCard presence constructor.
  const ranges = [];
  // Items gated on `test` or on the `test-support` feature: no normal
  // dependency enables that feature (checked by test-outbound-xml-construction).
  const testModule =
    /^[ \t]*#\[cfg\((?:test|any\(test,\s*feature\s*=\s*"test-support"\)|feature\s*=\s*"test-support")\)\]\s*\r?\n(?:[ \t]*#\[[^\n]*\]\s*\r?\n)*[ \t]*(?:pub(?:\([a-z]+\))?\s+)?(?:mod\s+[A-Za-z_][A-Za-z0-9_]*|(?:async\s+)?fn\s+[^{;]*|impl\b[^{;]*|trait\s+[^{;]*)\s*\{/gm;
  for (let match; (match = testModule.exec(source)) !== null; ) {
    const open = match.index + match[0].lastIndexOf('{');
    const close = matchingRustBrace(source, open);
    if (close < 0) {
      throw new Error(`unterminated cfg(test) module at line ${lineAt(source, match.index)}`);
    }
    ranges.push([match.index, close + 1]);
    testModule.lastIndex = close + 1;
  }
  let masked = '';
  let cursor = 0;
  for (const [start, end] of ranges) {
    masked += source.slice(cursor, start);
    masked += source.slice(start, end).replace(/[^\r\n]/g, ' ');
    cursor = end;
  }
  return masked + source.slice(cursor);
}

function matchingRustBrace(source, opening) {
  let depth = 1;
  let index = opening + 1;
  while (index < source.length) {
    if (source.startsWith('//', index)) {
      const newline = source.indexOf('\n', index + 2);
      index = newline < 0 ? source.length : newline + 1;
      continue;
    }
    if (source.startsWith('/*', index)) {
      let commentDepth = 1;
      index += 2;
      while (index < source.length && commentDepth > 0) {
        if (source.startsWith('/*', index)) {
          commentDepth += 1;
          index += 2;
        } else if (source.startsWith('*/', index)) {
          commentDepth -= 1;
          index += 2;
        } else {
          index += 1;
        }
      }
      continue;
    }

    const rawPrefix = /^(?:br|rb|r)(#+)?"/.exec(source.slice(index));
    if (rawPrefix) {
      const hashes = rawPrefix[1] ?? '';
      const terminator = `"${hashes}`;
      const end = source.indexOf(terminator, index + rawPrefix[0].length);
      if (end < 0) return -1;
      index = end + terminator.length;
      continue;
    }

    const quoteOffset = source[index] === '"' ? 0 : source.startsWith('b"', index) ? 1 : -1;
    if (quoteOffset >= 0) {
      index += quoteOffset + 1;
      let escaped = false;
      while (index < source.length) {
        const character = source[index++];
        if (escaped) escaped = false;
        else if (character === '\\') escaped = true;
        else if (character === '"') break;
      }
      continue;
    }

    // Skip a real char/byte-char literal, but leave lifetimes such as `'a`
    // in ordinary code. This mirrors the literal scanner below.
    const charContentStart =
      source[index] === "'" ? index + 1 : source.startsWith("b'", index) ? index + 2 : -1;
    if (charContentStart >= 0 && charContentStart < source.length) {
      let cursor = charContentStart;
      if (source[cursor] === '\\') {
        cursor += 2;
        if (source[cursor - 1] === 'u' && source[cursor] === '{') {
          const brace = source.indexOf('}', cursor + 1);
          cursor = brace < 0 ? source.length : brace + 1;
        }
      } else {
        const scalar = source.codePointAt(cursor);
        cursor += scalar !== undefined && scalar > 0xffff ? 2 : 1;
      }
      if (source[cursor] === "'") {
        index = cursor + 1;
        continue;
      }
    }

    if (source[index] === '{') depth += 1;
    else if (source[index] === '}' && --depth === 0) return index;
    index += 1;
  }
  return -1;
}

function lineAt(source, offset) {
  return source.slice(0, offset).split(/\r?\n/).length;
}

// Extract normal, byte and raw Rust string literals without depending on a
// formatter-specific layout. Comments are skipped so examples cannot consume
// the budget. The gate intentionally errs on the side of reporting any XML-
// shaped literal in production code: callers should use XmlElement even for a
// currently-static stanza so future dynamic values cannot reopen interpolation.
function rustStringLiterals(source) {
  const literals = [];
  let index = 0;
  let blockCommentDepth = 0;
  while (index < source.length) {
    if (blockCommentDepth > 0) {
      if (source.startsWith('/*', index)) {
        blockCommentDepth += 1;
        index += 2;
      } else if (source.startsWith('*/', index)) {
        blockCommentDepth -= 1;
        index += 2;
      } else {
        index += 1;
      }
      continue;
    }
    if (source.startsWith('//', index)) {
      const newline = source.indexOf('\n', index + 2);
      index = newline < 0 ? source.length : newline + 1;
      continue;
    }
    if (source.startsWith('/*', index)) {
      blockCommentDepth = 1;
      index += 2;
      continue;
    }

    // Skip Rust character literals before looking for a raw-string `r"`
    // prefix. Without this, the double quote in the perfectly ordinary char
    // literal `'"'` is mistaken for a string opening and desynchronizes the
    // scanner until a later `r"` byte sequence. Lifetimes such as `'a` do not
    // have the required closing quote after one scalar/escape and therefore
    // fall through unchanged.
    const charContentStart =
      source[index] === "'" ? index + 1 : source.startsWith("b'", index) ? index + 2 : -1;
    if (charContentStart >= 0 && charContentStart < source.length) {
      let cursor = charContentStart;
      if (source[cursor] === '\\') {
        cursor += 2;
        if (source[cursor - 1] === 'u' && source[cursor] === '{') {
          const brace = source.indexOf('}', cursor + 1);
          cursor = brace < 0 ? source.length : brace + 1;
        }
      } else {
        const scalar = source.codePointAt(cursor);
        cursor += scalar !== undefined && scalar > 0xffff ? 2 : 1;
      }
      if (source[cursor] === "'") {
        index = cursor + 1;
        continue;
      }
    }

    const rawPrefix = /^(?:br|rb|r)(#+)?"/.exec(source.slice(index));
    if (rawPrefix) {
      const start = index;
      const hashes = rawPrefix[1] ?? '';
      const contentStart = index + rawPrefix[0].length;
      const terminator = `"${hashes}`;
      const end = source.indexOf(terminator, contentStart);
      if (end < 0) throw new Error(`unterminated raw Rust string at line ${lineAt(source, start)}`);
      literals.push({
        value: source.slice(contentStart, end),
        line: lineAt(source, start),
        start,
        end: end + terminator.length,
      });
      index = end + terminator.length;
      continue;
    }

    const quoteOffset = source[index] === '"' ? 0 : source.startsWith('b"', index) ? 1 : -1;
    if (quoteOffset >= 0) {
      const start = index;
      let cursor = index + quoteOffset + 1;
      let value = '';
      let escaped = false;
      for (; cursor < source.length; cursor += 1) {
        const character = source[cursor];
        if (escaped) {
          // Exact decoding is unnecessary: XML tag delimiters are never
          // represented by a Rust escape in protocol literals.
          value += `\\${character}`;
          escaped = false;
        } else if (character === '\\') {
          escaped = true;
        } else if (character === '"') {
          break;
        } else {
          value += character;
        }
      }
      if (cursor >= source.length) {
        throw new Error(`unterminated Rust string at line ${lineAt(source, start)}`);
      }
      literals.push({ value, line: lineAt(source, start), start, end: cursor + 1 });
      index = cursor + 1;
      continue;
    }
    index += 1;
  }
  return literals;
}

// SQLx query literals are PostgreSQL input, not outbound XMPP construction.
// A SQL-looking prefix is insufficient: a dynamically-built stanza can begin
// with `SELECT` and later be sent somewhere else. Classify only a literal
// directly passed to a reviewed query-construction call. This remains a
// narrow lexical guard rather than an exemption for a directory, raw strings,
// a variable name, or arbitrary SQL-looking content.
function isSqlQueryArgument(source, literal) {
  const prefix = source.slice(Math.max(0, literal.start - 512), literal.start);
  // `query` is intentionally not accepted bare: an in-scope Rust function,
  // `wire::query`, `fake_query`, and XML builders with query-like names are
  // not reviewed SQL constructors. The boundary before `sqlx` rejects both
  // identifier suffixes and another module path, so only the crate-root SQLx
  // constructor token can exempt its immediate literal argument.
  const sqlxBoundary = String.raw`(?:^|[^\p{ID_Continue}:])sqlx\s*::\s*`;
  const queryCall =
    new RegExp(
      `${sqlxBoundary}(?:query|query_scalar|query_as|query_with|query_scalar_with|query_as_with)(?:\\s*::\\s*<[^(){};]{0,256}>)?\\s*\\(\\s*$`,
      'su',
    );
  const builderCall = new RegExp(
    `${sqlxBoundary}QueryBuilder(?:\\s*::\\s*<[^(){};]{0,256}>)?\\s*::\\s*new\\s*\\(\\s*$`,
    'su',
  );
  return queryCall.test(prefix) || builderCall.test(prefix);
}

function findings(relativePath, source) {
  const production = productionSource(source);
  const literals = rustStringLiterals(production)
    .filter((literal) => !isSqlQueryArgument(source, literal))
    .filter(
      ({ value }) =>
        XML_TAG.test(value) || INTERPOLATED_XML.test(value) || TAG_PUNCTUATION.test(value),
    )
    .filter(({ line, value }) =>
      !STATIC_LITERAL_ALLOWLIST.some(
        (entry) =>
          entry.file === relativePath && entry.line === line && entry.literal === value,
      ),
    )
    .filter(
      ({ value }) =>
        !REVIEWED_TEXT_REWRITES.some(
          (entry) => entry.file === relativePath && entry.literal === value,
        ),
    );
  const pushes = [...production.matchAll(CHAR_TAG_OPEN)].map((match) => ({
    value: "push('<')",
    line: lineAt(production, match.index),
    start: match.index,
    end: match.index + match[0].length,
  }));
  return [...literals, ...pushes].sort((left, right) => left.start - right.start);
}

// Guard the detector itself against the two most important false-negative and
// false-positive classes before inspecting the repository.
if (findings('self-test.rs', 'fn x() { format!("<iq id={}/>", id); }').length !== 1) {
  throw new Error('outbound XML detector self-test did not identify a raw stanza');
}
if (findings('self-test.rs', 'fn x() { format!("{form_type}<"); }').length !== 0) {
  throw new Error('outbound XML detector confused a caps hash delimiter with an XML tag');
}
const sqlComparisonSelfTest = String.raw`
fn query() {
  sqlx::query(r#"SELECT * FROM recipient WHERE earlier.sequence<recipient.sequence
    AND earlier.sequence<=recipient.sequence-1 AND earlier.sequence<>0"#);
}
`;
if (findings('self-test.rs', sqlComparisonSelfTest).length !== 0) {
  throw new Error('outbound XML detector confused SQL comparison operators with XML tags');
}
const sqlPrefixedXmlSelfTest = String.raw`
fn output(body: &str) {
  let stanza = format!("SELECT <message>{body}</message>");
  send(stanza.strip_prefix("SELECT ").unwrap());
}
`;
if (findings('self-test.rs', sqlPrefixedXmlSelfTest).length !== 1) {
  throw new Error('outbound XML detector accepted a SQL-prefixed non-query stanza');
}
const exactSqlxConstructorSelfTest = String.raw`
fn query() { sqlx::query("SELECT '<message>'"); }
fn builder() { sqlx::QueryBuilder::new("SELECT '<presence>'"); }
`;
if (findings('self-test.rs', exactSqlxConstructorSelfTest).length !== 0) {
  throw new Error('outbound XML detector rejected a literal passed to an exact SQLx constructor');
}
const queryLookalikeSelfTest = String.raw`
fn bare() { query("<message>{body}</message>"); }
fn fake() { fake_query("<message>{body}</message>"); }
fn wire() { wire::query("<message>{body}</message>"); }
fn xml() { XmlQueryBuilder::new("<message>{body}</message>"); }
`;
if (findings('self-test.rs', queryLookalikeSelfTest).length !== 4) {
  throw new Error('outbound XML detector exempted a bare, fake, namespaced, or XML query lookalike');
}
const mixedSqlAndXmlSelfTest = String.raw`
fn query() { sqlx::query(r#"WITH chosen AS (SELECT 1) SELECT * FROM chosen"#); }
fn output() { format!("<message>{body}</message>"); }
`;
if (findings('self-test.rs', mixedSqlAndXmlSelfTest).length !== 1) {
  throw new Error('outbound XML detector exempted a raw stanza merely because the file also contains SQL');
}
if (
  findings(
    'self-test.rs',
    'fn builder() { XmlElement::namespaced("message", "jabber:client").finish(); }',
  ).length !== 0
) {
  throw new Error('outbound XML detector rejected a structured XML builder');
}
const splitProductionSelfTest = `
fn before() { format!("<iq/>"); }
#[cfg(test)]
mod fixtures { const XML: &str = r#"<message>{ ignored }</message>"#; }
fn after() { format!("<presence/>"); }
`;
if (findings('self-test.rs', splitProductionSelfTest).length !== 2) {
  throw new Error('outbound XML detector hid production code after a cfg(test) module');
}

const testSupportSelfTest = `
#[cfg(any(test, feature = "test-support"))]
pub mod fixture { const XML: &str = "<message/>"; }
#[cfg(any(test, feature = "test-support"))]
impl Fixture for Service { fn stanza() -> String { "<presence/>".into() } }
fn production() { format!("<iq/>"); }
`;
if (findings('self-test.rs', testSupportSelfTest).length !== 1) {
  throw new Error('outbound XML detector did not mask test-support fixtures or hid production code');
}
const interpolatedSelfTest = String.raw`
fn a(name: &str) -> String { format!("<{name} xmlns='urn:x'/>") }
fn b(name: &str) -> String { format!("</{name}>") }
fn c(ns: &str) -> String { format!(" xmlns='{ns}'") }
fn d(out: &mut String) { out.push('<'); out.push_str("</"); }
`;
if (findings('self-test.rs', interpolatedSelfTest).length !== 5) {
  throw new Error('outbound XML detector missed interpolated names, namespaces or piecewise tags');
}

// The parser-only exemption is pinned independently of the allowlist:
// exact file, line and literal must match; each single-field change fails closed.
// These bounded in-memory controls perform no filesystem probes or TAP registration.
const parserLiteralLine = STATIC_LITERAL_ALLOWLIST[0].line;
const parserLiteralSelfTest = '\n'.repeat(parserLiteralLine - 1) + 'fn parser_input() { let closing = "</stream:stream>"; }\n';
if (findings('crates/edges/northstar-stream/src/protocol/sasl2.rs', parserLiteralSelfTest).length !== 0) {
  throw new Error(`outbound XML detector rejected the exact parser-only literal at line ${parserLiteralLine}`);
}
const movedParserLiteralSelfTest = findings(
  'crates/edges/northstar-stream/src/protocol/sasl2.rs',
  `\n${parserLiteralSelfTest}`,
);
if (
  movedParserLiteralSelfTest.length !== 1 ||
  movedParserLiteralSelfTest[0].line !== parserLiteralLine + 1 ||
  movedParserLiteralSelfTest[0].value !== '</stream:stream>'
) {
  throw new Error('outbound XML detector exempted the parser-only literal after a line move');
}
const wrongFileParserLiteralSelfTest = findings('self-test.rs', parserLiteralSelfTest);
if (
  wrongFileParserLiteralSelfTest.length !== 1 ||
  wrongFileParserLiteralSelfTest[0].line !== parserLiteralLine ||
  wrongFileParserLiteralSelfTest[0].value !== '</stream:stream>'
) {
  throw new Error('outbound XML detector exempted the parser-only literal in a different file');
}
const wrongValueParserLiteralSelfTest = findings(
  'crates/edges/northstar-stream/src/protocol/sasl2.rs',
  parserLiteralSelfTest.replace('</stream:stream>', '</stream:other>'),
);
if (
  wrongValueParserLiteralSelfTest.length !== 1 ||
  wrongValueParserLiteralSelfTest[0].line !== parserLiteralLine ||
  wrongValueParserLiteralSelfTest[0].value !== '</stream:other>'
) {
  throw new Error('outbound XML detector exempted a different literal at the parser-only anchor');
}

const mixModuleFiles = productionModuleFiles('crates/contexts/room/northstar-mix-xmpp/src/lib.rs', { root });
const mixSeamFiles = productionModuleFiles('tools/northstar-test-harness/tests/saved_replay/xmpp/protocol/mix.rs', { root });
if (!mixModuleFiles.includes('crates/contexts/room/northstar-mix-xmpp/src/worker.rs') || mixSeamFiles.some(p => p.includes('/stage4_saved'))) {
  throw new Error('outbound XML gate lost module expansion');
}

const fileToEntry = new Map();
const entryFiles = new Map();

for (const [entryKey] of BASELINE) {
  const entryAbsPath = path.join(root, entryKey);
  if (!fs.existsSync(entryAbsPath)) {
    throw new Error(`outbound XML baseline entry key file does not exist: ${entryKey}`);
  }
  
  let filesToCheck = [];
  if (FILE_SCOPED_ENTRIES.has(entryKey)) {
    filesToCheck = roleSplitFiles(entryKey, { root });
  } else {
    const excludedFiles = new Set(
      (EXCLUDED_CHILD_MODULES.get(entryKey) ?? []).flatMap((child) =>
        productionModuleFiles(child, { root }),
      ),
    );
    filesToCheck = productionModuleFiles(entryKey, { root }).filter(
      (file) => !excludedFiles.has(file),
    );
  }
  
  entryFiles.set(entryKey, filesToCheck);
  
  for (const file of filesToCheck) {
    if (fileToEntry.has(file)) {
      throw new Error(`outbound XML baseline entries overlap: ${file} is covered by ${fileToEntry.get(file)} and ${entryKey}`);
    }
    fileToEntry.set(file, entryKey);
  }
}

let failed = false;
const verbose = process.env.NORTHSTAR_XML_GATE_VERBOSE === '1';
console.log('Raw outbound XML construction baseline:');
for (const [entryKey, maximum] of BASELINE) {
  const files = entryFiles.get(entryKey);
  let currentCount = 0;
  const allFindings = [];
  
  for (const relativePath of files) {
    const source = fs.readFileSync(path.join(root, relativePath), 'utf8');
    const current = findings(relativePath, source);
    currentCount += current.length;
    for (const finding of current) {
      allFindings.push({ relativePath, ...finding });
    }
  }
  
  console.log(`  ${entryKey}: current=${currentCount}, baseline=${maximum}, files=${files.length}`);
  if (verbose || currentCount > maximum) {
    if (currentCount > maximum) failed = true;
    for (const finding of allFindings) {
      const preview = finding.value.replace(/\s+/g, ' ').slice(0, 120);
      console.error(`    ${finding.relativePath}:${finding.line}: ${JSON.stringify(preview)}`);
    }
  }
}

// Repository-wide production scope. Test modules are excluded by name
// (`tests.rs`, `*_tests.rs`) and by a test or test-support `cfg` on their
// `mod` declaration; inline test items are masked by productionSource.
const TEST_GATED_MOD =
  /^[ \t]*#\[cfg\((?:test|any\(test,\s*feature\s*=\s*"test-support"\)|feature\s*=\s*"test-support")\)\]\s*\r?\n(?:[ \t]*#\[[^\n]*\]\s*\r?\n)*[ \t]*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;/gm;

function childModuleDirectory(relativePath) {
  const base = path.posix.basename(relativePath);
  const directory = path.posix.dirname(relativePath);
  return ['lib.rs', 'main.rs', 'mod.rs'].includes(base) ? directory : relativePath.slice(0, -3);
}

function rustSourceRoots() {
  const roots = [];
  if (fs.existsSync(path.join(root, 'src'))) roots.push('src');
  const walk = (relative) => {
    for (const entry of fs.readdirSync(path.join(root, relative), { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
      const child = `${relative}/${entry.name}`;
      if (entry.name === 'src') roots.push(child);
      else if (!['target', 'tests', 'benches', 'examples', 'fuzz'].includes(entry.name)) walk(child);
    }
  };
  if (fs.existsSync(path.join(root, 'crates'))) walk('crates');
  return roots;
}

function productionRustFiles() {
  const files = [];
  const walk = (relative) => {
    for (const entry of fs.readdirSync(path.join(root, relative), { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const child = `${relative}/${entry.name}`;
      if (entry.isDirectory()) walk(child);
      else if (entry.isFile() && entry.name.endsWith('.rs')) files.push(child);
    }
  };
  for (const sourceRoot of rustSourceRoots()) walk(sourceRoot);
  const excludedPrefixes = [];
  for (const file of files) {
    const source = fs.readFileSync(path.join(root, file), 'utf8');
    for (const match of source.matchAll(TEST_GATED_MOD)) {
      const stem = `${childModuleDirectory(file)}/${match[1]}`;
      excludedPrefixes.push(`${stem}.rs`, `${stem}/`);
    }
  }
  return files
    .filter((file) => !/(?:^|\/)(?:tests|[A-Za-z0-9_]+_tests)\.rs$/.test(file))
    .filter((file) => !excludedPrefixes.some((prefix) => file === prefix || file.startsWith(prefix)))
    .sort();
}

console.log('Repository-wide production scope outside the baseline entries:');
let outsideFiles = 0;
const seenOutside = new Set();
for (const relativePath of productionRustFiles()) {
  if (fileToEntry.has(relativePath)) continue;
  outsideFiles += 1;
  const source = fs.readFileSync(path.join(root, relativePath), 'utf8');
  const current = findings(relativePath, source);
  const budget = OUTSIDE_BASELINE.get(relativePath);
  if (budget) seenOutside.add(relativePath);
  const maximum = budget ? budget[0] : 0;
  if (current.length > 0 || budget) {
    console.log(`  ${relativePath}: current=${current.length}, budget=${maximum}`);
  }
  if (budget && current.length < maximum) {
    console.log(`    budget can be lowered to ${current.length}`);
  }
  if (current.length > maximum || verbose) {
    if (current.length > maximum) failed = true;
    for (const finding of current) {
      const preview = finding.value.replace(/\s+/g, ' ').slice(0, 120);
      console.error(`    ${relativePath}:${finding.line}: ${JSON.stringify(preview)}`);
    }
  }
}
for (const relativePath of OUTSIDE_BASELINE.keys()) {
  if (!seenOutside.has(relativePath)) {
    failed = true;
    console.error(`  stale OUTSIDE_BASELINE entry (not a production file outside the baseline): ${relativePath}`);
  }
  if (!OUTSIDE_BASELINE.get(relativePath)[1]) {
    failed = true;
    console.error(`  OUTSIDE_BASELINE entry without a reason: ${relativePath}`);
  }
}
console.log(`  files=${outsideFiles}`);

for (const entry of REVIEWED_TEXT_REWRITES) {
  const absolutePath = path.join(root, entry.file);
  const present =
    fs.existsSync(absolutePath) &&
    rustStringLiterals(productionSource(fs.readFileSync(absolutePath, 'utf8'))).some(
      ({ value }) => value === entry.literal,
    );
  if (!present) {
    failed = true;
    console.error(
      `  stale REVIEWED_TEXT_REWRITES entry (literal not in production code): ${entry.file}: ${JSON.stringify(entry.literal)}`,
    );
  }
}

if (failed) {
  throw new Error(
    'raw outbound XML construction regressed; use XmlElement or an explicitly validated fragment',
  );
}

console.log('Outbound XML construction gate passed.');
