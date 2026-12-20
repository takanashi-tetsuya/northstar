import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const gate = 'scripts/check-outbound-xml-construction.mjs';
const gateSource = fs.readFileSync(path.join(root, gate), 'utf8');
const baseline = /const BASELINE = new Map\(\[([\s\S]*?)\]\);/.exec(gateSource);
assert.ok(baseline, 'gate baseline must be present');
const entries = [...baseline[1].matchAll(/\['((?:src|crates)\/[^']+\.rs)',\s*\d+\]/g)]
  .map((match) => match[1]);
assert.ok(entries.length > 0, 'gate baseline must contain source files');
const outside = /const OUTSIDE_BASELINE = new Map\(\[([\s\S]*?)\]\);/.exec(gateSource);
assert.ok(outside, 'gate repository-wide budgets must be present');
const outsideEntries = [...outside[1].matchAll(/\['((?:src|crates)\/[^']+\.rs)',\s*\[(\d+),/g)]
  .map((match) => ({ file: match[1], budget: Number(match[2]) }));
assert.ok(outsideEntries.length > 0, 'gate repository-wide budgets must list source files');
const reviewed = /const REVIEWED_TEXT_REWRITES = \[([\s\S]*?)\n\];/.exec(gateSource);
assert.ok(reviewed, 'gate reviewed text rewrites must be present');
const reviewedEntries = [
  ...reviewed[1].matchAll(/file: '([^']+)',\s*literal: (?:"([^"]*)"|'([^']*)'),/g),
].map((match) => ({ file: match[1], literal: match[2] ?? match[3] }));
assert.ok(reviewedEntries.length > 0, 'gate reviewed text rewrites must list literals');
const reviewedSource = (file) =>
  reviewedEntries
    .filter((entry) => entry.file === file)
    .map(({ literal }) => `const REVIEWED: &str = "${literal}";\n`)
    .join('');

const rawXml = 'const XML: &str = "<message/>";\n';

function fixture(run) {
  const fixtureRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'northstar-outbound-xml-'));
  const write = (relativePath, source) => {
    const absolutePath = path.join(fixtureRoot, relativePath);
    fs.mkdirSync(path.dirname(absolutePath), { recursive: true });
    fs.writeFileSync(absolutePath, source);
  };
  const roleSplits = (children) => write('catalog/source-role-splits.json', JSON.stringify({
    schema: 'northstar-source-role-splits-v1',
    files: { 'crates/edges/northstar-stream/src/protocol.rs': children },
  }));
  try {
    for (const script of [gate, 'scripts/lib/source-module.mjs']) {
      write(script, fs.readFileSync(path.join(root, script), 'utf8'));
    }
    for (const entry of entries) write(entry, '');
    for (const { file } of outsideEntries) write(file, '');
    for (const { file } of reviewedEntries) write(file, reviewedSource(file));
    roleSplits([]);
    write('crates/contexts/room/northstar-mix-xmpp/src/worker.rs', '');
    write('tools/northstar-test-harness/tests/saved_replay/xmpp/protocol/mix.rs', '');
    write('crates/contexts/room/northstar-room-application/src/mix_service.rs', 'pub mod foreground;\npub mod outbox;\n');
    for (const child of ['foreground', 'outbox']) {
      write(`crates/contexts/room/northstar-room-application/src/mix_service/${child}.rs`, 'mod nested;\n');
      write(`crates/contexts/room/northstar-room-application/src/mix_service/${child}/nested.rs`, '');
    }
    run({
      write,
      roleSplits,
      append: (relativePath, source) => fs.appendFileSync(path.join(fixtureRoot, relativePath), source),
      remove: (relativePath) => fs.rmSync(path.join(fixtureRoot, relativePath)),
      check: () => {
        const stdoutPath = path.join(fixtureRoot, 'stdout');
        const stderrPath = path.join(fixtureRoot, 'stderr');
        const stdout = fs.openSync(stdoutPath, 'w');
        const stderr = fs.openSync(stderrPath, 'w');
        try {
          const result = spawnSync(process.execPath, [gate], {
            cwd: fixtureRoot,
            stdio: ['ignore', stdout, stderr],
            env: { ...process.env, NORTHSTAR_XML_GATE_VERBOSE: '0' },
          });
          assert.ifError(result.error);
          return {
            status: result.status,
            stdout: fs.readFileSync(stdoutPath, 'utf8'),
            stderr: fs.readFileSync(stderrPath, 'utf8'),
          };
        } finally {
          fs.closeSync(stdout);
          fs.closeSync(stderr);
        }
      },
    });
  } finally {
    fs.rmSync(fixtureRoot, { recursive: true, force: true });
  }
}

function passes(result) {
  assert.equal(result.status, 0, result.stderr || result.error?.message);
  assert.match(result.stdout, /Outbound XML construction gate passed\./);
}

function rejects(result, relativePath, line = 1) {
  assert.equal(result.status, 1, result.stderr || result.error?.message);
  assert.ok(result.stderr.includes(`${relativePath}:${line}:`), result.stderr);
  assert.match(result.stderr, /raw outbound XML construction regressed/);
}

test('MIX child modules are inside its zero budget; their test-support fixtures are masked', () => {
  fixture(({ write, check }) => {
    write('crates/contexts/room/northstar-room-application/src/mix_service/foreground.rs', `mod nested;\n${rawXml}`);
    rejects(check(), 'crates/contexts/room/northstar-room-application/src/mix_service/foreground.rs', 2);
    const fixtureModule = `#[cfg(any(test, feature = "test-support"))]\npub mod fixture {\n    ${rawXml}}\n`;
    for (const child of ['foreground', 'outbox']) {
      write(`crates/contexts/room/northstar-room-application/src/mix_service/${child}.rs`, `mod nested;\n${fixtureModule}`);
      write(`crates/contexts/room/northstar-room-application/src/mix_service/${child}/nested.rs`, fixtureModule);
    }
    const result = check();
    passes(result);
    assert.match(result.stdout, /crates\/contexts\/room\/northstar-room-application\/src\/mix_service\.rs: current=0, baseline=0, files=5/);
  });
});

test('a new production file anywhere under crates has a zero budget', () => {
  fixture(({ write, check }) => {
    passes(check());
    write('crates/kernel/northstar-xep-9999/src/lib.rs', `pub mod builder;\n`);
    write('crates/kernel/northstar-xep-9999/src/builder.rs', `\n${rawXml}`);
    rejects(check(), 'crates/kernel/northstar-xep-9999/src/builder.rs', 2);
  });
});

test('repository-wide scope catches interpolated names and piecewise tags', () => {
  fixture(({ write, check }) => {
    write('src/zz_probe.rs', 'fn x(name: &str, out: &mut String) { out.push_str(&format!("</{name}>")); }\n');
    rejects(check(), 'src/zz_probe.rs', 1);
    write('src/zz_probe.rs', "fn x(out: &mut String) { out.push('<'); }\n");
    rejects(check(), 'src/zz_probe.rs', 1);
  });
});

test('repository-wide scope masks test code and skips test-gated modules', () => {
  fixture(({ write, check }) => {
    write('crates/kernel/northstar-xep-9999/src/lib.rs', [
      '#[cfg(any(test, feature = "test-support"))]',
      'pub mod support;',
      '#[cfg(test)]',
      'mod probe;',
      '#[cfg(any(test, feature = "test-support"))]',
      `impl Fixture for Thing { fn xml() -> String { ${JSON.stringify('<message/>')}.into() } }`,
      '',
    ].join('\n'));
    write('crates/kernel/northstar-xep-9999/src/support.rs', rawXml);
    write('crates/kernel/northstar-xep-9999/src/probe.rs', rawXml);
    write('crates/kernel/northstar-xep-9999/src/builder_tests.rs', rawXml);
    write('crates/kernel/northstar-xep-9999/src/tests.rs', rawXml);
    passes(check());
  });
});

test('a listed file may not exceed its budget and stale budgets fail', () => {
  fixture(({ write, check }) => {
    const [{ file, budget }] = outsideEntries;
    write(file, rawXml.repeat(budget));
    passes(check());
    write(file, rawXml.repeat(budget + 1));
    rejects(check(), file, 1);
  });
  fixture(({ check, remove }) => {
    remove(outsideEntries[0].file);
    const result = check();
    assert.equal(result.status, 1);
    assert.match(result.stderr, /stale OUTSIDE_BASELINE entry/);
  });
});

test('a reviewed text rewrite whose literal left production code is stale', () => {
  fixture(({ check }) => passes(check()));
  fixture(({ write, check }) => {
    const [{ file, literal }] = reviewedEntries;
    write(file, `#[cfg(test)]\nmod tests { const R: &str = "${literal}"; }\n`);
    const result = check();
    assert.equal(result.status, 1);
    assert.match(result.stderr, /stale REVIEWED_TEXT_REWRITES entry/);
  });
});

test('no normal dependency enables a test-support feature, so masking it hides no production code', () => {
  const offenders = [];
  const manifests = [path.join(root, 'Cargo.toml')];
  const walk = (directory) => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const child = path.join(directory, entry.name);
      if (entry.isDirectory() && !['target', 'src', 'tests'].includes(entry.name)) walk(child);
      else if (entry.isFile() && entry.name === 'Cargo.toml') manifests.push(child);
    }
  };
  walk(path.join(root, 'crates'));
  for (const manifest of manifests) {
    let section = '';
    for (const line of fs.readFileSync(manifest, 'utf8').split(/\r?\n/)) {
      const header = /^\s*\[([^\]]+)\]/.exec(line);
      if (header) {
        section = header[1].trim();
        continue;
      }
      const normal = section === 'dependencies' || section === 'build-dependencies' ||
        /^target\..*\.(?:build-)?dependencies$/.test(section);
      const feature = section === 'features' && !/^\s*test-support\s*=/.test(line);
      if ((normal || feature) && /test-support/.test(line)) offenders.push(`${manifest}: ${line.trim()}`);
    }
  }
  assert.deepEqual(offenders, []);
});

test('file-scoped entries check listed role children at their real file and line', () => {
  fixture(({ write, append, roleSplits, check }) => {
    append('crates/edges/northstar-stream/src/protocol.rs', 'mod zz_probe;\n');
    write('crates/edges/northstar-stream/src/protocol/zz_probe.rs', `\n\n${rawXml}`);
    roleSplits(['zz_probe']);
    rejects(check(), 'crates/edges/northstar-stream/src/protocol/zz_probe.rs', 3);
  });
});

test('siblings outside a file-scoped entry fall under the repository-wide zero budget', () => {
  fixture(({ write, append, check }) => {
    append('crates/edges/northstar-stream/src/protocol.rs', 'mod zz_probe;\n');
    write('crates/edges/northstar-stream/src/protocol/zz_probe.rs', rawXml);
    const result = check();
    rejects(result, 'crates/edges/northstar-stream/src/protocol/zz_probe.rs');
    assert.match(result.stdout, /protocol\.rs: current=0, baseline=0, files=1/);
  });
});

for (const entry of [
  'crates/contexts/message/northstar-message-core/src/validation.rs',
  'crates/contexts/operations/northstar-operations-xmpp/src/commands.rs',
  'crates/contexts/roster/northstar-roster-xmpp/src/lib.rs',
  'crates/edges/northstar-stream/src/protocol/sasl2.rs',
  'crates/contexts/message/northstar-message-xmpp/src/messaging.rs',
  'crates/contexts/pubsub/northstar-pubsub-xmpp/src/lib.rs',
  'crates/contexts/room/northstar-room-application/src/mix_service.rs',
  'crates/edges/northstar-s2s/src/components.rs',
  'crates/edges/northstar-s2s/src/inbound.rs',
  'crates/edges/northstar-s2s/src/outbound.rs',
]) {
  test(`${entry} rejects raw XML in a new production child`, () => {
    fixture(({ write, append, check }) => {
      const child = `${entry.slice(0, -3)}/zz_probe.rs`;
      append(entry, 'mod zz_probe;\n');
      write(child, rawXml);
      rejects(check(), child);
    });
  });
}

test('MIX excludes a cfg(test) bodyless child module', () => {
  fixture(({ write, append, check }) => {
    append('crates/contexts/room/northstar-room-application/src/mix_service.rs', '#[cfg(test)]\nmod zz_probe;\n');
    write('crates/contexts/room/northstar-room-application/src/mix_service/zz_probe.rs', rawXml);
    passes(check());
  });
});

test('the SASL2 parser literal exemption remains specific to its original file', () => {
  fixture(({ write, append, check }) => {
    const parserLiteral = '\n'.repeat(22) + 'fn parser_input() { let closing = "</stream:stream>"; }\n';
    write('crates/edges/northstar-stream/src/protocol/sasl2.rs', parserLiteral);
    passes(check());
    append('crates/edges/northstar-stream/src/protocol/sasl2.rs', 'mod zz_probe;\n');
    write('crates/edges/northstar-stream/src/protocol/sasl2/zz_probe.rs', parserLiteral);
    rejects(check(), 'crates/edges/northstar-stream/src/protocol/sasl2/zz_probe.rs', 23);
  });
});
