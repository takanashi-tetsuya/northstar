import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { maskTestItems, portMethodViolations } from './check-port-methods.mjs';

function workspace(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'port-methods-'));
  for (const [file, source] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), source);
  }
  return root;
}

function violations(files, exceptions = new Map()) {
  const root = workspace(files);
  try {
    return portMethodViolations(root, exceptions);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const PORT = `pub trait Port {
    fn used(&self);
    fn dead(&self);
}
`;

test('a port method nothing calls is reported', () => {
  assert.deepEqual(
    violations({
      'crates/edges/northstar-edge/src/lib.rs': PORT,
      'src/node.rs': 'fn run(port: &impl Port) { port.used(); }\n',
    }),
    ['crates/edges/northstar-edge/src/lib.rs: Port::dead has no production caller'],
  );
});

test('path calls and function values count as callers', () => {
  assert.deepEqual(
    violations({
      'crates/contexts/demo/northstar-demo/src/lib.rs': PORT,
      'src/node.rs': 'fn run(port: &Adapter) { Port::used(port); let f = Adapter::dead; }\n',
    }),
    [],
  );
});

test('an implementation forwarding to a same-named method is not a caller', () => {
  assert.deepEqual(
    violations({
      'crates/edges/northstar-edge/src/lib.rs': PORT,
      'src/node.rs': `impl Port for Adapter {
    fn used(&self) { self.inner.used() }
    fn dead(&self) { self.inner.dead() }
}
fn run(port: &impl Port) { port.used(); }
`,
    }),
    ['crates/edges/northstar-edge/src/lib.rs: Port::dead has no production caller'],
  );
});

test('test files, test-gated items and test-gated modules are not callers', () => {
  assert.deepEqual(
    violations({
      'crates/edges/northstar-edge/src/lib.rs': `${PORT}
#[cfg(test)]
mod gated;

#[cfg(test)]
fn probe(port: &impl Port) { port.dead(); }

#[cfg(feature = "test-support")]
pub fn control(port: &impl Port) { port.dead(); }

fn run(port: &impl Port) { port.used(); }
`,
      'crates/edges/northstar-edge/src/gated.rs': 'fn a(port: &impl Port) { port.dead(); }\n',
      'crates/edges/northstar-edge/src/lib_tests.rs': 'fn b(port: &impl Port) { port.dead(); }\n',
      'crates/edges/northstar-edge/tests/it.rs': 'fn c(port: &impl Port) { port.dead(); }\n',
    }),
    ['crates/edges/northstar-edge/src/lib.rs: Port::dead has no production caller'],
  );
});

test('a test-gated trait declares no port methods', () => {
  assert.deepEqual(
    violations({
      'src/node.rs': '#[cfg(test)]\npub trait Double {\n    fn dead(&self);\n}\n',
    }),
    [],
  );
});

test('kernel traits are not scanned', () => {
  assert.deepEqual(violations({ 'crates/kernel/northstar-types/src/lib.rs': PORT }), []);
});

test('a reviewed exception silences its method', () => {
  assert.deepEqual(
    violations(
      {
        'crates/edges/northstar-edge/src/lib.rs': PORT,
        'src/node.rs': 'fn run(port: &impl Port) { port.used(); }\n',
      },
      new Map([['Port::dead', 'driven by database tests']]),
    ),
    [],
  );
});

test('an exception whose method gained a caller is stale', () => {
  assert.deepEqual(
    violations(
      {
        'crates/edges/northstar-edge/src/lib.rs': PORT,
        'src/node.rs': 'fn run(port: &impl Port) { port.used(); port.dead(); }\n',
      },
      new Map([['Port::dead', 'driven by database tests']]),
    ),
    ['crates/edges/northstar-edge/src/lib.rs: exception Port::dead has a production caller; remove the exception'],
  );
});

test('an exception naming no declared method is stale', () => {
  assert.deepEqual(
    violations(
      {
        'crates/edges/northstar-edge/src/lib.rs': 'pub trait Port {\n    fn used(&self);\n}\n',
        'src/node.rs': 'fn run(port: &impl Port) { port.used(); }\n',
      },
      new Map([['Port::removed', 'driven by database tests']]),
    ),
    ['exception Port::removed names no declared port method'],
  );
});

test('masking keeps offsets and line breaks', () => {
  const source = 'fn a() {}\n#[cfg(test)]\nmod tests {\n    fn b() {}\n}\nfn c() {}\n';
  const masked = maskTestItems(source);
  assert.equal(masked.length, source.length);
  assert.equal(masked.split('\n').length, source.split('\n').length);
  assert.ok(masked.includes('fn a()') && masked.includes('fn c()'));
  assert.ok(!masked.includes('fn b()'));
});
