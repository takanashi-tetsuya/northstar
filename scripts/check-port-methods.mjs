#!/usr/bin/env node
// Every method a port trait declares must be called by production code.
//
// A port is any trait declared in production code of the root crate, a
// context crate or an edge crate. Kernel crates define value types and are
// not scanned. A method counts as called when production code names it in a
// method call (`.name(`) or a path call (`Type::name(` or `Type::name::<`),
// or passes it as a function value (`Type::name`). A call inside a method of
// the same name in a trait implementation does not count: that is the
// implementation forwarding to its adapter, not a caller of the port.
//
// Test code does not count as a caller. Test code is a file named tests.rs,
// *_tests.rs or test_support.rs, a file under a tests/ directory, any item
// gated by #[cfg(test)], #[cfg(feature = "test-support")] or
// #[cfg(any(test, feature = "test-support"))], and every file of a module
// declared under such a gate.
//
// Names are compared without types, so a method that shares its name with
// another called method passes. The gate therefore finds dead port methods;
// it cannot prove that each implementation is reached.
//
// EXCEPTIONS lists the reviewed methods that stay without a production
// caller, each with its reason. An exception that names no declared port
// method, or whose method gained a production caller, fails the gate.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { matchingRustBrace } from './lib/source-module.mjs';

const TEST_GATE = /#\s*\[\s*cfg\s*\(\s*(?:test|feature\s*=\s*"test-support"|any\s*\(\s*test\s*,\s*feature\s*=\s*"test-support"\s*\))\s*\)\s*\]/g;

const SCANNED_ROOTS = ['src', 'crates/contexts', 'crates/edges'];
const CALLER_ROOTS = ['src', 'crates'];

export const EXCEPTIONS = new Map([
  [
    'AuthenticationRepository::publish_credential_commit',
    'SQL-control entry that database tests drive directly; production '
      + 'publishes through publish_credential_commit_observed.',
  ],
]);

function walk(root, relative, out) {
  const absolute = path.join(root, relative);
  if (!fs.existsSync(absolute)) return out;
  for (const entry of fs.readdirSync(absolute, { withFileTypes: true })) {
    if (entry.name === 'target' || entry.name.startsWith('.')) continue;
    const child = path.posix.join(relative, entry.name);
    if (entry.isDirectory()) walk(root, child, out);
    else if (entry.name.endsWith('.rs')) out.push(child);
  }
  return out;
}

function isTestFileName(file) {
  const base = path.posix.basename(file, '.rs');
  return file.split('/').includes('tests')
    || file.split('/').includes('benches')
    || file.split('/').includes('examples')
    || base === 'tests'
    || base.endsWith('_tests')
    || base === 'test_support';
}

// The end of the item an attribute at `index` applies to: the matching brace
// of its body, or the semicolon of a bodyless item.
function gatedItemEnd(source, index) {
  const brace = source.indexOf('{', index);
  const semicolon = source.indexOf(';', index);
  if (semicolon >= 0 && (brace < 0 || semicolon < brace)) return semicolon;
  if (brace < 0) return -1;
  return matchingRustBrace(source, brace);
}

function blank(text) {
  return text.replace(/[^\n]/g, ' ');
}

/** Removes test-gated items, keeping offsets and line breaks. */
export function maskTestItems(source) {
  let masked = source;
  for (const match of source.matchAll(TEST_GATE)) {
    const end = gatedItemEnd(source, match.index + match[0].length);
    if (end < 0) continue;
    masked = masked.slice(0, match.index) + blank(source.slice(match.index, end + 1)) + masked.slice(end + 1);
  }
  return masked;
}

// The module files of the test-gated `mod name;` declarations in `file`.
function gatedModuleFiles(file, source) {
  const files = [];
  const directory = path.posix.dirname(file);
  const base = path.posix.basename(file, '.rs');
  const childDirectory = ['mod', 'lib', 'main'].includes(base)
    ? directory
    : path.posix.join(directory, base);
  for (const match of source.matchAll(TEST_GATE)) {
    const tail = source.slice(match.index + match[0].length);
    const declaration = /^(?:\s|#\s*\[[^\]]*\]|\/\/[^\n]*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;/.exec(tail);
    if (!declaration) continue;
    const attribute = /#\s*\[\s*path\s*=\s*"([^"]+)"\s*\]/.exec(declaration[0]);
    if (attribute) {
      files.push(path.posix.normalize(path.posix.join(directory, attribute[1])));
    } else {
      files.push(path.posix.join(childDirectory, `${declaration[1]}.rs`));
      files.push(path.posix.join(childDirectory, declaration[1], 'mod.rs'));
      files.push(`${path.posix.join(childDirectory, declaration[1])}/`);
    }
  }
  return files;
}

/** Reads the workspace sources and splits them into production and test code. */
export function readSources(root) {
  const files = CALLER_ROOTS.flatMap(relative => walk(root, relative, []));
  const raw = new Map(files.map(file => [file, fs.readFileSync(path.join(root, file), 'utf8')]));
  const gated = new Set();
  const gatedDirectories = [];
  for (const [file, source] of raw) {
    for (const target of gatedModuleFiles(file, source)) {
      if (target.endsWith('/')) gatedDirectories.push(target);
      else gated.add(target);
    }
  }
  const production = new Map();
  const test = new Map();
  for (const [file, source] of raw) {
    if (isTestFileName(file) || gated.has(file) || gatedDirectories.some(prefix => file.startsWith(prefix))) {
      test.set(file, source);
    } else {
      production.set(file, maskTestItems(source));
      test.set(`${file}#test-items`, source);
    }
  }
  return { production, test };
}

// Bodies of methods with a receiver inside trait implementations, by name.
function forwardingBodies(source) {
  const implementations = [];
  for (const match of source.matchAll(/\bimpl\b/g)) {
    const open = source.indexOf('{', match.index);
    const semicolon = source.indexOf(';', match.index);
    if (open < 0 || (semicolon >= 0 && semicolon < open)) continue;
    const header = source.slice(match.index, open).replace(/\bfor\s*<[^>]*>/g, '');
    if (!/\sfor\s/.test(header)) continue;
    const close = matchingRustBrace(source, open);
    if (close >= 0) implementations.push([open, close]);
  }
  const bodies = new Map();
  for (const match of source.matchAll(/\bfn\s+(\w+)/g)) {
    if (!implementations.some(([open, close]) => match.index > open && match.index < close)) continue;
    const open = source.indexOf('{', match.index);
    const semicolon = source.indexOf(';', match.index);
    if (open < 0 || (semicolon >= 0 && semicolon < open)) continue;
    if (!/\bself\b/.test(source.slice(match.index, open))) continue;
    const close = matchingRustBrace(source, open);
    if (close < 0) continue;
    if (!bodies.has(match[1])) bodies.set(match[1], []);
    bodies.get(match[1]).push([open, close]);
  }
  return bodies;
}

const CALL = /(?:\.|::)\s*(\w+)\s*(?:\(|::<)/g;
const FUNCTION_VALUE = /(?:\b[A-Z]\w*|\bSelf)::(\w+)\b(?!\s*(?:\(|::<|::|!))/g;

/** The method names production code calls, outside forwarding bodies. */
export function calledNames(production) {
  const names = new Set();
  for (const source of production.values()) {
    const forwarding = forwardingBodies(source);
    for (const match of source.matchAll(CALL)) {
      const ranges = forwarding.get(match[1]) ?? [];
      if (ranges.some(([open, close]) => match.index > open && match.index < close)) continue;
      names.add(match[1]);
    }
    for (const match of source.matchAll(FUNCTION_VALUE)) names.add(match[1]);
  }
  return names;
}

/** Each method a production trait in a scanned root declares. */
export function portMethods(production) {
  const methods = [];
  for (const [file, source] of production) {
    if (!SCANNED_ROOTS.some(prefix => file.startsWith(`${prefix}/`))) continue;
    for (const match of source.matchAll(/^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?trait\s+(\w+)[^{;]*\{/gm)) {
      const open = match.index + match[0].length - 1;
      const close = matchingRustBrace(source, open);
      if (close < 0) throw new Error(`${file}: unterminated trait ${match[1]}`);
      const body = source.slice(open + 1, close);
      let depth = 0;
      for (const token of body.matchAll(/[{}]|\bfn\s+(\w+)/g)) {
        if (token[0] === '{') depth += 1;
        else if (token[0] === '}') depth -= 1;
        else if (depth === 0) methods.push({ file, trait: match[1], method: token[1] });
      }
    }
  }
  return methods;
}

/** The port methods no production code calls, and the stale exceptions. */
export function portMethodViolations(root, exceptions = EXCEPTIONS) {
  const { production } = readSources(root);
  const called = calledNames(production);
  const violations = [];
  const declared = new Set();
  for (const { file, trait, method } of portMethods(production)) {
    const key = `${trait}::${method}`;
    declared.add(key);
    if (!called.has(method) && !exceptions.has(key)) {
      violations.push(`${file}: ${key} has no production caller`);
    } else if (called.has(method) && exceptions.has(key)) {
      violations.push(`${file}: exception ${key} has a production caller; remove the exception`);
    }
  }
  for (const key of exceptions.keys()) {
    if (!declared.has(key)) violations.push(`exception ${key} names no declared port method`);
  }
  return violations.sort();
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const violations = portMethodViolations(root);
  if (violations.length > 0) {
    console.error('Port methods must be called by production code; remove or use them:');
    for (const violation of violations) console.error(`  ${violation}`);
    process.exit(1);
  }
  console.log(`port methods: every declared method has a production caller; reviewed exceptions: ${EXCEPTIONS.size}`);
}
