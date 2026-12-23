import assert from 'node:assert/strict';

// A small in-memory IndexedDB with exactly the operations web/storage.js uses.
function compare(left, right) {
  const rank = (value) => (Array.isArray(value) ? 2 : typeof value === 'string' ? 1 : 0);
  if (rank(left) !== rank(right)) return rank(left) - rank(right);
  if (!Array.isArray(left)) return left < right ? -1 : Number(left > right);
  for (let index = 0; index < Math.min(left.length, right.length); index += 1) {
    const order = compare(left[index], right[index]);
    if (order) return order;
  }
  return left.length - right.length;
}
class KeyRange {
  constructor(lower, upper, lowerOpen, upperOpen) {
    assert.ok(compare(lower, upper) <= 0, 'invalid key range');
    Object.assign(this, { lower, upper, lowerOpen, upperOpen });
  }

  static bound(lower, upper, lowerOpen = false, upperOpen = false) {
    return new KeyRange(lower, upper, lowerOpen, upperOpen);
  }

  includes(key) {
    const low = compare(key, this.lower);
    const high = compare(key, this.upper);
    return (this.lowerOpen ? low > 0 : low >= 0) && (this.upperOpen ? high < 0 : high <= 0);
  }
}
const matches = (key, wanted) => (wanted instanceof KeyRange ? wanted.includes(key) : compare(key, wanted) === 0);
const pathValue = (value, path) => (Array.isArray(path) ? path.map((name) => value[name]) : value[path]);

function requestFor(transaction, action) {
  const request = {};
  transaction.pending += 1;
  queueMicrotask(() => {
    request.result = action();
    request.onsuccess?.();
    transaction.settle();
  });
  return request;
}
function cursorRequest(transaction, entries) {
  const request = {};
  let position = 0;
  const step = () => {
    transaction.pending += 1;
    queueMicrotask(() => {
      const entry = entries[position];
      request.result = entry
        ? { key: entry.key, value: entry.value, continue: () => { position += 1; step(); } }
        : null;
      request.onsuccess?.();
      transaction.settle();
    });
  };
  step();
  return request;
}
class Store {
  constructor(keyPath) {
    this.keyPath = keyPath;
    this.indexes = new Map();
    this.entries = [];
  }

  bind(transaction) {
    const find = (wanted) => this.entries.filter((entry) => matches(entry.key, wanted));
    const view = {
      createIndex: (name, keyPath, options) => { this.indexes.set(name, { keyPath, ...options }); },
      clear: () => { this.entries = []; },
      get: (key) => requestFor(transaction, () => structuredClone(find(key)[0]?.value)),
      getAll: () => requestFor(transaction, () => structuredClone(this.entries.map((entry) => entry.value))),
      put: (value, key) => requestFor(transaction, () => {
        const primary = this.keyPath ? pathValue(value, this.keyPath) : key;
        assert.ok(primary !== undefined, 'a record needs a key');
        this.entries = this.entries.filter((entry) => compare(entry.key, primary) !== 0);
        for (const { keyPath, unique } of this.indexes.values()) {
          if (!unique) continue;
          const wanted = pathValue(value, keyPath);
          assert.ok(!this.entries.some((entry) => compare(pathValue(entry.value, keyPath), wanted) === 0),
            'unique index violated');
        }
        this.entries.push({ key: primary, value: structuredClone(value) });
        this.entries.sort((left, right) => compare(left.key, right.key));
        return primary;
      }),
      delete: (wanted) => requestFor(transaction, () => {
        this.entries = this.entries.filter((entry) => !matches(entry.key, wanted));
      }),
      openCursor: () => cursorRequest(transaction, this.entries),
      index: (name) => {
        const { keyPath, multiEntry } = this.indexes.get(name);
        const rows = this.entries.flatMap((entry) => {
          const key = pathValue(entry.value, keyPath);
          return (multiEntry ? key : [key]).map((part) => ({ key: part, value: entry.value }));
        }).sort((left, right) => compare(left.key, right.key));
        return {
          get: (key) => requestFor(transaction, () => structuredClone(rows.find((row) => matches(row.key, key))?.value)),
          openCursor: (range, direction) => {
            const selected = rows.filter((row) => matches(row.key, range));
            return cursorRequest(transaction, direction === 'prev' ? selected.reverse() : selected);
          },
        };
      },
    };
    return view;
  }
}
const stores = new Map();
let version = 0;
function transactionOver() {
  const transaction = {
    pending: 0,
    objectStore: (name) => stores.get(name).bind(transaction),
    settle() {
      transaction.pending -= 1;
      queueMicrotask(() => { if (transaction.pending === 0) transaction.oncomplete?.(); });
    },
  };
  return transaction;
}
const connection = {
  objectStoreNames: { contains: (name) => stores.has(name) },
  createObjectStore(name, { keyPath } = {}) {
    stores.set(name, new Store(keyPath));
    return stores.get(name).bind(transactionOver());
  },
  transaction: () => transactionOver(),
  close() {},
};
globalThis.IDBKeyRange = KeyRange;
globalThis.indexedDB = {
  open(name, wanted) {
    const request = { result: connection, transaction: transactionOver() };
    queueMicrotask(() => {
      if (wanted > version) request.onupgradeneeded({ oldVersion: version });
      version = wanted;
      request.onsuccess();
    });
    return request;
  },
};

// A database left by the version that cached decrypted bodies in clear.
stores.set('crypto', new Store());
stores.set('messages', new Store());
stores.set('preferences', new Store());
stores.get('messages').entries.push({ key: 'old', value: { body: 'readable leftover' } });
stores.get('crypto').entries.push({ key: 'alice', value: 'device state' });
version = 1;

const { getValue } = await import('../web/storage.js');
const { MessageHistory, eraseMessageHistory, sameMessage } = await import('../web/history.js');

const ALICE = 'alice@example.com';
const BOB = 'bob@example.com';
const CAROL = 'carol@example.com';
const start = Date.parse('2026-01-01T00:00:00Z');
const sample = (number, extra = {}) => ({
  id: `wire-${number}`,
  archiveId: `archive-${number}`,
  clientMessageId: `client-${number}`,
  body: `readable body ${number}`,
  encrypted: true,
  authenticated: true,
  outgoing: false,
  failed: false,
  timestamp: new Date(start + number * 1000).toISOString(),
  senderNick: '',
  senderJid: BOB,
  attachment: null,
  ...extra,
});
const rows = () => stores.get('history').entries;
const openHistory = (account = ALICE) => new MessageHistory(account).open();

let history = await openHistory();
assert.equal(await getValue('crypto', 'alice'), 'device state', 'the upgrade must keep the OMEMO state');
assert.equal(stores.get('messages').entries.length, 0, 'the upgrade must drop message bodies stored in clear');

for (let number = 0; number < 250; number += 1) await history.append(BOB, sample(number));
await history.append(CAROL, sample(0, { body: 'from carol', senderJid: CAROL }));
assert.equal(rows().length, 251, 'the same id in two conversations is two messages');

const visible = JSON.stringify(rows().map(({ value }) => [
  value, new TextDecoder().decode(value.data), new TextDecoder().decode(value.iv),
]));
for (const secret of ['readable body', 'from carol', BOB, CAROL, 'wire-1', 'archive-1', 'client-1']) {
  assert.ok(!visible.includes(secret), `the database shows ${secret}`);
}
const keys = await getValue('preferences', `history-keys:${ALICE}`);
assert.equal(keys.seal.extractable, false, 'the history key must not be exportable');
assert.equal(keys.tag.extractable, false, 'the tag key must not be exportable');

// Paging starts at the newest message and never repeats or skips one.
const seen = [];
let page = await history.page(BOB);
while (true) {
  seen.unshift(...page.messages.map((message) => message.body));
  if (!page.more) break;
  page = await history.page(BOB, { before: page.messages[0] });
}
assert.deepEqual(seen, Array.from({ length: 250 }, (_, number) => `readable body ${number}`));

// Another copy of a stored message is recognised by any of its ids.
assert.equal((await history.find(BOB, { id: 'other', archiveId: 'archive-7' })).body, 'readable body 7');
assert.equal((await history.find(BOB, { id: 'other', clientMessageId: 'client-7', senderJid: BOB })).body, 'readable body 7');
assert.equal(await history.find(BOB, { id: 'other', clientMessageId: 'client-7', senderJid: CAROL }), null,
  'a sender must not be able to hide the message of somebody else');
assert.equal(await history.find(CAROL, { id: 'other', archiveId: 'archive-7' }), null,
  'ids of one conversation must not match another conversation');
assert.ok(!sameMessage(sample(1), sample(2, { clientMessageId: 'client-1' })),
  'two archive entries are two messages even when a client reuses its id');

// A live message learns its archive id later.
const live = sample(300, { archiveId: null });
await history.append(BOB, live);
await history.addArchiveId(BOB, live, 'archive-300');
assert.equal((await history.find(BOB, { id: 'other', archiveId: 'archive-300' })).body, 'readable body 300');
assert.equal(rows().length, 252, 'the archive id must update the stored message');

// A moved or changed record is skipped, the others stay readable.
const damaged = rows().find(({ value }) => value.at === start + 249 * 1000);
damaged.value.data = rows().find(({ value }) => value.at === start + 248 * 1000).value.data;
const { warn } = console;
console.warn = () => {};
const partial = await history.page(BOB, { limit: 3 });
console.warn = warn;
assert.deepEqual(partial.messages.map((message) => message.body), ['readable body 248', 'readable body 300']);

// The state survives signing out and is sealed as well.
history.cursor = 'archive-300';
history.updatePeer(BOB, { unread: 2 });
await history.close();
assert.equal(history.writable(), false);
await history.append(BOB, sample(400));
assert.equal(rows().length, 252, 'a closed history must not write');
history = await openHistory();
assert.equal(history.cursor, 'archive-300');
assert.deepEqual(history.peer(BOB), { kind: 'chat', unread: 2 });
assert.equal((await history.page(CAROL)).messages[0].body, 'from carol');
assert.ok(!JSON.stringify(stores.get('preferences').entries.map(({ value }) => value)).includes(BOB));

// The server delivers an invitation once, so it stays until it is answered.
const invitation = { jid: 'team@conference.example.com', from: BOB, mediated: true, reason: '', password: 'secret' };
await history.keepInvitation(invitation);
history = await openHistory();
assert.deepEqual(history.invitations(), [invitation]);
assert.ok(!JSON.stringify(stores.get('preferences').entries.map(({ value }) => value)).includes(invitation.jid));
await history.dropInvitation(invitation.jid);
await history.dropInvitation(BOB);
history = await openHistory();
assert.deepEqual(history.invitations(), []);

// Switching off deletes this account only, and the choice is remembered.
const other = await openHistory(CAROL);
await other.append(ALICE, sample(1));
await history.setEnabled(false);
assert.deepEqual(rows().map(({ value }) => value.owner), [CAROL]);
assert.equal(await getValue('preferences', `history-keys:${ALICE}`), undefined);
await history.append(BOB, sample(1));
history = await openHistory();
assert.equal(history.enabled, false);
await history.append(BOB, sample(1));
assert.equal(rows().length, 1, 'a switched off history must not write');
await history.setEnabled(true);
await history.append(BOB, sample(1));
assert.equal((await history.page(BOB)).messages.length, 1);

// Forgetting the device also works when the history was never opened.
await eraseMessageHistory(CAROL);
assert.deepEqual(rows().map(({ value }) => value.owner), [ALICE]);
assert.equal(await getValue('preferences', `history-keys:${CAROL}`), undefined);

console.log('browser message history unit checks passed');
