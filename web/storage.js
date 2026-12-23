const DB_NAME = 'northstar-client';
const DB_VERSION = 3;
const STORES = ['crypto', 'messages', 'preferences'];
const HISTORY = 'history';

let databasePromise;

function upgrade(request, oldVersion) {
  const db = request.result;
  for (const name of STORES) {
    if (!db.objectStoreNames.contains(name)) db.createObjectStore(name);
  }
  // Version 1 cached decrypted message bodies in clear. Nothing may read them
  // back; readable history lives sealed in the store below (see history.js).
  request.transaction.objectStore('messages').clear();
  if (oldVersion < 3) {
    const history = db.createObjectStore(HISTORY, { keyPath: ['owner', 'scope', 'id'] });
    history.createIndex('byOrder', ['owner', 'scope', 'at', 'id'], { unique: true });
    history.createIndex('byTag', 'tags', { multiEntry: true });
  }
}

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    let refused = false;
    request.onupgradeneeded = (event) => upgrade(request, event.oldVersion);
    request.onblocked = () => {
      refused = true;
      reject(new Error('另一个标签页仍在使用旧版本的本机存储；请关闭它后重试'));
    };
    request.onerror = () => reject(request.error || new Error('无法打开本机安全存储'));
    request.onsuccess = () => {
      const db = request.result;
      if (refused) {
        db.close();
        return;
      }
      // Let a newer version of this client in another tab upgrade the database.
      db.onversionchange = () => {
        db.close();
        databasePromise = null;
      };
      resolve(db);
    };
  });
}

function database() {
  if (!databasePromise) {
    const opening = openDatabase();
    databasePromise = opening;
    opening.catch(() => {
      if (databasePromise === opening) databasePromise = null;
    });
  }
  return databasePromise;
}

async function transact(storeName, mode, operation) {
  const db = await database();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction(storeName, mode);
    const store = transaction.objectStore(storeName);
    let result;
    try {
      result = operation(store);
    } catch (error) {
      reject(error);
      return;
    }
    transaction.oncomplete = () => resolve(result?.result);
    transaction.onerror = () => reject(transaction.error || result?.error || new Error('本机存储操作失败'));
    transaction.onabort = () => reject(transaction.error || new Error('本机存储操作被中止'));
  });
}

export function getValue(storeName, key) {
  return transact(storeName, 'readonly', (store) => store.get(key));
}

export function setValue(storeName, key, value) {
  return transact(storeName, 'readwrite', (store) => store.put(value, key));
}

export function deleteValue(storeName, key) {
  return transact(storeName, 'readwrite', (store) => store.delete(key));
}

export function getAllValues(storeName) {
  return transact(storeName, 'readonly', (store) => store.getAll());
}

export function getAllEntries(storeName) {
  return database().then((db) => new Promise((resolve, reject) => {
    const transaction = db.transaction(storeName, 'readonly');
    const request = transaction.objectStore(storeName).openCursor();
    const entries = [];
    request.onsuccess = () => {
      const cursor = request.result;
      if (!cursor) return;
      entries.push([cursor.key, cursor.value]);
      cursor.continue();
    };
    transaction.oncomplete = () => resolve(entries);
    transaction.onerror = () => reject(transaction.error || new Error('读取本机存储失败'));
  }));
}

// History records are sealed by history.js. Only the owner account, keyed tags
// and the time that orders them are visible here.

export function putHistoryRecord(record) {
  return transact(HISTORY, 'readwrite', (store) => store.put(record));
}

export function findHistoryRecord(tag) {
  return transact(HISTORY, 'readonly', (store) => store.index('byTag').get(tag));
}

// Returns up to `limit` records older than `before`, newest first.
export function readHistoryRecords(owner, scope, { before = null, limit = 100 } = {}) {
  const upper = before ? [owner, scope, before.at, before.id] : [owner, scope, []];
  const range = IDBKeyRange.bound([owner, scope], upper, false, true);
  return database().then((db) => new Promise((resolve, reject) => {
    const transaction = db.transaction(HISTORY, 'readonly');
    const request = transaction.objectStore(HISTORY).index('byOrder').openCursor(range, 'prev');
    const records = [];
    request.onsuccess = () => {
      const cursor = request.result;
      if (!cursor || records.length >= limit) return;
      records.push(cursor.value);
      if (records.length < limit) cursor.continue();
    };
    transaction.oncomplete = () => resolve(records);
    transaction.onerror = () => reject(transaction.error || new Error('读取本机存储失败'));
  }));
}

export function deleteHistoryRecords(owner) {
  return transact(HISTORY, 'readwrite', (store) => store.delete(IDBKeyRange.bound([owner], [owner, []])));
}
