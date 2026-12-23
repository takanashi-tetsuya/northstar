import {
  deleteHistoryRecords, deleteValue, findHistoryRecord, getValue, putHistoryRecord,
  readHistoryRecords, setValue,
} from './storage.js?v=20261223-3';

// Readable message history for one account in this browser.
//
// OMEMO message keys work once. A message that was decrypted cannot be
// decrypted again from the server archive, and a device can never read back
// what it sent itself. The readable copy therefore has to be kept here.
//
// Every record is sealed with AES-256-GCM under a key that scripts cannot
// export. Conversations and message ids are stored as keyed tags. This is the
// same protection the OMEMO device state has: it does not help against someone
// who can run code in this browser profile. The time of a message stays
// readable, because the database orders records by it.

const VERSION = 1;
const PAGE = 100;
const FIELDS = [
  'id', 'archiveId', 'clientMessageId', 'body', 'encrypted', 'authenticated', 'trust',
  'outgoing', 'failed', 'timestamp', 'senderNick', 'senderJid', 'attachment',
];
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

function hex(buffer) {
  return [...new Uint8Array(buffer)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

function validKeys(keys) {
  return keys?.version === VERSION
    && keys.seal?.extractable === false
    && keys.seal.algorithm?.name === 'AES-GCM'
    && keys.seal.usages.includes('encrypt')
    && keys.seal.usages.includes('decrypt')
    && keys.tag?.extractable === false
    && keys.tag.algorithm?.name === 'HMAC'
    && keys.tag.usages.includes('sign');
}

async function createKeys() {
  return {
    version: VERSION,
    seal: await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
    tag: await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
  };
}

function emptyState() {
  return { cursor: null, peers: {}, invitations: {} };
}

export class MessageHistory {
  constructor(account) {
    this.account = account;
    this.enabled = false;
    this.keys = null;
    this.state = emptyState();
    this.stateWrite = null;
    this.stateChanged = false;
    this.closed = false;
  }

  keysName() { return `history-keys:${this.account}`; }

  stateName() { return `history-state:${this.account}`; }

  disabledName() { return `history-disabled:${this.account}`; }

  async open() {
    this.enabled = await getValue('preferences', this.disabledName()) !== true;
    if (!this.enabled) return this;
    const keys = await getValue('preferences', this.keysName());
    if (keys !== undefined && !validKeys(keys)) throw new Error('本机消息记录的密钥无效');
    if (keys) {
      this.keys = keys;
    } else {
      // Without the key, older records can never be opened again.
      await deleteHistoryRecords(this.account);
      await deleteValue('preferences', this.stateName());
      this.keys = await createKeys();
      await setValue('preferences', this.keysName(), this.keys);
    }
    const sealed = await getValue('preferences', this.stateName());
    if (sealed) {
      const state = await this.unseal(sealed, 'state');
      this.state = {
        cursor: typeof state.cursor === 'string' ? state.cursor : null,
        peers: state.peers && typeof state.peers === 'object' ? state.peers : {},
        invitations: state.invitations && typeof state.invitations === 'object' ? state.invitations : {},
      };
    }
    return this;
  }

  async tag(kind, ...parts) {
    const input = encoder.encode(JSON.stringify([this.account, kind, ...parts]));
    return hex(await crypto.subtle.sign('HMAC', this.keys.tag, input));
  }

  async seal(value, context) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = await crypto.subtle.encrypt({
      name: 'AES-GCM', iv, additionalData: this.context(context), tagLength: 128,
    }, this.keys.seal, encoder.encode(JSON.stringify(value)));
    return { iv, data };
  }

  async unseal({ iv, data }, context) {
    const plaintext = await crypto.subtle.decrypt({
      name: 'AES-GCM', iv, additionalData: this.context(context), tagLength: 128,
    }, this.keys.seal, data);
    return JSON.parse(decoder.decode(plaintext));
  }

  context(context) {
    return encoder.encode(JSON.stringify(['Northstar history', VERSION, this.account, context]));
  }

  // Every id under which another copy of the same message can arrive. The
  // sender is part of the client id, so nobody can hide someone else's message
  // by reusing its id.
  async messageTags(peer, { id, archiveId, clientMessageId, senderJid }) {
    const tags = [await this.tag('id', peer, id)];
    if (archiveId) tags.push(await this.tag('archive', peer, archiveId));
    if (clientMessageId) tags.push(await this.tag('client', peer, senderJid || '', clientMessageId));
    return tags;
  }

  async write(peer, message) {
    const { keys } = this;
    const [scope, tags] = await Promise.all([this.tag('peer', peer), this.messageTags(peer, message)]);
    const value = Object.fromEntries(FIELDS
      .filter((field) => message[field] !== undefined)
      .map((field) => [field, message[field]]));
    const [id] = tags;
    const at = Date.parse(message.timestamp);
    const sealed = await this.seal(value, [scope, id]);
    // The history may have been erased meanwhile.
    if (this.keys !== keys) return;
    await putHistoryRecord({
      owner: this.account,
      scope,
      id,
      at: Number.isFinite(at) ? at : Date.now(),
      tags,
      ...sealed,
    });
  }

  async read(record) {
    const message = await this.unseal(record, [record.scope, record.id]);
    return { ...message, failed: message.failed === true, archived: true };
  }

  async append(peer, message) {
    if (!this.writable()) return;
    await this.write(peer, message);
  }

  // Finds the stored copy of a message. Two archive entries with the same
  // client id are two messages, whatever the client id says.
  async find(peer, message) {
    if (!this.writable()) return null;
    for (const tag of await this.messageTags(peer, message)) {
      const record = await findHistoryRecord(tag);
      if (record?.owner !== this.account) continue;
      const stored = await this.read(record);
      if (sameMessage(stored, message)) return stored;
    }
    return null;
  }

  async addArchiveId(peer, stored, archiveId) {
    if (!this.writable() || stored.archiveId) return;
    stored.archiveId = archiveId;
    await this.write(peer, stored);
  }

  // Returns the newest page before `before`, oldest message first.
  async page(peer, { before = null, limit = PAGE } = {}) {
    if (!this.writable()) return { messages: [], more: false };
    const scope = await this.tag('peer', peer);
    const position = before && {
      at: Date.parse(before.timestamp),
      id: await this.tag('id', peer, before.id),
    };
    const records = await readHistoryRecords(this.account, scope, { before: position, limit: limit + 1 });
    const opened = await Promise.allSettled(records.slice(0, limit).map((record) => this.read(record)));
    const messages = opened.filter((result) => result.status === 'fulfilled').map((result) => result.value);
    if (messages.length < opened.length) console.warn('Skipped message records that cannot be opened');
    return { messages: messages.reverse(), more: records.length > limit };
  }

  writable() {
    return this.enabled && !this.closed && Boolean(this.keys);
  }

  get cursor() { return this.state.cursor; }

  set cursor(archiveId) {
    if (this.state.cursor === archiveId) return;
    this.state.cursor = archiveId;
    this.saveState();
  }

  peer(jid) {
    return this.state.peers[jid] || null;
  }

  peers() {
    return Object.entries(this.state.peers);
  }

  updatePeer(jid, changes) {
    const current = this.state.peers[jid] || { kind: 'chat', unread: 0 };
    const next = { ...current, ...changes };
    if (JSON.stringify(next) === JSON.stringify(this.state.peers[jid])) return;
    this.state.peers[jid] = next;
    this.saveState();
  }

  forgetPeer(jid) {
    if (!this.state.peers[jid]) return;
    delete this.state.peers[jid];
    this.saveState();
  }

  // Group invitations that still wait for an answer. The server delivers each
  // of them only once.
  invitations() { return Object.values(this.state.invitations); }

  keepInvitation(invitation) {
    this.state.invitations[invitation.jid] = invitation;
    return this.saveState();
  }

  dropInvitation(jid) {
    if (!Object.hasOwn(this.state.invitations, jid)) return undefined;
    delete this.state.invitations[jid];
    return this.saveState();
  }

  // Changes made while a write is running are written by one more round.
  saveState() {
    this.stateChanged = true;
    this.stateWrite ||= this.writeState().finally(() => { this.stateWrite = null; });
    return this.stateWrite;
  }

  async writeState() {
    // Let every change of the current turn share one write.
    await Promise.resolve();
    while (this.stateChanged && this.writable()) {
      this.stateChanged = false;
      try {
        await setValue('preferences', this.stateName(), await this.seal(this.state, 'state'));
      } catch (error) {
        console.warn('Failed to save the state of the message history', error);
        return;
      }
    }
  }

  async setEnabled(enabled) {
    if (enabled === this.enabled) return;
    if (enabled) {
      await deleteValue('preferences', this.disabledName());
      await this.open();
      return;
    }
    await setValue('preferences', this.disabledName(), true);
    await this.erase();
    this.enabled = false;
  }

  async erase() {
    await this.stateWrite;
    const keys = this.keys;
    this.keys = null;
    this.state = emptyState();
    if (!keys && !this.enabled) return;
    await deleteValue('preferences', this.keysName());
    await deleteValue('preferences', this.stateName());
    await deleteHistoryRecords(this.account);
  }

  async close() {
    await this.stateWrite;
    this.closed = true;
    this.keys = null;
  }
}

export function sameMessage(left, right) {
  if (left.id === right.id) return true;
  if (left.archiveId && right.archiveId) return left.archiveId === right.archiveId;
  return Boolean(left.clientMessageId)
    && left.clientMessageId === right.clientMessageId
    && (left.senderJid || '') === (right.senderJid || '');
}

// Removes everything this browser kept for an account, also when the history
// was never opened in this page.
export function eraseMessageHistory(account) {
  const history = new MessageHistory(account);
  history.enabled = true;
  return history.erase();
}
