// One remote device can hold several Double Ratchet sessions with this one:
// both sides may start a conversation at the same moment, or a device may start
// again after losing its state. The vendored libomemo.js tries a message
// against each session in turn, and stepping a ratchet changes the session
// before the message is authenticated. The sessions that failed are then saved
// together with the one that worked, so a healthy session is quietly destroyed.
//
// This module shows the library one session at a time and keeps only the result
// of the session that authenticated the message.
import { ChainType, SessionCipher, SessionRecord } from './crypto/libomemo.js';

const OPEN = -1;

function newestFirst(record) {
  // getSessions() lists closed sessions from the oldest to the newest and puts
  // the open session last.
  return record.getSessions().reverse();
}

function sessionKey(record, session) {
  return Object.keys(record.sessions).find((key) => record.sessions[key] === session);
}

function receivingChains(session) {
  return Object.keys(session)
    .filter((key) => session[key]?.chainKey && session[key].chainType === ChainType.RECEIVING);
}

/** A record that holds only `key`, open, so that nothing else can change. */
function isolate(serialized, key) {
  const record = SessionRecord.deserialize(serialized);
  for (const other of Object.keys(record.sessions)) {
    if (other !== key) delete record.sessions[other];
  }
  record.sessions[key].indexInfo.closed = OPEN;
  return record.serialize();
}

/** Decrypts through `store` without letting the library save the session. */
function scopedStore(store, serialized) {
  const scoped = { updated: null };
  scoped.store = {
    getIdentityKeyPair: () => store.getIdentityKeyPair(),
    getLocalRegistrationId: () => store.getLocalRegistrationId(),
    isTrustedIdentity: (...values) => store.isTrustedIdentity(...values),
    saveIdentity: (...values) => store.saveIdentity(...values),
    loadSession: () => Promise.resolve(serialized),
    storeSession: (_address, record) => { scoped.updated = record; return Promise.resolve(); },
  };
  return scoped;
}

/**
 * Decrypts a ratchet message that is not a key exchange. The session that
 * authenticates the message becomes the open one, all others stay as they were.
 */
export async function decryptRatchetMessage(store, address, profile, bytes) {
  const name = address.toString();
  const serialized = await store.loadSession(name);
  if (!serialized) return new SessionCipher(store, address, profile).decryptWhisperMessage(bytes, 'binary');
  const record = SessionRecord.deserialize(serialized);
  const failures = [];
  for (const session of newestFirst(record)) {
    const key = sessionKey(record, session);
    const scoped = scopedStore(store, isolate(serialized, key));
    let result;
    try {
      result = await new SessionCipher(scoped.store, address, profile)
        .decryptWhisperMessage(bytes, 'binary');
    } catch (error) {
      failures.push(error);
      continue;
    }
    if (session.indexInfo.closed !== OPEN) record.archiveCurrentState();
    const [updated] = SessionRecord.deserialize(scoped.updated).getSessions();
    updated.indexInfo.closed = OPEN;
    record.updateSessionState(updated);
    await store.storeSession(name, record.serialize());
    return result;
  }
  // A repeated message is a harmless duplicate, whatever the other sessions say.
  throw failures.find((error) => error?.name === 'MessageCounterError')
    || failures[0]
    || new Error('No OMEMO session can decrypt this message');
}

/**
 * Removes sessions that the library damaged before this module existed. A
 * damaged session shows a sending chain that was replaced without ever being
 * used, or a receiving chain that belongs to a more recent session. Returns the
 * repaired record, or null when nothing usable is left.
 */
export function repairSessionRecord(serialized) {
  const record = SessionRecord.deserialize(serialized);
  const claimed = new Set();
  let removed = 0;
  let open = false;
  let newest = null;
  for (const session of newestFirst(record)) {
    const chains = receivingChains(session);
    if (session.currentRatchet.previousCounter < 0 || chains.some((chain) => claimed.has(chain))) {
      delete record.sessions[sessionKey(record, session)];
      removed += 1;
      continue;
    }
    for (const chain of chains) claimed.add(chain);
    newest ||= session;
    open ||= session.indexInfo.closed === OPEN;
  }
  if (!removed) return serialized;
  if (!newest) return null;
  if (!open) newest.indexInfo.closed = OPEN;
  return record.serialize();
}
