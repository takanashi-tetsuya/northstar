import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

process.setMaxListeners(0);
globalThis.require = createRequire(import.meta.url);
globalThis.__WASM_BASE__ = `${fileURLToPath(new URL('../web/crypto/', import.meta.url))}/`;
// The vendored Emscripten module predates Node's global fetch. Force its
// tested filesystem loader instead of attempting to fetch a Windows path.
globalThis.fetch = undefined;
globalThis.DOMParser = class DOMParser {};
globalThis.location = new URL('https://example.test/client.html');
const {
  OmemoManager,
  cryptoUtilities,
  validateEncryptedAttachmentUrl,
} = await import('../web/omemo.js');

assert.equal(
  validateEncryptedAttachmentUrl('https://example.test/uploads/final.bin'),
  'https://example.test/uploads/final.bin',
  'same-origin attachment redirect endpoint should remain authorized',
);
assert.throws(
  () => validateEncryptedAttachmentUrl('https://cdn.example.net/uploads/final.bin'),
  /跨域|cross-origin/i,
  'cross-origin HTTPS attachment redirect endpoint must be rejected',
);
const { validateTransferredOmemoState } = await import('../web/omemo-state-validation.mjs');
const { decryptRatchetMessage, repairSessionRecord } = await import('../web/omemo-sessions.js');
const {
  InMemoryStore,
  KeyHelper,
  OMEMOAddress,
  SessionBuilder,
  SessionCipher,
  SessionRecord,
  curvePubKeyToEd25519PubKey,
} = await import('../web/crypto/libomemo.js');

const PROFILE = 'urn:xmpp:omemo:2';

{
  const fragment = '00'.repeat(44);
  assert.equal(
    cryptoUtilities.parseAesGcmBody(`aesgcm://example.test/uploads/opaque.bin#${fragment}`).url,
    'https://example.test/uploads/opaque.bin',
  );
  // A cross-origin attachment must not make the message unparseable (the
  // ratchet has already advanced); the origin check runs at download time.
  const crossOrigin = cryptoUtilities.parseAesGcmBody(`aesgcm://uploads.example.net/opaque.bin#${fragment}`);
  assert.equal(crossOrigin.url, 'https://uploads.example.net/opaque.bin');
  assert.throws(
    () => validateEncryptedAttachmentUrl(crossOrigin.url),
    /跨域地址/,
    'legacy encrypted attachment metadata authorized a cross-origin fetch',
  );
  // A malformed percent-encoded file name must not throw either.
  assert.equal(
    cryptoUtilities.parseAesGcmBody(`aesgcm://example.test/uploads/bad%E0%A4%A.bin#${fragment}`).name,
    'bad%E0%A4%A.bin',
  );
  assert.equal(
    cryptoUtilities.parseAesGcmBody(`aesgcm://example.test/uploads/caf%C3%A9.bin#${fragment}`).name,
    'café.bin',
  );
}

function protobufVarint(value) {
  const encoded = [];
  let current = BigInt(value);
  do {
    let byte = Number(current & 0x7fn);
    current >>= 7n;
    if (current) byte |= 0x80;
    encoded.push(byte);
  } while (current);
  return encoded;
}

function protobufField(field, wire, value) {
  const tag = protobufVarint((field << 3) | wire);
  if (wire === 0) return [...tag, ...protobufVarint(value)];
  const bytes = value instanceof Uint8Array ? value : Uint8Array.from(value);
  return [...tag, ...protobufVarint(bytes.length), ...bytes];
}

function omemoKeyExchangeFixture({ prekey = 1, duplicatePrekey = false, identityLength = 32 } = {}) {
  const fields = [
    ...protobufField(1, 0, prekey),
    ...(duplicatePrekey ? protobufField(1, 0, 2) : []),
    ...protobufField(2, 0, 3),
    ...protobufField(3, 2, new Uint8Array(identityLength)),
    ...protobufField(4, 2, new Uint8Array(32)),
    ...protobufField(5, 2, Uint8Array.of(1)),
  ];
  return Uint8Array.from(fields);
}

cryptoUtilities.requireOmemoKeyExchangePreKey(omemoKeyExchangeFixture());
assert.throws(
  () => cryptoUtilities.requireOmemoKeyExchangePreKey(omemoKeyExchangeFixture({ prekey: 0 })),
  /one-time PreKey/,
  'an X3DH exchange without its mandatory one-time PreKey was accepted',
);
assert.throws(
  () => cryptoUtilities.requireOmemoKeyExchangePreKey(omemoKeyExchangeFixture({ duplicatePrekey: true })),
  /repeats required field/,
  'a duplicated OMEMO key-exchange field was accepted',
);
assert.throws(
  () => cryptoUtilities.requireOmemoKeyExchangePreKey(omemoKeyExchangeFixture({ identityLength: 31 })),
  /required key material/,
  'an invalid OMEMO key-exchange identity key length was accepted',
);
const stripCurvePrefix = (buffer) => (buffer.byteLength === 33 ? buffer.slice(1) : buffer);

function managerFor(account = 'alice@example.test') {
  const manager = new OmemoManager({}, account);
  manager.state = {
    identities: {},
    trustDecisions: {},
    pendingTrustMessages: [],
    lastTrustTimestamps: {},
    sessions: {},
  };
  manager.store = { persist: async () => {} };
  // Without devices of the older protocol version, unless a test adds some.
  manager.fetchAxolotlDeviceIds = async () => [];
  return manager;
}

function encodedPair(pair) {
  const encode = (value) => btoa(String.fromCharCode(...new Uint8Array(value)));
  return { pubKey: encode(pair.pubKey), privKey: encode(pair.privKey) };
}

async function persistedStateFixture({ recoveryTransfer } = {}) {
  const identity = await KeyHelper.generateIdentityKeyPair();
  const signed = await KeyHelper.generateSignedPreKey(identity, 1, PROFILE);
  const prekey = await KeyHelper.generatePreKey(1);
  const encode = (value) => btoa(String.fromCharCode(...new Uint8Array(value)));
  return {
    version: 5,
    deviceId: 701,
    deviceIdExpanded: true,
    identityKeyPair: encodedPair(identity),
    signedPreKey: {
      id: signed.keyId,
      keyPair: encodedPair(signed.keyPair),
      signature: encode(signed.signature),
      createdAt: new Date().toISOString(),
    },
    oldSignedPreKeys: [],
    prekeys: { 1: encodedPair(prekey.keyPair) },
    retiredPrekeys: {},
    identities: {},
    trustDecisions: {},
    pendingTrustMessages: [],
    lastTrustTimestamps: {},
    sessions: {},
    nextPreKeyId: 2,
    ...(recoveryTransfer ? { recoveryTransfer } : {}),
  };
}

{
  // A legacy plaintext record must become one authenticated IndexedDB value
  // before recovery authority is contacted. If the network then fails or the
  // tab crashes, the next process can only reopen the sealed record.
  const account = 'legacy@example.test';
  const legacy = await persistedStateFixture({
    recoveryTransfer: {
      transferId: '123e4567-e89b-42d3-a456-426614174000',
      role: 'source',
      generation: 1,
      packageSha256: 'a'.repeat(64),
      phase: 'server-prepared',
      pollSecret: 'A'.repeat(43),
      baselineGeneration: 0,
    },
  });
  const wrappingKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  const events = [];
  let durableRecord = legacy;
  await cryptoUtilities.replaceLegacyPlaintextState(
    account,
    legacy,
    wrappingKey,
    async (store, key, sealed) => {
      assert.equal(store, 'crypto');
      assert.equal(key, account);
      assert.equal(sealed.sealedVersion, 1);
      events.push('sealed-write');
      durableRecord = sealed;
    },
  );
  await assert.rejects((async () => {
    events.push('authority-network');
    throw new Error('simulated recovery authority outage');
  })(), /simulated recovery authority outage/);
  assert.deepEqual(events, ['sealed-write', 'authority-network']);
  assert.equal(durableRecord.sealedVersion, 1, 'network failure restored the plaintext legacy record');
  const reopened = await cryptoUtilities.unsealState(account, durableRecord, wrappingKey);
  assert.deepEqual(reopened, legacy, 'a crash after sealing could not reopen the migrated OMEMO state');
  assert.equal(cryptoUtilities.validatePersistedOmemoState(reopened), reopened);

  let invalidWrite = false;
  await assert.rejects(
    cryptoUtilities.replaceLegacyPlaintextState(
      account,
      { ...legacy, prekeys: {} },
      wrappingKey,
      async () => { invalidWrite = true; },
    ),
    /prekey count is invalid/i,
  );
  assert.equal(invalidWrite, false, 'malformed plaintext state was sealed before validation');
}

{
  const manager = managerFor();
  manager.state.deviceId = 1;
  const fetches = [];
  manager.fetchDeviceIds = async (jid, useCache) => {
    fetches.push([jid, useCache]);
    return jid === 'alice@example.test' ? [1, 2] : [3];
  };
  manager.fetchBundle = async (jid, id) => ({ jid, id, identityKey: 'unused' });
  manager.identityState = () => ({ trustState: 'verified' });
  manager.ensureSession = async () => {};
  const selection = await manager.devicesForChat('bob@example.test', { refresh: true });
  assert.deepEqual(fetches, [
    ['bob@example.test', false],
    ['alice@example.test', false],
  ], 'outbound device selection did not refresh the peer and own endpoint lists together');
  assert.deepEqual(selection.bundles.map(({ jid, id }) => [jid, id]), [
    ['bob@example.test', 3],
    ['alice@example.test', 2],
  ]);
}

{
  // An own device that never had keys does not stop a message, and one whose
  // accepted keys are gone does.
  const manager = managerFor();
  manager.state.deviceId = 1;
  manager.state.axolotl = { identities: {}, trustDecisions: {}, sessions: {} };
  manager.fetchDeviceIds = async (jid) => (jid === 'alice@example.test' ? [1, 2] : [3]);
  manager.fetchAxolotlDeviceIds = async (jid) => (jid === 'alice@example.test' ? [4] : []);
  manager.fetchAxolotlBundle = async (jid, id) => ({ jid, id, axolotl: true, identityKey: 'unused' });
  const missing = () => Object.assign(new Error('item-not-found'), { keyless: true });
  manager.fetchBundle = async (jid, id) => {
    if (jid === 'alice@example.test') throw missing();
    return { jid, id, identityKey: 'unused' };
  };
  manager.identityState = () => ({ trustState: 'verified' });
  const selected = async () => (await manager.devicesForChat('bob@example.test', {
    refresh: true, establishSessions: false,
  })).bundles.map(({ jid, id, axolotl = false }) => [jid, id, axolotl]);
  const expected = [['bob@example.test', 3, false], ['alice@example.test', 4, true]];
  assert.deepEqual(await selected(), expected);
  // Device 2 is no longer one from the start.
  assert.equal(manager.awaitsConfirmation(manager.state, 'alice@example.test.2'), true);
  assert.equal(manager.awaitsConfirmation(manager.state.axolotl, 'alice@example.test.4'), false);
  assert.deepEqual(await selected(), expected);
  manager.state.trustDecisions['alice@example.test.2'] = { identity: 'old', state: 'tofu', accepted: true };
  await assert.rejects(selected(), /alice@example\.test#2/);
}

{
  // Two newly-created resources can both read an empty device list before
  // either publishes. Every convergence round must bypass cache, merge the
  // latest server value, publish, and confirm so last-writer-wins does not
  // strand either valid bundle.
  let serverIds = [];
  const firstReaders = [];
  const cacheArguments = [];
  const managers = [101, 202].map((deviceId) => {
    const manager = managerFor();
    manager.state.deviceId = deviceId;
    let firstRead = true;
    manager.fetchDeviceIds = async (_jid, useCache) => {
      cacheArguments.push(useCache);
      if (firstRead) {
        firstRead = false;
        await new Promise((resolve) => {
          firstReaders.push(resolve);
          if (firstReaders.length === 2) firstReaders.splice(0).forEach((release) => release());
        });
        return [];
      }
      return [...serverIds];
    };
    manager.publishDeviceList = async (ids) => { serverIds = [...ids]; };
    manager.deviceAnnouncementDelay = async () => {};
    return manager;
  });
  const confirmations = await Promise.all(managers.map((manager) => manager.ensureDeviceAnnouncement([])));
  assert.deepEqual(serverIds, [101, 202], 'concurrent device-list publications did not converge');
  assert(confirmations[0].includes(101) && confirmations[1].includes(202));
  assert(cacheArguments.every((useCache) => useCache === false), 'a convergence read used the PEP cache');
}

{
  // A sender must repair a list overwrite before selecting recipients. It may
  // only do so while its own public bundle still exists; intentional remote
  // retirement is handled separately and must not be resurrected.
  const manager = managerFor();
  manager.state.deviceId = 7;
  let ownServerIds = [8];
  manager.fetchDeviceIds = async (jid, useCache) => {
    assert.equal(useCache, false);
    return jid === 'alice@example.test' ? [...ownServerIds] : [9];
  };
  manager.publishDeviceList = async (ids) => { ownServerIds = [...ids]; };
  manager.deviceAnnouncementDelay = async () => {};
  manager.deviceRetirementGrace = async () => {};
  manager.fetchBundle = async (jid, id) => ({ jid, id, identityKey: 'unused' });
  manager.identityState = () => ({ trustState: 'verified' });
  const selection = await manager.devicesForChat('bob@example.test', {
    refresh: true,
    establishSessions: false,
  });
  assert.deepEqual(ownServerIds, [7, 8], 'send preflight failed to reannounce the current device');
  assert.deepEqual(selection.bundles.map(({ jid, id }) => [jid, id]), [
    ['bob@example.test', 9],
    ['alice@example.test', 8],
  ]);
}

{
  // Account-wide retirement publishes the shortened list before retracting
  // the bundle. A send in that bounded window must wait, force-refresh, and
  // observe the missing bundle instead of resurrecting the retired device.
  const manager = managerFor();
  manager.state.deviceId = 7;
  let bundleExists = true;
  let announcementCalls = 0;
  manager.deviceRetirementGrace = async () => { bundleExists = false; };
  manager.fetchDeviceIds = async (_jid, useCache) => {
    assert.equal(useCache, false);
    return [8];
  };
  manager.fetchBundle = async () => {
    if (!bundleExists) throw new Error('item-not-found');
    return { jid: manager.account, id: 7, identityKey: 'unused' };
  };
  manager.ensureDeviceAnnouncement = async () => {
    announcementCalls += 1;
    return [7, 8];
  };
  let retiredDevice = null;
  manager.completeRemoteRetirement = async (deviceId) => { retiredDevice = deviceId; };
  await assert.rejects(
    manager.ensureOwnDeviceForSend([8]),
    (error) => error?.code === 'OMEMO_DEVICE_RETIRED' && error.deviceId === 7,
  );
  assert.equal(retiredDevice, 7, 'send-time retirement did not invoke local key erasure');
  assert.equal(announcementCalls, 0, 'send-time retirement resurrected a removed device');
}

{
  // Exercise the vendored OMEMO:2 implementation itself: authenticated X3DH
  // with a mandatory one-time prekey, both ratchet directions, skipped-key
  // delivery, duplicate rejection, and ciphertext authentication.
  const aliceStore = new InMemoryStore();
  const bobStore = new InMemoryStore();
  const aliceIdentity = await KeyHelper.generateIdentityKeyPair();
  const bobIdentity = await KeyHelper.generateIdentityKeyPair();
  const bobSigned = await KeyHelper.generateSignedPreKey(bobIdentity, 1, PROFILE);
  const bobPrekey = await KeyHelper.generatePreKey(1);
  aliceStore.put('identityKey', aliceIdentity);
  aliceStore.put('registrationId', 101);
  bobStore.put('identityKey', bobIdentity);
  bobStore.put('registrationId', 202);
  bobStore.storeSignedPreKey(bobSigned.keyId, bobSigned.keyPair);
  bobStore.storePreKey(bobPrekey.keyId, bobPrekey.keyPair);

  const bobAddress = new OMEMOAddress('bob@example.test', 202);
  await new SessionBuilder(aliceStore, bobAddress, PROFILE).processPreKey({
    registrationId: 202,
    identityKey: await curvePubKeyToEd25519PubKey(bobIdentity.pubKey),
    signedPreKey: {
      keyId: bobSigned.keyId,
      publicKey: stripCurvePrefix(bobSigned.keyPair.pubKey),
      signature: bobSigned.signature,
    },
    preKey: { keyId: bobPrekey.keyId, publicKey: stripCurvePrefix(bobPrekey.keyPair.pubKey) },
  });
  const first = await new SessionCipher(aliceStore, bobAddress, PROFILE).encrypt('first');
  assert.equal(first.kex, true, 'the first OMEMO:2 message must carry a prekey exchange');
  cryptoUtilities.requireOmemoKeyExchangePreKey(first.body);
  const aliceAddress = new OMEMOAddress('alice@example.test', 101);
  const bobCipher = new SessionCipher(bobStore, aliceAddress, PROFILE);
  assert.equal(
    new TextDecoder().decode((await bobCipher.decryptPreKeyWhisperMessage(first.body, 'binary')).plaintext),
    'first',
  );
  assert.equal(await bobStore.loadPreKey(bobPrekey.keyId), undefined, 'the used one-time prekey must be consumed');
  const serializedSession = await aliceStore.loadSession(bobAddress.toString());
  const aliceSigned = await KeyHelper.generateSignedPreKey(aliceIdentity, 1, PROFILE);
  const alicePrekey = await KeyHelper.generatePreKey(1);
  const encode = (value) => btoa(String.fromCharCode(...new Uint8Array(value)));
  const pair = (value) => ({ pubKey: encode(value.pubKey), privKey: encode(value.privKey) });
  const transferred = {
    version: 5,
    deviceId: 101,
    deviceIdExpanded: true,
    identityKeyPair: pair(aliceIdentity),
    signedPreKey: {
      id: 1,
      keyPair: pair(aliceSigned.keyPair),
      signature: encode(aliceSigned.signature),
      createdAt: new Date().toISOString(),
    },
    oldSignedPreKeys: [],
    prekeys: { 1: pair(alicePrekey.keyPair) },
    retiredPrekeys: {},
    identities: {},
    trustDecisions: {},
    pendingTrustMessages: [],
    lastTrustTimestamps: {},
    sessions: { [bobAddress.toString()]: serializedSession },
    nextPreKeyId: 2,
  };
  const sessionAdapter = (serialized) => {
    const record = SessionRecord.deserialize(serialized);
    return { canonical: record.serialize(), ratchets: record.getSessions() };
  };
  assert.equal(validateTransferredOmemoState(transferred, 101, sessionAdapter), transferred,
    'a real non-empty pinned-libomemo SessionRecord was rejected');
  assert.throws(() => validateTransferredOmemoState(transferred, 101, (serialized) => {
    const decoded = sessionAdapter(serialized);
    decoded.ratchets[0].currentRatchet.rootKey = new ArrayBuffer(0);
    return decoded;
  }), /root key.*invalid key material/i, 'zero-length required ratchet key material was accepted');
  const invalidTrust = { ...transferred, trustDecisions: {
    [bobAddress.toString()]: { state: 'verified', updatedAt: 'not-a-time', accepted: 'yes' },
  } };
  assert.throws(() => validateTransferredOmemoState(invalidTrust, 101, sessionAdapter), /trust accepted is invalid/i,
    'malformed trust-decision types were accepted');

  const reply = await bobCipher.encrypt('reply');
  assert.equal(reply.kex, false);
  const aliceCipher = new SessionCipher(aliceStore, bobAddress, PROFILE);
  assert.equal(new TextDecoder().decode((await aliceCipher.decryptWhisperMessage(reply.body, 'binary')).plaintext), 'reply');

  const delayed = await Promise.all(['one', 'two', 'three'].map((value) => aliceCipher.encrypt(value)));
  assert.equal(new TextDecoder().decode((await bobCipher.decryptWhisperMessage(delayed[2].body, 'binary')).plaintext), 'three');
  assert.equal(new TextDecoder().decode((await bobCipher.decryptWhisperMessage(delayed[0].body, 'binary')).plaintext), 'one');
  assert.equal(new TextDecoder().decode((await bobCipher.decryptWhisperMessage(delayed[1].body, 'binary')).plaintext), 'two');
  await assert.rejects(bobCipher.decryptWhisperMessage(delayed[1].body, 'binary'), (error) => error.name === 'MessageCounterError');

  const tampered = await aliceCipher.encrypt('authenticated');
  const tamperedBytes = Uint8Array.from(tampered.body, (character) => character.charCodeAt(0));
  tamperedBytes[tamperedBytes.length - 1] ^= 1;
  const tamperedBody = String.fromCharCode(...tamperedBytes);
  await assert.rejects(bobCipher.decryptWhisperMessage(tamperedBody, 'binary'));
  assert.equal(
    new TextDecoder().decode((await bobCipher.decryptWhisperMessage(tampered.body, 'binary')).plaintext),
    'authenticated',
    'a failed authentication attempt must not corrupt or reset the ratchet',
  );
}

{
  const manager = managerFor();
  const events = [];
  await Promise.all([
    manager.withSessionOperation('bob@example.test.7', async () => {
      events.push('first:start');
      await new Promise((resolve) => setTimeout(resolve, 20));
      events.push('first:end');
    }),
    manager.withSessionOperation('bob@example.test.7', async () => events.push('second')),
  ]);
  assert.deepEqual(events, ['first:start', 'first:end', 'second']);

  await assert.rejects(manager.withSessionOperation('bob@example.test.7', async () => {
    throw new Error('expected failure');
  }), /expected failure/);
  await manager.withSessionOperation('bob@example.test.7', async () => events.push('after-failure'));
  assert.equal(events.at(-1), 'after-failure');
}

{
  const manager = managerFor();
  let finishOperation;
  let released = false;
  const operation = new Promise((resolve) => { finishOperation = resolve; });
  manager.sessionOperations.set('bob@example.test.7', operation);
  manager.store.flush = async () => {};
  manager.releaseStateLock = () => { released = true; };
  const teardown = manager.destroy();
  assert.notEqual(manager.state, null, 'teardown must not invalidate state used by an in-flight ratchet');
  assert.equal(released, false, 'the exclusive state lock must stay held during teardown');
  finishOperation();
  await teardown;
  assert.equal(manager.state, null);
  assert.equal(released, true);
}

{
  const manager = managerFor();
  let captured;
  manager.encrypt = async (peer, body, options) => {
    captured = { peer, body, ...options };
    return { xml: '<encrypted/>', failures: [] };
  };
  await manager.encryptOptOut('bob@example.test', 'server archive requested');
  assert.equal(captured.peer, 'bob@example.test');
  assert.equal(captured.body, '');
  assert.match(captured.contentXml, /<opt-out xmlns='urn:xmpp:omemo:2'><reason>server archive requested<\/reason><\/opt-out>/);
  await assert.rejects(manager.encryptOptOut('bob@example.test', 'x'.repeat(1025)), /too long/);
}

{
  const manager = managerFor();
  const identity = Buffer.alloc(32).toString('base64');
  manager.fetchDeviceIds = async () => [8];
  manager.fetchBundle = async (jid, id) => ({ jid, id, identityKey: identity });
  manager.state.trustDecisions['bob@example.test.8'] = {
    identity,
    state: 'distrusted',
    updatedAt: new Date(Date.now() - 10_000).toISOString(),
  };

  await manager.applyTrustMessage(
    'bob@example.test.7',
    new Date(Date.now() - 2000).toISOString(),
    [{ jid: 'mallory@example.test', entries: [{ identity, state: 'verified' }] }],
    true,
  );
  assert.equal(manager.state.trustDecisions['mallory@example.test.8'], undefined,
    'a contact endpoint must not authenticate a third-party account');

  await manager.applyTrustMessage(
    'bob@example.test.7',
    new Date(Date.now() - 1000).toISOString(),
    [{ jid: 'bob@example.test', entries: [{ identity, state: 'verified' }] }],
    true,
  );
  assert.equal(manager.state.trustDecisions['bob@example.test.8'].state, 'distrusted',
    'ATM must not overwrite a manual local decision');

  await assert.rejects(manager.applyTrustMessage(
    'bob@example.test.7',
    new Date(Date.now() + 10 * 60 * 1000).toISOString(),
    [{ jid: 'bob@example.test', entries: [{ identity, state: 'verified' }] }],
    true,
  ), /too far in the future/);

  manager.state.trustDecisions['bob@example.test.8'] = {
    identity,
    state: 'verified',
    updatedAt: new Date(Date.now() - 500).toISOString(),
  };
  await manager.applyTrustMessage(
    'bob@example.test.7',
    new Date().toISOString(),
    [{ jid: 'bob@example.test', entries: [{ identity, state: 'distrusted' }] }],
    true,
  );
  assert.equal(manager.state.trustDecisions['bob@example.test.8'].state, 'distrusted',
    'an authenticated revocation must fail closed even after a manual verification');

  await assert.rejects(manager.applyTrustMessage(
    'bob@example.test.7',
    new Date().toISOString(),
    [{
      jid: 'bob@example.test',
      entries: Array.from({ length: 8193 }, () => ({ identity, state: 'verified' })),
    }],
    false,
  ), /safety limit/);

  const pending = Array.from({ length: 70 }, (_, index) => ({
    senderAddress: `bob@example.test.${index + 1}`,
    timestamp: new Date(Date.now() - (70 - index) * 1000).toISOString(),
    owners: [{ jid: 'bob@example.test', entries: [{ identity, state: 'verified' }] }],
  }));
  assert.equal(manager.trimPendingTrustMessages(pending).length, 64,
    'pending trust replay state must have a hard message limit');
}

{
  const manager = managerFor();
  manager.ready = true;
  const newOwnIdentity = Buffer.alloc(32, 4).toString('base64');
  const oldOwnIdentity = Buffer.alloc(32, 5).toString('base64');
  const contactIdentity = Buffer.alloc(32, 6).toString('base64');
  manager.verifiedIdentityMap = async () => new Map([
    ['alice@example.test', new Set([oldOwnIdentity, newOwnIdentity])],
    ['bob@example.test', new Set([contactIdentity])],
  ]);
  const sent = [];
  manager.sendTrustMessage = async (target, owners) => sent.push({ target, owners });
  manager.scheduleTrustPropagation('alice@example.test', newOwnIdentity, 'verified');
  await manager.trustFanout;
  const contactMessage = sent.find(({ target }) => target === 'bob@example.test');
  assert.deepEqual(contactMessage.owners, [{
    jid: 'alice@example.test',
    entries: [{ identity: newOwnIdentity, state: 'verified' }],
  }], 'ATM must not disclose unrelated trust decisions to a contact');
  assert(sent.find(({ target }) => target === 'alice@example.test').owners.length > 1,
    'authenticated own endpoints should receive the complete catch-up trust graph');
}

{
  const manager = managerFor();
  const identity = Buffer.alloc(32, 1).toString('base64');
  const bundle = { jid: 'bob@example.test', id: 9, identityKey: identity };
  assert.equal(manager.identityState(bundle).trustState, 'untrusted');
  manager.state.identities['bob@example.test.9'] = identity;
  manager.state.trustDecisions['bob@example.test.9'] = {
    identity,
    state: 'tofu',
    accepted: false,
  };
  assert.equal(manager.identityState(bundle).trustState, 'untrusted');
  manager.state.trustDecisions['bob@example.test.9'].accepted = true;
  assert.equal(manager.identityState(bundle).trustState, 'tofu');
  manager.state.trustDecisions['bob@example.test.9'].state = 'verified';
  assert.equal(manager.identityState(bundle).trustState, 'verified');
  assert.equal(manager.identityState({ ...bundle, identityKey: Buffer.alloc(32, 2).toString('base64') }).trustState, 'changed');
}

{
  // Trust on first use: automatic until one device of the owner is verified,
  // and never for a key that contradicts an earlier decision.
  const manager = managerFor();
  let persists = 0;
  manager.store = { persist: async () => { persists += 1; } };
  manager.devicesOf = async () => [];
  const key = (fill) => Buffer.alloc(32, fill).toString('base64');
  const bundle = (id, fill, jid = 'bob@example.test') => ({ jid, id, identityKey: key(fill) });
  const trust = async (...args) => (await manager.acceptFirstUse(bundle(...args))).trustState;

  assert.equal(await trust(1, 1), 'tofu', 'the first key of a contact device needs no question');
  assert.equal(manager.identityState(bundle(1, 1)).trustState, 'tofu');
  assert.equal(manager.state.trustDecisions['bob@example.test.1'].automatic, true);
  assert.equal(persists, 1);
  assert.equal(await trust(1, 1), 'tofu');
  assert.equal(persists, 1, 'an accepted device is not written again');
  assert.equal(await trust(1, 2), 'changed', 'a changed key must never be accepted automatically');
  assert.equal(manager.state.identities['bob@example.test.1'], key(1));

  manager.state.trustDecisions['bob@example.test.2'] = { identity: key(3), state: 'distrusted' };
  assert.equal(await trust(2, 3), 'distrusted');
  assert.equal(await trust(2, 4), 'untrusted',
    'a new key under a distrusted device id must not be accepted automatically');

  manager.state.identities['bob@example.test.3'] = key(5);
  manager.state.trustDecisions['bob@example.test.3'] = { identity: key(5), state: 'tofu' };
  await manager.acceptFirstMessage(manager.state, 'bob@example.test.3');
  assert.equal(manager.identityState(bundle(3, 5)).trustState, 'tofu', 'a device that writes first is accepted');

  manager.state.trustDecisions['bob@example.test.1'].state = 'verified';
  assert.equal(await trust(4, 6), 'untrusted', 'a verified contact must not gain devices silently');
  manager.state.identities['bob@example.test.5'] = key(7);
  manager.state.trustDecisions['bob@example.test.5'] = { identity: key(7), state: 'tofu' };
  await manager.acceptFirstMessage(manager.state, 'bob@example.test.5');
  assert.equal(manager.identityState(bundle(5, 7)).trustState, 'untrusted',
    'a new device must not gain trust from a verified contact by writing first');
  assert.equal(manager.identityState(bundle(3, 5)).trustState, 'tofu', 'devices accepted earlier stay accepted');
  assert.equal(await trust(6, 8, 'carol@example.test'), 'tofu', 'verification of one contact concerns only that contact');

  // A decision made while the device lists are read counts.
  const dave = 'dave@example.test.9';
  manager.state.identities[dave] = key(9);
  manager.state.trustDecisions[dave] = { identity: key(9), state: 'tofu' };
  manager.devicesOf = async () => { manager.state.trustDecisions[dave] = { identity: key(9), state: 'distrusted' }; };
  await manager.acceptFirstMessage(manager.state, dave);
  assert.equal(manager.state.trustDecisions[dave].state, 'distrusted', 'a first message overrode the decision of the user');
}

{
  // The memory of known devices has a limit, and what falls out of it can only
  // become a new device again.
  const manager = managerFor();
  const own = 'alice@example.test';
  manager.store = { persist: async () => {} };
  manager.noteDevices(own, []);
  assert.deepEqual(manager.state.knownDevices, { [own]: {} }, 'an account without other devices has seen its first list');
  manager.noteDevices('bob@example.test', []);
  assert.equal(manager.state.knownDevices['bob@example.test'], undefined);
  for (let round = 0; round < 5; round += 1) {
    manager.noteDevices(own, Array.from({ length: 512 }, (_, index) => 1 + round * 512 + index));
  }
  const known = manager.state.knownDevices[own];
  assert.ok(Object.keys(known).length <= 1024 && known[2560] && !known[2560].initial);
  assert.equal(manager.awaitsConfirmation(manager.state, `${own}.1`), true);
  manager.retiring = true;
  manager.noteDevices(own, [9999]);
  assert.equal(manager.state.knownDevices[own][9999], undefined, 'a removed device writes nothing any more');
}

{
  // An old device on the first list without keys is not trusted when somebody
  // publishes keys under its id later. One with keys keeps its start.
  const manager = managerFor();
  const own = 'alice@example.test';
  let persists = 0;
  manager.state.deviceId = 7;
  manager.state.axolotl = { identities: {}, trustDecisions: {}, sessions: {} };
  manager.store = { persist: async () => { persists += 1; } };
  manager.noteDevices(own, [8, 9]);
  persists = 0;
  const identity = Buffer.alloc(33, 9);
  identity[0] = 5;
  const published = { 9: { jid: own, id: 9, axolotl: true, identityKey: identity.toString('base64') } };
  manager.fetchAxolotlBundle = async (_, id) => published[id] || null;
  const listed = [8, 9].map((id) => ({ jid: own, id, axolotl: true }));
  assert.equal(manager.awaitsConfirmation(manager.keysOf(true), `${own}.8`), false);
  const devices = await manager.inspectListed(listed);
  assert.deepEqual(devices.map(({ id, trustState }) => [id, trustState]), [[9, 'tofu']]);
  assert.equal(manager.awaitsConfirmation(manager.keysOf(true), `${own}.8`), true);
  assert.equal(manager.awaitsConfirmation(manager.keysOf(true), `${own}.9`), false);
  assert.ok(persists > 0, 'the end of the start must be stored');
  persists = 0;
  await manager.settleKeylessDevices(listed);
  assert.equal(persists, 0, 'a settled device must not be stored again and again');

  // The same in the current version, where missing keys are an error. No
  // answer says nothing about the keys.
  const answers = {
    11: () => { throw new Error('item-not-found'); },
    // An answer without items.
    12: () => ({ getElementsByTagNameNS: () => [{ children: [] }] }),
    13: () => { throw new Error('XMPP 请求超时'); },
  };
  const ids = Object.keys(answers).map(Number);
  manager.xmpp = { getPep: async (_, __, id) => answers[id]() };
  manager.state.knownDevices = {};
  manager.noteDevices(own, ids);
  const current = await manager.inspectListed(ids.map((id) => ({ jid: own, id, axolotl: false })));
  assert.deepEqual(current.map(({ id, trusted }) => [id, trusted]), ids.map((id) => [id, false]));
  assert.deepEqual(
    ids.map((id) => manager.awaitsConfirmation(manager.keysOf(false), `${own}.${id}`)),
    [true, true, false],
  );
}

{
  // Device provisioning publishes a healthy reserve instead of the protocol
  // minimum, and replenishment must never reuse a still-retained one-time key.
  const manager = managerFor();
  let persists = 0;
  manager.state = {
    deviceId: 700,
    identityKeyPair: null,
    signedPreKey: null,
    oldSignedPreKeys: [],
    prekeys: {},
    retiredPrekeys: {},
    nextPreKeyId: 101,
    identities: {},
    trustDecisions: {},
    sessions: {},
  };
  manager.store = { persist: async () => { persists += 1; } };
  await manager.provision();
  assert.equal(Object.keys(manager.state.prekeys).length, 100);
  assert.equal(new Set(Object.keys(manager.state.prekeys)).size, 100);
  assert.equal(Buffer.from(manager.state.signedPreKey.signature, 'base64').byteLength, 64);

  const retired = manager.state.prekeys['1'];
  manager.state.retiredPrekeys['1'] = {
    keyPair: retired,
    retiredAt: new Date().toISOString(),
  };
  delete manager.state.prekeys['1'];
  for (let id = 2; id <= 26; id += 1) delete manager.state.prekeys[String(id)];
  manager.state.nextPreKeyId = 1;
  assert.equal(await manager.ensurePrekeys(), true);
  assert.equal(Object.keys(manager.state.prekeys).length, 100);
  assert.equal(manager.state.prekeys['1'], undefined, 'a retained one-time prekey was reused');
  assert.equal(manager.state.retiredPrekeys['1'].keyPair, retired);

  const oldSigned = manager.state.signedPreKey;
  oldSigned.createdAt = new Date(Date.now() - 31 * 24 * 60 * 60 * 1000).toISOString();
  assert.equal(await manager.rotateSignedPreKeyIfNeeded(), true);
  assert.notEqual(manager.state.signedPreKey.id, oldSigned.id);
  assert(manager.state.oldSignedPreKeys.some(({ id }) => id === oldSigned.id));
  assert.equal(await manager.rotateSignedPreKeyIfNeeded(), false, 'a fresh signed prekey rotated again');
  assert(persists >= 3, 'lifecycle changes were not durably staged');
}

{
  // Removing another endpoint must first remove it from the account device
  // list, retract its public bundle, remember a fail-closed distrust decision,
  // and invalidate sessions with the account's other endpoints.
  const manager = managerFor();
  const identity = Buffer.alloc(32, 9).toString('base64');
  manager.ready = true;
  manager.state.deviceId = 7;
  manager.state.sessions = {
    'alice@example.test.8': { ratchet: true },
    'bob@example.test.9': { ratchet: true },
  };
  let publishedIds = [7, 8];
  manager.fetchDeviceIds = async () => [...publishedIds];
  manager.fetchBundle = async (jid, id) => ({ jid, id, identityKey: identity });
  const calls = [];
  manager.publishDeviceList = async (ids) => {
    publishedIds = [...ids];
    calls.push(['list', ids]);
  };
  manager.xmpp = { retractPep: async (node, id) => calls.push(['retract', node, id]) };
  manager.store = {
    persist: async () => {},
    removeAllSessions: async (prefix) => {
      calls.push(['sessions', prefix]);
      for (const address of Object.keys(manager.state.sessions)) {
        if (address.startsWith(prefix)) delete manager.state.sessions[address];
      }
    },
  };
  await manager.retireOtherOwnDevice(8);
  assert.deepEqual(calls[0], ['list', [7]]);
  assert.deepEqual(calls[1].slice(0, 2), ['retract', 'urn:xmpp:omemo:2:bundles']);
  assert.deepEqual(calls[2], ['sessions', 'alice@example.test.']);
  assert.equal(manager.state.trustDecisions['alice@example.test.8'].state, 'distrusted');
  assert.equal(manager.state.sessions['alice@example.test.8'], undefined);
  assert.deepEqual(manager.state.sessions['bob@example.test.9'], { ratchet: true });
}

{
  // A stale device whose bundle disappeared must remain removable. The
  // address-level distrust tombstone also rejects later inbound traffic from
  // that retired id until the user explicitly reviews it again.
  const manager = managerFor();
  manager.state.deviceId = 7;
  let staleIds = [7, 8];
  manager.fetchDeviceIds = async () => [...staleIds];
  manager.fetchBundle = async () => { throw new Error('item-not-found'); };
  let removedSessions = false;
  manager.publishDeviceList = async (ids) => {
    assert.deepEqual(ids, [7]);
    staleIds = [...ids];
  };
  manager.xmpp = { retractPep: async () => {} };
  manager.store = {
    removeAllSessions: async () => { removedSessions = true; },
  };
  await manager.retireOtherOwnDevice(8);
  assert.equal(manager.state.trustDecisions['alice@example.test.8'].state, 'distrusted');
  assert.equal(manager.state.trustDecisions['alice@example.test.8'].identity, undefined);
  assert.equal(removedSessions, true);
  await assert.rejects(manager.retireOtherOwnDevice(0), /超出允许范围/);
  await assert.rejects(manager.retireOtherOwnDevice(0x80000000), /超出允许范围/);
}

{
  // Self-retirement is intentionally fail closed: publication and public
  // bundle removal complete before the manager stops accepting new sends.
  const manager = managerFor();
  manager.ready = true;
  manager.state.deviceId = 7;
  let ownIds = [4, 7, 9];
  manager.fetchDeviceIds = async () => [...ownIds];
  const calls = [];
  manager.publishDeviceList = async (ids) => {
    ownIds = [...ids];
    calls.push(['list', ids]);
  };
  manager.xmpp = { retractPep: async (node, id) => calls.push(['retract', node, id]) };
  await manager.retireOwnDevice();
  assert.deepEqual(calls[0], ['retract', 'eu.siacs.conversations.axolotl.bundles:7', 'current']);
  assert.deepEqual(calls[1], ['list', [4, 9]]);
  assert.equal(calls[2][2], '7');
  assert.equal(manager.ready, false);
  assert.equal(manager.retiring, true);
}

{
  // Both devices start a conversation at the same moment, so each holds two
  // sessions for the other. A message that belongs to the closed one must not
  // damage the open one, which the library alone would do.
  const device = async (id) => {
    const ownKeys = await KeyHelper.generateIdentityKeyPair();
    const signed = await KeyHelper.generateSignedPreKey(ownKeys, 1, PROFILE);
    const prekey = await KeyHelper.generatePreKey(1);
    const store = new InMemoryStore();
    store.put('identityKey', ownKeys);
    store.put('registrationId', id);
    await store.storePreKey(1, prekey.keyPair);
    await store.storeSignedPreKey(1, signed.keyPair);
    return {
      store,
      address: new OMEMOAddress(`device${id}@example.test`, id),
      bundle: {
        registrationId: id,
        identityKey: await curvePubKeyToEd25519PubKey(ownKeys.pubKey),
        signedPreKey: { keyId: 1, publicKey: signed.keyPair.pubKey, signature: signed.signature },
        preKey: { keyId: 1, publicKey: prekey.keyPair.pubKey },
      },
    };
  };
  const bytesOf = (text) => new TextEncoder().encode(text).buffer;
  const textOf = (result) => new TextDecoder().decode(result.plaintext);
  const encrypt = async (from, to, text) => new SessionCipher(from.store, to.address, PROFILE)
    .encrypt(bytesOf(text));
  const sessionsOf = async (own, peer) => SessionRecord
    .deserialize(await own.store.loadSession(peer.address.toString())).getSessions();
  const crossedDevices = async () => {
    const alice = await device(11);
    const bob = await device(12);
    await new SessionBuilder(alice.store, bob.address, PROFILE).processPreKey(bob.bundle);
    await new SessionBuilder(bob.store, alice.address, PROFILE).processPreKey(alice.bundle);
    const fromAlice = await encrypt(alice, bob, 'alice starts');
    const fromBob = await encrypt(bob, alice, 'bob starts');
    assert.equal(textOf(await new SessionCipher(bob.store, alice.address, PROFILE)
      .decryptPreKeyWhisperMessage(fromAlice.body, 'binary')), 'alice starts');
    assert.equal(textOf(await new SessionCipher(alice.store, bob.address, PROFILE)
      .decryptPreKeyWhisperMessage(fromBob.body, 'binary')), 'bob starts');
    assert.equal((await sessionsOf(alice, bob)).length, 2, 'the crossed start did not create two sessions');
    return { alice, bob };
  };
  const damaged = (sessions) => sessions.some((session) => session.currentRatchet.previousCounter < 0);

  const { alice: plain, bob: peer } = await crossedDevices();
  const reply = await encrypt(peer, plain, 'reply');
  const repliedToClosedSession = reply.type !== 3;
  await new SessionCipher(plain.store, peer.address, PROFILE)[repliedToClosedSession
    ? 'decryptWhisperMessage' : 'decryptPreKeyWhisperMessage'](reply.body, 'binary');
  assert.equal(damaged(await sessionsOf(plain, peer)), true,
    'the library no longer damages the losing session; reconsider web/omemo-sessions.js');

  const damagedRecord = await plain.store.loadSession(peer.address.toString());
  const repairedRecord = repairSessionRecord(damagedRecord);
  const repaired = SessionRecord.deserialize(repairedRecord);
  assert.equal(repaired.getSessions().length, 1, 'the damaged session was kept');
  assert.equal(repaired.hasOpenSession(), true, 'the repaired record cannot be used for sending');
  assert.equal(damaged(repaired.getSessions()), false);
  assert.equal(repairSessionRecord(repairedRecord), repairedRecord, 'a healthy record was changed');
  await plain.store.storeSession(peer.address.toString(), repairedRecord);
  assert.equal(textOf(await decryptRatchetMessage(peer.store, plain.address, PROFILE,
    (await encrypt(plain, peer, 'after the repair')).body)), 'after the repair');

  const { alice, bob } = await crossedDevices();
  const turns = [[bob, alice], [alice, bob], [alice, bob], [bob, alice], [alice, bob], [bob, alice]];
  for (const [index, [from, to]] of turns.entries()) {
    const message = await encrypt(from, to, `turn ${index}`);
    assert.notEqual(message.type, 3, 'a crossed session still sends key exchanges');
    assert.equal(textOf(await decryptRatchetMessage(to.store, from.address, PROFILE, message.body)),
      `turn ${index}`);
    const sessions = await sessionsOf(to, from);
    assert.equal(sessions.length, 2, 'a healthy session was dropped');
    assert.equal(damaged(sessions), false, 'a healthy session was damaged');
    assert.equal(sessions.filter((session) => session.indexInfo.closed === -1).length, 1);
    await assert.rejects(
      decryptRatchetMessage(to.store, from.address, PROFILE, message.body),
      { name: 'MessageCounterError' },
      'a repeated message was not recognised as a duplicate',
    );
    const before = await to.store.loadSession(from.address.toString());
    const forged = new Uint8Array(message.body.slice(0));
    forged[forged.length - 1] ^= 1;
    await assert.rejects(decryptRatchetMessage(to.store, from.address, PROFILE, forged));
    assert.equal(await to.store.loadSession(from.address.toString()), before,
      'a forged message changed the stored sessions');
  }
}

// What the page shows about new devices, from its own functions.
function devicePage({ state, omemo }) {
  const source = fs.readFileSync(new URL('../web/client.js', import.meta.url), 'utf8');
  const excerpt = (from, to) => {
    assert.ok(source.includes(from) && source.includes(to), `the page has no ${from}`);
    return source.slice(source.indexOf(from), source.indexOf(to));
  };
  const element = (tag) => {
    const node = {
      tag,
      dataset: {},
      children: [],
      listeners: {},
      scrollHeight: 0, scrollTop: 0, clientHeight: 0,
      append: (...nodes) => node.children.push(...nodes),
      replaceChildren: (...nodes) => { node.children = nodes; },
      addEventListener: (name, listener) => { node.listeners[name] = listener; },
      getBoundingClientRect: () => ({ top: 0, bottom: 0 }),
      scrollTo() {},
    };
    return node;
  };
  const elements = new Map();
  const calls = [];
  const context = {
    Date, Promise, Map, console,
    $: (selector) => elements.get(selector) || elements.set(selector, element(selector)).get(selector),
    document: { createElement: element },
    currentLocale: () => 'en-GB',
    displayName: (contact) => contact.name,
    formatBytes: String,
    humanError: (error) => error.message,
    messageSecurity: () => ({ state: 'encrypted-tofu', className: '', label: '' }),
    openVerification: (...options) => calls.push(['dialog', ...options]),
    refreshSecurity: async () => {},
    toast: (text) => calls.push(['toast', text]),
    translate: String,
    state: { newDevices: [], newDevicesRun: 0, rooms: new Map(), unreadablePeers: new Set(), omemo, ...state },
  };
  const functions = vm.runInNewContext([
    excerpt('async function refreshDeviceNotices(', 'async function removeSelectedContact()'),
    excerpt('const messageRows = new Map();', 'function roomEncryptionPeers('),
    '({ refreshDeviceNotices, renderMessages });',
  ].join('\n'), context);
  const texts = (node) => [node.textContent, ...node.children.flatMap(texts)].filter(Boolean);
  return { calls, elements, texts, ...functions };
}

{
  // A new device of this account stays on screen until the user decides.
  const account = 'alice@example.test';
  const laptop = { id: 102, axolotl: false, identityKey: 'key', fingerprint: 'aabb ccdd', since: '2026-12-24T10:15:00Z' };
  const incomplete = { id: 103, axolotl: true, fingerprint: null, since: '2026-12-24T11:15:00Z' };
  let waiting = [laptop, incomplete];
  const decisions = [];
  const omemo = {
    ready: true,
    unconfirmedOwnDevices: async () => waiting,
    setDeviceTrust: async (...decision) => { decisions.push(decision); waiting = [incomplete]; },
  };
  const { calls, elements, refreshDeviceNotices, texts } = devicePage({ state: { account }, omemo });
  await refreshDeviceNotices();
  const region = elements.get('#device-notices');
  const [first, second] = region.children;
  assert.equal(region.children.length, 2);
  assert.ok(texts(first).includes('aabb ccdd'), 'the notice does not show the fingerprint');
  assert.ok(texts(first).some((text) => text.includes('设备 102') && text.includes('24 December 2026')), 'the notice has no date');
  assert.ok(texts(first).some((text) => text.includes('修改密码')), 'the notice gives no advice');
  const buttons = (card) => card.children.at(-1).children;
  assert.deepEqual(buttons(second).map(({ textContent }) => textContent), ['打开设备列表'],
    'a device without a readable key can be trusted');
  await buttons(first)[1].listeners.click();
  assert.deepEqual(calls, [['dialog', true, 'account']], 'the device list needs an open conversation');
  await refreshDeviceNotices();
  assert.equal(region.children[0], first, 'an unchanged notice was replaced');
  await buttons(first)[0].listeners.click();
  assert.deepEqual(decisions, [[account, 102, 'key', 'tofu', laptop]], 'the button must accept exactly the key on screen');
  assert.deepEqual(region.children.map(({ dataset }) => dataset.deviceId), ['103']);
}

{
  // One line for each new device of a contact, at its place in the time.
  const jid = 'bob@example.test';
  const at = (hour) => `2026-12-24T${hour}:00:00.000Z`;
  const state = {
    selected: jid,
    contacts: new Map([[jid, { jid, name: 'Bob' }]]),
    messages: new Map([[jid, [{ body: 'one', timestamp: at('10') }, { body: 'two', timestamp: at('12') }]]]),
  };
  const omemo = { newDevicesOf: () => [{ id: 9, since: at('13') }, { id: 7, since: at('09') }, { id: 8, since: at('11') }] };
  const { elements, renderMessages } = devicePage({ state, omemo });
  renderMessages();
  const rows = () => elements.get('#message-list').children
    .filter(({ className }) => className !== 'day-separator')
    .map(({ dataset, textContent }) => (dataset.newDevice ? [dataset.newDevice, textContent] : 'message'));
  assert.deepEqual(rows(), [
    'message',
    ['8', 'Bob 使用了新设备（24 December 2026）'],
    'message',
    ['9', 'Bob 使用了新设备（24 December 2026）'],
  ]);
  state.messages.clear();
  renderMessages();
  assert.deepEqual(rows(), [], 'a conversation without messages tells about devices');
}

console.log('OMEMO security behavior tests passed');
