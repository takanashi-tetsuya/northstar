// OMEMO 0.3 in the web client: conversations with an app that speaks only the
// older protocol version, over a small in-memory PEP service.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

process.setMaxListeners(0);
globalThis.require = createRequire(import.meta.url);
globalThis.__WASM_BASE__ = `${fileURLToPath(new URL('../web/crypto/', import.meta.url))}/`;
globalThis.fetch = undefined;
globalThis.DOMParser = class DOMParser {
  parseFromString(xml) { return { documentElement: parseXml(xml), querySelector: () => null }; }
};
globalThis.Node = { TEXT_NODE: 3 };
globalThis.location = new URL('https://example.test/client.html');
Object.defineProperty(globalThis, 'navigator', {
  value: { locks: { request: (name, options, held) => held({ name }) } },
});

// As much of IndexedDB as the values of one browser need.
const browser = new Map(['crypto', 'preferences'].map((name) => [name, new Map()]));
const clearBrowser = () => { for (const values of browser.values()) values.clear(); };
globalThis.indexedDB = {
  open() {
    const answer = (request, result) => queueMicrotask(() => { request.result = result; request.onsuccess?.(); });
    const request = {};
    answer(request, {
      transaction(name) {
        const values = browser.get(name);
        const transaction = {};
        const run = (result) => {
          setImmediate(() => transaction.oncomplete());
          return { result };
        };
        transaction.objectStore = () => ({
          get: (key) => run(structuredClone(values.get(key))),
          put: (value, key) => run(values.set(key, structuredClone(value)) && key),
          delete: (key) => run(void values.delete(key)),
        });
        return transaction;
      },
    });
    return request;
  },
};

const { OmemoManager, cryptoUtilities } = await import('../web/omemo.js');
const axolotl = await import('../web/omemo-axolotl.js');
const { NS } = await import('../web/xmpp.js');
const {
  KeyHelper, OMEMOAddress, SessionBuilder, SessionCipher,
} = await import('../web/crypto/libomemo.js');

const PUBSUB = NS.PUBSUB;
const encode = (value) => Buffer.from(new Uint8Array(value)).toString('base64');
const decode = (value) => new Uint8Array(Buffer.from(value, 'base64')).buffer;

// Reads the well-formed XML that these modules write. Node.js has no DOM.
function parseXml(xml) {
  const root = element('root', '', null);
  let open = root;
  for (const [, close, name, attributes, empty, text] of xml.matchAll(/<(\/?)([\w:-]+)((?:\s+[\w:-]+='[^']*')*)\s*(\/?)>|([^<]+)/g)) {
    if (text !== undefined) {
      open.childNodes.push({ nodeType: 3, textContent: text });
      continue;
    }
    if (close) { open = open.parent; continue; }
    const pairs = [...attributes.matchAll(/([\w:-]+)='([^']*)'/g)].map(([, key, value]) => [key, value]);
    const namespace = pairs.find(([key]) => key === 'xmlns')?.[1] || open.namespaceURI;
    const node = element(name, namespace, open);
    node.attributes = pairs.filter(([key]) => key !== 'xmlns')
      .map(([localName, value]) => ({ localName, value, namespaceURI: null }));
    open.childNodes.push(node);
    if (!empty) open = node;
  }
  assert.equal(open, root, 'unbalanced XML');
  return root.children[0];
}

function element(localName, namespaceURI, parent) {
  return {
    nodeType: 1,
    localName,
    namespaceURI,
    parent,
    attributes: [],
    childNodes: [],
    get children() { return this.childNodes.filter((node) => node.nodeType === 1); },
    get textContent() { return this.childNodes.map((node) => node.textContent).join(''); },
    getAttribute(name) { return this.attributes.find((attribute) => attribute.localName === name)?.value ?? null; },
    hasAttribute(name) { return this.getAttribute(name) !== null; },
    getElementsByTagNameNS(namespace, name) {
      return this.children.flatMap((node) => [
        ...(node.localName === name && [namespace, '*'].includes(node.namespaceURI) ? [node] : []),
        ...node.getElementsByTagNameNS(namespace, name),
      ]);
    },
  };
}

class PepService {
  nodes = new Map();

  client(account) {
    const key = (owner, node) => `${owner} ${node}`;
    return {
      getPep: async (owner, node, itemId = null) => {
        const items = this.nodes.get(key(owner, node));
        const wanted = [...(items || [])].filter(([id]) => itemId === null || id === itemId);
        if (!items || (itemId !== null && !wanted.length)) throw new Error('item-not-found');
        const xml = wanted.map(([id, payload]) => `<item id='${id}'>${payload}</item>`).join('');
        return parseXml(`<iq xmlns='jabber:client'><pubsub xmlns='${PUBSUB}'><items node='${node}'>${xml}</items></pubsub></iq>`);
      },
      publishPep: async (node, itemId, payload) => {
        const name = key(account, node);
        if (!this.nodes.has(name)) this.nodes.set(name, new Map());
        this.nodes.get(name).set(itemId, payload);
      },
      retractPep: async (node, itemId) => {
        if (!this.nodes.get(key(account, node))?.delete(itemId)) throw new Error('item-not-found');
      },
    };
  }
}

async function webClient(pep, account, deviceId) {
  const manager = new OmemoManager(pep.client(account), account);
  manager.deviceAnnouncementDelay = async () => {};
  manager.deviceRetirementGrace = async () => {};
  manager.state = {
    version: 5,
    deviceId,
    deviceIdExpanded: true,
    identityKeyPair: null,
    signedPreKey: null,
    prekeys: {},
    retiredPrekeys: {},
    identities: {},
    trustDecisions: {},
    pendingTrustMessages: [],
    lastTrustTimestamps: {},
    sessions: {},
    nextPreKeyId: 1,
  };
  manager.store = keyStore(manager.state);
  await manager.provision();
  await manager.ensureAxolotlKeys();
  await manager.publishBundle();
  await manager.ensureDeviceAnnouncement();
  await manager.announceAxolotlDevice();
  manager.ready = true;
  return manager;
}

// The web client in the one browser of these tests, from its real sign-in.
async function signIn(pep, account, options = {}) {
  const manager = new OmemoManager({ sendMessage: () => {}, ...pep.client(account) }, account, options);
  manager.deviceAnnouncementDelay = async () => {};
  manager.deviceRetirementGrace = async () => {};
  await manager.initialize();
  return manager;
}

// Tells a client what the server announces after a change of a device list.
function announceLists(pep, owner, manager) {
  for (const node of [NS.OMEMO2_DEVICES, NS.AXOLOTL_DEVICES]) {
    const [payload] = pep.nodes.get(`${owner} ${node}`)?.values() || [];
    if (payload) {
      manager.handlePepEvent(owner,
        parseXml(`<event xmlns='${NS.PUBSUB_EVENT}'><items node='${node}'><item id='current'>${payload}</item></items></event>`));
    }
  }
}

// The store of the web client without IndexedDB underneath.
function keyStore(state) {
  const pair = (value) => value && { pubKey: decode(value.pubKey), privKey: decode(value.privKey) };
  return {
    account: 'unused',
    state,
    persist: async () => {},
    flush: async () => {},
    getIdentityKeyPair: async () => pair(state.identityKeyPair),
    getLocalRegistrationId: async () => state.deviceId,
    isTrustedIdentity: async (address, key) => !state.identities[address] || state.identities[address] === encode(key),
    saveIdentity: async (address, key) => {
      state.identities[address] = encode(key);
      state.trustDecisions[address] ||= { identity: encode(key), state: 'tofu', updatedAt: new Date().toISOString() };
      return false;
    },
    loadPreKey: async (id) => {
      const value = pair(state.prekeys[id] || state.retiredPrekeys[id]?.keyPair);
      return value && { keyPair: value };
    },
    removePreKey: async (id) => { delete state.prekeys[id]; },
    loadSignedPreKey: async (id) => (state.signedPreKey.id === id ? { keyPair: pair(state.signedPreKey.keyPair) } : undefined),
    loadSession: async (address) => state.sessions[address],
    storeSession: async (address, record) => { state.sessions[address] = record; },
    removeSession: async (address) => { delete state.sessions[address]; },
    removeAllSessions: async (prefix) => {
      for (const address of Object.keys(state.sessions)) if (address.startsWith(prefix)) delete state.sessions[address];
    },
  };
}

// An app that knows only the older version, built directly on the library.
async function nativeClient(pep, account, deviceId, { publish = true } = {}) {
  const xmpp = pep.client(account);
  const identity = await KeyHelper.generateIdentityKeyPair();
  const signed = await KeyHelper.generateSignedPreKey(identity, 77, NS.AXOLOTL);
  const prekeys = await Promise.all(Array.from({ length: 5 }, (_, index) => KeyHelper.generatePreKey(index + 1)));
  const pairJson = (pair) => ({ pubKey: encode(pair.pubKey), privKey: encode(pair.privKey) });
  const state = {
    deviceId,
    identityKeyPair: pairJson(identity),
    signedPreKey: { id: 77, keyPair: pairJson(signed.keyPair) },
    prekeys: Object.fromEntries(prekeys.map((prekey) => [prekey.keyId, pairJson(prekey.keyPair)])),
    retiredPrekeys: {},
    identities: {},
    trustDecisions: {},
    sessions: {},
  };
  const store = keyStore(state);
  const publishBundle = () => xmpp.publishPep(axolotl.axolotlBundleNode(deviceId), 'current', axolotl.axolotlBundleXml({
    identityKey: encode(identity.pubKey),
    signedPreKey: { id: 77, key: encode(signed.keyPair.pubKey), signature: encode(signed.signature) },
    prekeys: prekeys.map((prekey) => ({ id: prekey.keyId, key: encode(prekey.keyPair.pubKey) })),
  }));
  if (publish) await publishBundle();
  const listed = await xmpp.getPep(account, NS.AXOLOTL_DEVICES).catch(() => null);
  const others = axolotl.parseAxolotlDeviceList(listed?.children[0].children[0].children[0].children[0]);
  await xmpp.publishPep(NS.AXOLOTL_DEVICES, 'current', axolotl.axolotlDeviceListXml([...others, deviceId]));
  return {
    account,
    deviceId,
    identityKey: encode(identity.pubKey),
    async encrypt(peer, peerDevice, text) {
      const address = new OMEMOAddress(peer, peerDevice);
      if (!state.sessions[address.toString()]) {
        const item = (await xmpp.getPep(peer, axolotl.axolotlBundleNode(peerDevice))).children[0].children[0].children[0];
        const bundle = axolotl.parseAxolotlBundle(item.children[0], peer, peerDevice);
        await new SessionBuilder(store, address, NS.AXOLOTL).processPreKey({
          registrationId: peerDevice,
          identityKey: decode(bundle.identityKey),
          signedPreKey: {
            keyId: bundle.signedPreKey.id,
            publicKey: decode(bundle.signedPreKey.key),
            signature: decode(bundle.signedPreKey.signature),
          },
          preKey: { keyId: bundle.prekeys[0].id, publicKey: decode(bundle.prekeys[0].key) },
        });
      }
      const { keyAndTag, iv, payload } = await axolotl.encryptAxolotlPayload(text);
      const result = await new SessionCipher(store, address, NS.AXOLOTL).encrypt(keyAndTag);
      const keys = [{ id: peerDevice, kex: result.type === 3, body: btoa(result.body) }];
      return axolotl.axolotlMessageXml({ senderDevice: deviceId, keys, iv, payload });
    },
    async decrypt(sender, xml) {
      const encrypted = stanza(xml).children.find((node) => node.namespaceURI === NS.AXOLOTL);
      const parsed = axolotl.parseAxolotlMessage(encrypted);
      const key = parsed.keys.find(({ recipientDevice }) => recipientDevice === deviceId);
      const cipher = new SessionCipher(store, new OMEMOAddress(sender, parsed.senderDevice), NS.AXOLOTL);
      const bytes = axolotl.axolotlKeyBytes(key);
      const { plaintext } = key.kex
        ? await cipher.decryptPreKeyWhisperMessage(bytes, 'binary')
        : await cipher.decryptWhisperMessage(bytes, 'binary');
      return parsed.payload === null ? null : axolotl.decryptAxolotlPayload(plaintext, parsed);
    },
  };
}

const stanza = (xml) => parseXml(`<message xmlns='jabber:client'>${xml}</message>`);
const elementsOf = (xml) => stanza(xml).children
  .filter((node) => node.localName === 'encrypted')
  .map((node) => node.namespaceURI);
const publishedIds = async (pep, owner, node) => {
  const list = (await pep.client(owner).getPep(owner, node)).children[0].children[0].children[0].children[0];
  return list.children.map((device) => Number(device.getAttribute('id')));
};

const ALICE = 'alice@example.test';
const BOB = 'bob@example.test';

{
  // A conversation in both directions, first contact from the web client.
  const pep = new PepService();
  const alice = await webClient(pep, ALICE, 101);
  const bob = await nativeClient(pep, BOB, 201);
  const first = await alice.encrypt(BOB, 'Grüße 👋');
  assert.deepEqual(elementsOf(first.xml), [NS.AXOLOTL]);
  assert.match(first.xml, /<encryption xmlns='urn:xmpp:eme:0' namespace='eu\.siacs\.conversations\.axolotl'/);
  assert.doesNotMatch(first.xml, /[^\x00-\x7f]|<body/, 'the text or its encoding left the ciphertext');
  assert.equal(await bob.decrypt(ALICE, first.xml), 'Grüße 👋');
  const reply = await alice.decrypt(stanza(await bob.encrypt(ALICE, 101, 'hello')), BOB);
  assert.equal(reply.body, 'hello');
  assert.equal(reply.trustState, 'tofu', 'the first key of a listed device was not trusted on first use');
  assert.equal(reply.axolotl, true);
  assert.equal(await bob.decrypt(ALICE, (await alice.encrypt(BOB, 'again')).xml), 'again');
  assert.equal(cryptoUtilities.validatePersistedOmemoState(alice.state), alice.state,
    'the state with sessions of the older version cannot be opened again');
  const [device] = await alice.inspectDevices(BOB, true);
  assert.equal(device.axolotl, true);
  assert.equal(device.fingerprint.replaceAll(' ', ''), Buffer.from(bob.identityKey, 'base64').subarray(1).toString('hex'));
}

{
  // First contact from the other app: the key exchange consumes a prekey and
  // is answered with an empty message that carries no text.
  const pep = new PepService();
  const alice = await webClient(pep, ALICE, 101);
  const bob = await nativeClient(pep, BOB, 201);
  const xml = await bob.encrypt(ALICE, 101, 'first');
  const opened = await alice.decrypt(stanza(xml), BOB);
  assert.equal(opened.body, 'first');
  assert.equal(opened.needsReply, true);
  await alice.bundleRepair;
  assert.equal(Object.keys(alice.state.axolotl.prekeys).length, 100, 'the used prekey was not replaced');
  assert.equal(await bob.decrypt(ALICE, await alice.encryptEmpty(BOB, 201, opened)), null);
  assert.equal((await alice.decrypt(stanza(xml), BOB)).duplicate, true, 'a repeated message was not ignored');
  // A file link is recognised as an attachment.
  const link = `aesgcm://example.test/upload/a.jpg#${'ab'.repeat(44)}`;
  assert.equal((await alice.decrypt(stanza(await bob.encrypt(ALICE, 101, link)), BOB)).attachment.name, 'a.jpg');
  // A device may be written to in a room by apps that do not know it.
  await assert.rejects(alice.decrypt(stanza(await bob.encrypt(BOB, 201, 'x')), BOB),
    (error) => error.code === 'OMEMO_NOT_FOR_THIS_DEVICE');
}

{
  // Bob uses the web client and another app. One stanza serves both, and the
  // web client, which is in both lists, is addressed only once.
  const pep = new PepService();
  const alice = await webClient(pep, ALICE, 101);
  const bobWeb = await webClient(pep, BOB, 202);
  const bobApp = await nativeClient(pep, BOB, 201);
  assert.deepEqual(await publishedIds(pep, BOB, NS.AXOLOTL_DEVICES), [202, 201]);
  assert.deepEqual((await alice.devicesOf(BOB, false)).map(({ id, axolotl: older }) => [id, older]), [[202, false], [201, true]]);
  const { xml } = await alice.encrypt(BOB, 'both', { contentXml: `<body xmlns='jabber:client'>both</body>` });
  assert.deepEqual(elementsOf(xml), [NS.OMEMO2, NS.AXOLOTL]);
  assert.equal(await bobApp.decrypt(ALICE, xml), 'both');
  assert.equal(xml.match(/<encryption /g).length, 1, 'the server accepts one encryption hint only');
  assert.doesNotMatch(xml.slice(xml.indexOf(`<encrypted xmlns='${NS.AXOLOTL}'`)), /rid='202'/);

  // Contents without a text cannot reach the other app.
  const receipt = await alice.encrypt(BOB, '', { contentXml: `<received xmlns='urn:xmpp:receipts' id='1'/>` });
  assert.deepEqual(elementsOf(receipt.xml), [NS.OMEMO2]);
  assert.deepEqual(receipt.failures.map(({ id }) => id), [201]);

  // Removing the web client from the account removes it from both lists.
  await bobWeb.retireOwnDevice();
  assert.deepEqual(await publishedIds(pep, BOB, NS.AXOLOTL_DEVICES), [201]);
  assert.deepEqual(await publishedIds(pep, BOB, NS.OMEMO2_DEVICES), []);
  await assert.rejects(alice.encrypt(BOB, '', { contentXml: '<x/>' }), /无法接收这类加密内容/);
}

{
  // Another device of the same account is removed from both lists.
  const pep = new PepService();
  const alice = await webClient(pep, ALICE, 101);
  await webClient(pep, ALICE, 102);
  await alice.retireOtherOwnDevice(102);
  assert.deepEqual(await publishedIds(pep, ALICE, NS.AXOLOTL_DEVICES), [101]);
  assert.deepEqual(await publishedIds(pep, ALICE, NS.OMEMO2_DEVICES), [101]);
  // Another app that overwrites the list does not remove this device for good.
  await pep.client(ALICE).publishPep(NS.AXOLOTL_DEVICES, 'current', axolotl.axolotlDeviceListXml([300]));
  alice.handlePepEvent(ALICE, parseXml(`<event xmlns='${NS.PUBSUB_EVENT}'><items node='${NS.AXOLOTL_DEVICES}'><item id='current'>${axolotl.axolotlDeviceListXml([300])}</item></items></event>`));
  await alice.deviceRepair;
  assert.deepEqual(await publishedIds(pep, ALICE, NS.AXOLOTL_DEVICES), [101, 300]);
}

{
  // Trust: a device without keys is skipped, a changed key blocks, and one
  // verified device makes the account strict in both versions.
  const pep = new PepService();
  const alice = await webClient(pep, ALICE, 101);
  await nativeClient(pep, BOB, 200, { publish: false });
  await assert.rejects(alice.encrypt(BOB, 'x'), /尚未发布 OMEMO 设备/);
  const bob = await nativeClient(pep, BOB, 201);
  assert.equal(await bob.decrypt(ALICE, (await alice.encrypt(BOB, 'skipped the old one')).xml), 'skipped the old one');
  assert.equal((await alice.inspectDevices(BOB, true)).length, 1);
  await nativeClient(pep, BOB, 201);
  await assert.rejects(alice.encrypt(BOB, 'x'), /身份密钥已变化/);
  const [changed] = await alice.inspectDevices(BOB, true);
  assert.equal(changed.trustState, 'changed');
  await alice.setDeviceTrust(BOB, 201, changed.identityKey, 'verified', changed);
  assert.equal((await alice.inspectDevices(BOB, true))[0].trustState, 'verified');
  await nativeClient(pep, BOB, 203);
  await assert.rejects(alice.encrypt(BOB, 'x'), /203 尚未作出信任决定/);
  await webClient(pep, BOB, 204);
  assert.equal((await alice.inspectDevices(BOB, true)).find(({ id }) => id === 204).trustState, 'untrusted',
    'a verified device of the older version does not make the account strict');
}

{
  // A device that joins the account after this browser gets nothing until the
  // user confirms it, and everything else goes on meanwhile.
  clearBrowser();
  const pep = new PepService();
  const bob = await nativeClient(pep, BOB, 201);
  const phone = await nativeClient(pep, ALICE, 900);
  let announced = 0;
  const options = { onNewDevice: ({ jid }) => { assert.equal(jid, ALICE); announced += 1; } };
  let alice = await signIn(pep, ALICE, options);
  const waiting = async () => (await alice.unconfirmedOwnDevices()).map(({ id }) => id);
  const send = async (text) => {
    const { xml } = await alice.encrypt(BOB, text);
    assert.equal(await bob.decrypt(ALICE, xml), text);
    return xml;
  };
  assert.equal(await phone.decrypt(ALICE, await send('to the phone')), 'to the phone',
    'a device that was there before this browser needs no question');
  assert.deepEqual(await waiting(), []);
  assert.equal(announced, 0, 'the first list is no news');

  const laptop = await webClient(pep, ALICE, 102);
  await nativeClient(pep, ALICE, 901);
  announceLists(pep, ALICE, alice);
  assert.equal(announced, 2, 'the new devices were not announced');
  assert.deepEqual(await waiting(), [102, 901]);
  const toLaptop = (xml) => xml.includes("rid='102'");
  const toApp = (xml) => xml.includes("rid='901'");
  let xml = await send('one');
  assert.ok(!toLaptop(xml) && !toApp(xml), 'an unconfirmed device can read along');
  assert.equal(await phone.decrypt(ALICE, xml), 'one');
  xml = (await alice.encryptGroup([BOB], 'room', 'room@conference.example.test')).xml;
  assert.ok(!toLaptop(xml) && !toApp(xml), 'an unconfirmed device can read along in a room');

  // It gains nothing by writing first.
  const own = await alice.decrypt(stanza((await laptop.encrypt(BOB, 'let me in')).xml), ALICE);
  assert.equal(own.body, 'let me in');
  assert.equal(own.trustState, 'untrusted');
  assert.ok(!toLaptop(await send('two')), 'a new device confirmed itself with a message');

  // The browser is closed and opened again.
  await alice.destroy();
  alice = await signIn(pep, ALICE, options);
  const [device, app] = await alice.unconfirmedOwnDevices();
  assert.deepEqual([device.id, app.id], [102, 901], 'a new sign-in confirms the device');
  assert.equal(device.fingerprint, (await laptop.getOwnDevice()).fingerprint);
  assert.ok(Math.abs(Date.now() - Date.parse(device.since)) < 60_000);
  assert.equal(device.trustState, 'untrusted');
  assert.ok(!toLaptop(await send('three')));
  assert.equal(announced, 2, 'a known device was announced again');

  await alice.setDeviceTrust(ALICE, 102, device.identityKey, 'tofu', device);
  xml = await send('four');
  assert.ok(toLaptop(xml) && !toApp(xml), 'the user confirmed one of the two devices');
  assert.deepEqual(await waiting(), [901]);
  await alice.retireOtherOwnDevice(901);
  assert.deepEqual(await waiting(), [], 'a removed device still asks');

  // The keys of an unconfirmed device may be missing, or change.
  pep.nodes.get(`${ALICE} ${NS.OMEMO2_DEVICES}`).set('current',
    `<devices xmlns='${NS.OMEMO2}'>${[102, 103, alice.state.deviceId].map((id) => `<device id='${id}'/>`).join('')}</devices>`);
  assert.ok(!(await send('five')).includes("rid='103'"));
  const [incomplete] = await alice.unconfirmedOwnDevices();
  assert.equal(incomplete.id, 103);
  assert.equal(incomplete.fingerprint, null);

  // With a verified device the account waits for every decision, as before.
  await alice.setDeviceTrust(ALICE, 102, device.identityKey, 'verified', device);
  assert.deepEqual(await waiting(), []);
  await webClient(pep, ALICE, 104);
  announceLists(pep, ALICE, alice);
  await assert.rejects(alice.encrypt(BOB, 'x'), /104 尚未作出信任决定/);
  await alice.destroy();
}

{
  // The server cannot use a confirmed or known device id for a second key.
  clearBrowser();
  const pep = new PepService();
  await nativeClient(pep, BOB, 201);
  await webClient(pep, ALICE, 102);
  const alice = await signIn(pep, ALICE);
  // The first list is the one at the sign-in, not the one of the first message.
  await webClient(pep, ALICE, 105);
  const first = (await alice.encrypt(BOB, 'x')).xml;
  assert.match(first, /<key rid='102'/);
  assert.doesNotMatch(first, /<key rid='105'/);
  const devices = pep.nodes.get(`${ALICE} ${NS.OMEMO2_DEVICES}`);
  devices.set('current', `<devices xmlns='${NS.OMEMO2}'><device id='${alice.state.deviceId}'/></devices>`);
  await nativeClient(pep, ALICE, 102);
  assert.doesNotMatch((await alice.encrypt(BOB, 'x')).xml, /<key rid='102'/);
  assert.deepEqual((await alice.unconfirmedOwnDevices()).map(({ id, axolotl: older }) => [id, older]), [[102, true], [105, true]]);
  await alice.destroy();
}

{
  // A move to another browser carries the open question along.
  clearBrowser();
  const pep = new PepService();
  const source = await signIn(pep, ALICE);
  await webClient(pep, ALICE, 102);
  announceLists(pep, ALICE, source);
  assert.deepEqual((await source.unconfirmedOwnDevices()).map(({ id }) => id), [102]);
  const state = JSON.parse(JSON.stringify(source.state));
  await source.destroy();
  clearBrowser();
  const destination = await signIn(pep, ALICE);
  assert.deepEqual(await destination.unconfirmedOwnDevices(), []);
  await destination.installDeviceTransfer({
    state,
    sha256: 'ab'.repeat(32),
    metadata: {
      account: ALICE, transfer_id: '8a4f0f0e-5a0e-4a53-9b61-3f5d1c1f7a10', generation: 1, source_device_id: state.deviceId,
    },
  }, Buffer.alloc(32, 7).toString('base64url'));
  assert.equal(destination.state.deviceId, state.deviceId);
  assert.equal(destination.awaitsConfirmation(destination.state, `${ALICE}.102`), true);
  await destination.destroy();
}

{
  // A contact gains devices without a question, and the conversation can say
  // so: once for each device, but not for those that were there at the start.
  clearBrowser();
  const pep = new PepService();
  const CAROL = 'carol@example.test';
  const news = [];
  const options = { onNewDevice: ({ jid }) => news.push(jid) };
  let alice = await signIn(pep, ALICE, options);
  const newDevices = (jid) => alice.newDevicesOf(jid).map(({ id }) => id);
  await webClient(pep, BOB, 201);
  await nativeClient(pep, BOB, 202);
  await alice.encrypt(BOB, 'one');
  assert.deepEqual(newDevices(BOB), []);
  const tablet = await nativeClient(pep, BOB, 203);
  announceLists(pep, BOB, alice);
  assert.deepEqual(newDevices(BOB), [], 'the device is not accepted yet');
  assert.equal(await tablet.decrypt(ALICE, (await alice.encrypt(BOB, 'two')).xml), 'two');
  assert.deepEqual(newDevices(BOB), [203]);
  assert.ok(Math.abs(Date.now() - Date.parse(alice.newDevicesOf(BOB)[0].since)) < 60_000);
  await alice.encrypt(BOB, 'three');

  // A contact who writes first, from one of two devices and later from a third.
  await webClient(pep, CAROL, 301);
  const app = await nativeClient(pep, CAROL, 302);
  await alice.decrypt(stanza(await app.encrypt(ALICE, alice.state.deviceId, 'hello')), CAROL);
  assert.deepEqual(newDevices(CAROL), []);
  const other = await nativeClient(pep, CAROL, 303);
  const opened = await alice.decrypt(stanza(await other.encrypt(ALICE, alice.state.deviceId, 'from the new one')), CAROL);
  assert.equal(opened.trustState, 'tofu');
  assert.deepEqual(newDevices(CAROL), [303]);
  assert.deepEqual(news, [BOB, CAROL], 'each new device is news once');

  await alice.destroy();
  alice = await signIn(pep, ALICE, options);
  await alice.encrypt(BOB, 'four');
  assert.deepEqual([newDevices(BOB), newDevices(CAROL)], [[203], [303]], 'the new devices were forgotten');
  assert.equal(news.length, 2);

  const [verified] = await alice.inspectDevices(BOB);
  await alice.setDeviceTrust(BOB, verified.id, verified.identityKey, 'verified', verified);
  await nativeClient(pep, BOB, 204);
  await assert.rejects(alice.encrypt(BOB, 'x'), /204 尚未作出信任决定/);
  assert.deepEqual(newDevices(BOB), [203]);
  await alice.destroy();
}

{
  // Somebody reads a first message, does not answer and signs in again.
  const pep = new PepService();
  const reader = await webClient(pep, ALICE, 101);
  const web = await webClient(pep, BOB, 201);
  assert.equal((await reader.decrypt(stanza((await web.encrypt(ALICE, 'first')).xml), BOB)).body, 'first');
  const CAROL = 'carol@example.test';
  const native = await nativeClient(pep, CAROL, 301);
  assert.equal((await reader.decrypt(stanza(await native.encrypt(ALICE, 101, 'first')), CAROL)).body, 'first');
  const stored = JSON.parse(JSON.stringify(reader.state));
  assert.equal(Object.keys(stored.sessions).length, 1);
  assert.equal(Object.keys(stored.axolotl.sessions).length, 1);
  cryptoUtilities.validatePersistedOmemoState(stored);
  const [address] = Object.keys(stored.sessions);
  const foreign = JSON.parse(stored.sessions[address]);
  foreign.unknown = 1;
  stored.sessions[address] = JSON.stringify(foreign);
  assert.throws(() => cryptoUtilities.validatePersistedOmemoState(stored), /not canonical/);
}

{
  // A room with members of both kinds.
  const pep = new PepService();
  const CAROL = 'carol@example.test';
  const alice = await webClient(pep, ALICE, 101);
  const bob = await nativeClient(pep, BOB, 201);
  await webClient(pep, CAROL, 301);
  const { xml } = await alice.encryptGroup([BOB, CAROL, 'dave@example.test'], 'room', 'room@conference.example.test');
  assert.deepEqual(elementsOf(xml), [NS.OMEMO2, NS.AXOLOTL]);
  assert.equal(await bob.decrypt(ALICE, xml), 'room');
  assert.match(xml.slice(0, xml.indexOf(`<encrypted xmlns='${NS.AXOLOTL}'`)), /<keys jid='carol@example\.test'><key rid='301' kex='true'>/);
}

{
  // Input of other clients: unknown content is ignored, sizes are not.
  const list = parseXml(`<list xmlns='${NS.AXOLOTL}'><device id='5' name='x'/><device id='5'/><device id='0'/><device id='4294967295'/><other/></list>`);
  assert.deepEqual(axolotl.parseAxolotlDeviceList(list), [5]);
  assert.deepEqual(axolotl.parseAxolotlDeviceList(null), []);
  const { keyAndTag, iv, payload } = await axolotl.encryptAxolotlPayload('text');
  assert.equal(await axolotl.decryptAxolotlPayload(keyAndTag, { iv, payload }), 'text');
  const joined = Buffer.concat([Buffer.from(payload, 'base64'), Buffer.from(keyAndTag).subarray(16)]).toString('base64');
  assert.equal(await axolotl.decryptAxolotlPayload(keyAndTag.slice(0, 16), { iv, payload: joined }), 'text');
  await assert.rejects(axolotl.decryptAxolotlPayload(keyAndTag.slice(0, 24), { iv, payload }), /key is invalid/);
  const damaged = new Uint8Array(keyAndTag.slice(0));
  damaged[20] ^= 1;
  await assert.rejects(axolotl.decryptAxolotlPayload(damaged.buffer, { iv, payload }));
}

console.log('OMEMO 0.3 compatibility tests passed');
