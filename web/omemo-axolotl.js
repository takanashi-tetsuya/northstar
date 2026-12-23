// The wire format of OMEMO 0.3, the first published version of XEP-0384. Its
// namespace is "eu.siacs.conversations.axolotl", and most native clients speak
// only this version. This module reads and writes its elements and encrypts its
// payloads; web/omemo.js owns the keys, the sessions and the trust decisions.
//
// Compared with "urn:xmpp:omemo:2" the message body is the whole plaintext:
// there is no envelope that authenticates a sender, a room or a time, and no
// place for file metadata, receipts or trust messages.
import {
  MAX_KEY_ID,
  MAX_OMEMO_DEVICES,
  MAX_OMEMO_KEY_BYTES,
  MAX_OMEMO_PAYLOAD_BYTES,
  MAX_OMEMO_PREKEYS,
  MAX_OMEMO_TOTAL_KEYS,
  boundedBase64,
  bytesToBase64,
  canonicalBase64,
  parseUint32,
} from './omemo-encoding.js';
import { NS, child } from './xmpp.js?v=20261223-3';

const KEY_BYTES = 16;
const TAG_BYTES = 16;
const IV_BYTES = 12;
const MAX_IV_BYTES = 16;
const CURVE_KEY_BYTES = 33;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export function axolotlBundleNode(deviceId) {
  return `${NS.AXOLOTL_BUNDLES}:${Number(deviceId)}`;
}

function childrenNamed(parent, name) {
  return [...(parent?.children || [])]
    .filter((node) => node.localName === name && node.namespaceURI === NS.AXOLOTL);
}

function keyId(value, label) {
  return parseUint32(value, label, { maximum: MAX_KEY_ID });
}

/** Clients in use add their own elements here, so unknown content is ignored. */
export function parseAxolotlDeviceList(list) {
  if (!list || list.localName !== 'list' || list.namespaceURI !== NS.AXOLOTL) return [];
  const devices = childrenNamed(list, 'device');
  if (devices.length > MAX_OMEMO_DEVICES) throw new Error('OMEMO device list exceeds the safety limit');
  const ids = devices
    .map((device) => device.getAttribute('id') || '')
    .filter((id) => /^[1-9][0-9]{0,9}$/.test(id) && Number(id) <= MAX_KEY_ID)
    .map(Number);
  return [...new Set(ids)].sort((left, right) => left - right);
}

export function axolotlDeviceListXml(ids) {
  return `<list xmlns='${NS.AXOLOTL}'>${ids.map((id) => `<device id='${Number(id)}'/>`).join('')}</list>`;
}

export function parseAxolotlBundle(bundle, jid, deviceId) {
  if (!bundle || bundle.localName !== 'bundle' || bundle.namespaceURI !== NS.AXOLOTL) {
    throw new Error(`设备 ${deviceId} 的 OMEMO 公钥包不存在`);
  }
  const signed = child(bundle, 'signedPreKeyPublic', NS.AXOLOTL);
  const prekeyElements = childrenNamed(child(bundle, 'prekeys', NS.AXOLOTL), 'preKeyPublic');
  if (!prekeyElements.length || prekeyElements.length > MAX_OMEMO_PREKEYS) {
    throw new Error(`设备 ${deviceId} 的 OMEMO 预密钥数量无效`);
  }
  return {
    jid,
    id: Number(deviceId),
    axolotl: true,
    identityKey: canonicalBase64(
      child(bundle, 'identityKey', NS.AXOLOTL)?.textContent, CURVE_KEY_BYTES, 'OMEMO 身份密钥',
    ),
    signedPreKey: {
      id: keyId(signed?.getAttribute('signedPreKeyId'), 'OMEMO 签名预密钥 ID'),
      key: canonicalBase64(signed?.textContent, CURVE_KEY_BYTES, 'OMEMO 签名预密钥'),
      signature: canonicalBase64(
        child(bundle, 'signedPreKeySignature', NS.AXOLOTL)?.textContent, 64, 'OMEMO 预密钥签名',
      ),
    },
    prekeys: prekeyElements.map((prekey) => ({
      id: keyId(prekey.getAttribute('preKeyId'), 'OMEMO 预密钥 ID'),
      key: canonicalBase64(prekey.textContent, CURVE_KEY_BYTES, 'OMEMO 预密钥'),
    })),
  };
}

export function axolotlBundleXml({ identityKey, signedPreKey, prekeys }) {
  const prekeyXml = prekeys.map(({ id, key }) => `<preKeyPublic preKeyId='${Number(id)}'>${key}</preKeyPublic>`).join('');
  return `<bundle xmlns='${NS.AXOLOTL}'><signedPreKeyPublic signedPreKeyId='${Number(signedPreKey.id)}'>${signedPreKey.key}</signedPreKeyPublic><signedPreKeySignature>${signedPreKey.signature}</signedPreKeySignature><identityKey>${identityKey}</identityKey><prekeys>${prekeyXml}</prekeys></bundle>`;
}

export function parseAxolotlMessage(encrypted) {
  const header = child(encrypted, 'header', NS.AXOLOTL);
  const senderDevice = parseUint32(header?.getAttribute('sid'), 'OMEMO 发送设备 ID', { positive: true, maximum: MAX_KEY_ID });
  const keyElements = childrenNamed(header, 'key');
  if (keyElements.length > MAX_OMEMO_TOTAL_KEYS) throw new Error('OMEMO encrypted element has too many recipient keys');
  const payload = child(encrypted, 'payload', NS.AXOLOTL);
  return {
    senderDevice,
    keys: keyElements.map((key) => ({
      recipientDevice: keyId(key.getAttribute('rid'), 'OMEMO 接收设备 ID'),
      kex: ['true', '1'].includes(key.getAttribute('prekey')),
      value: key.textContent,
    })),
    iv: child(header, 'iv', NS.AXOLOTL)?.textContent || '',
    payload: payload ? payload.textContent : null,
  };
}

/** The ratchet message of one key; only the key of this device is decoded. */
export function axolotlKeyBytes(key) {
  return boundedBase64(key.value, { maxBytes: MAX_OMEMO_KEY_BYTES, label: 'OMEMO 加密密钥' });
}

export function axolotlMessageXml({ senderDevice, keys, iv, payload = null }) {
  const keyXml = keys.map(({ id, kex, body }) => `<key rid='${Number(id)}'${kex ? " prekey='true'" : ''}>${body}</key>`).join('');
  return `<encrypted xmlns='${NS.AXOLOTL}'><header sid='${Number(senderDevice)}'>${keyXml}<iv>${iv}</iv></header>${payload === null ? '' : `<payload>${payload}</payload>`}</encrypted>`;
}

/** Returns the key and tag that the ratchet carries, and the public parts. */
export async function encryptAxolotlPayload(text) {
  const keyBytes = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  const sealed = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: TAG_BYTES * 8 }, key, encoder.encode(text),
  ));
  const keyAndTag = new Uint8Array(KEY_BYTES + TAG_BYTES);
  keyAndTag.set(keyBytes);
  keyAndTag.set(sealed.subarray(sealed.length - TAG_BYTES), KEY_BYTES);
  return {
    keyAndTag: keyAndTag.buffer,
    iv: bytesToBase64(iv),
    payload: bytesToBase64(sealed.subarray(0, sealed.length - TAG_BYTES)),
  };
}

export async function decryptAxolotlPayload(keyAndTag, { iv, payload }) {
  const material = new Uint8Array(keyAndTag);
  // The first clients left the tag at the end of the payload instead.
  if (![KEY_BYTES, KEY_BYTES + TAG_BYTES].includes(material.length)) throw new Error('OMEMO payload key is invalid');
  const ivBytes = boundedBase64(iv, { minBytes: IV_BYTES, maxBytes: MAX_IV_BYTES, label: 'OMEMO IV' });
  const ciphertext = payload.trim()
    ? new Uint8Array(boundedBase64(payload, { maxBytes: MAX_OMEMO_PAYLOAD_BYTES, label: 'OMEMO payload' }))
    : new Uint8Array(0);
  const tag = material.subarray(KEY_BYTES);
  const sealed = new Uint8Array(ciphertext.length + tag.length);
  sealed.set(ciphertext);
  sealed.set(tag, ciphertext.length);
  const key = await crypto.subtle.importKey('raw', material.slice(0, KEY_BYTES), 'AES-GCM', false, ['decrypt']);
  return decoder.decode(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: ivBytes, tagLength: TAG_BYTES * 8 }, key, sealed,
  ));
}
