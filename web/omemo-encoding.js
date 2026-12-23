// Strict readers for the numbers, attributes and Base64 values of OMEMO
// elements, shared by both protocol versions this client speaks.

export const MAX_KEY_ID = 0x7fffffff;
const MAX_XMPP_UINT32 = 0xffffffff;
export const MAX_OMEMO_KEY_BYTES = 64 * 1024;
export const MAX_OMEMO_PAYLOAD_BYTES = 1024 * 1024;
export const MAX_OMEMO_TOTAL_KEYS = 8192;
export const MAX_OMEMO_DEVICES = 512;
export const MAX_OMEMO_PREKEYS = 1000;

export function bytesToBase64(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = '';
  for (let index = 0; index < bytes.length; index += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
  }
  return btoa(binary);
}

export function base64ToBuffer(value) {
  const binary = atob(String(value || '').replaceAll(/\s/g, ''));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  return bytes.buffer;
}

function protocolAttributes(element) {
  return [...(element?.attributes || [])]
    .filter((attribute) => attribute.namespaceURI !== 'http://www.w3.org/2000/xmlns/');
}

export function requireAttributes(element, allowed, required = allowed) {
  const attributes = protocolAttributes(element);
  if (attributes.some((attribute) => attribute.namespaceURI || !allowed.includes(attribute.localName))) {
    throw new Error(`OMEMO ${element.localName} 包含不支持的属性`);
  }
  for (const name of required) if (!element.hasAttribute(name)) throw new Error(`OMEMO ${element.localName} 缺少 ${name}`);
}

export function requireLeaf(element) {
  if ([...(element?.children || [])].length) throw new Error(`OMEMO ${element.localName} 不能包含子元素`);
}

export function requireNoText(element, label) {
  if ([...(element?.childNodes || [])]
    .some((node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim())) {
    throw new Error(`${label} 包含无效文本`);
  }
}

export function parseUint32(value, label, { positive = false, maximum = MAX_XMPP_UINT32 } = {}) {
  if (!/^(?:0|[1-9][0-9]*)$/.test(value || '')) throw new Error(`${label} 不是有效整数`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed > maximum || (positive && parsed === 0)) {
    throw new Error(`${label} 超出允许范围`);
  }
  return parsed;
}

export function canonicalBase64(value, expectedBytes, label) {
  const normalized = String(value || '').replaceAll(/\s/g, '');
  if (!normalized || normalized.length > expectedBytes * 2) throw new Error(`${label} 长度无效`);
  let decoded;
  try {
    decoded = base64ToBuffer(normalized);
  } catch {
    throw new Error(`${label} 不是有效的 Base64`);
  }
  if (decoded.byteLength !== expectedBytes) throw new Error(`${label} 长度无效`);
  return bytesToBase64(decoded);
}

export function boundedBase64(value, { minBytes = 1, maxBytes, label }) {
  const normalized = String(value || '').replaceAll(/\s/g, '');
  if (!normalized || normalized.length > Math.ceil(maxBytes / 3) * 4 + 4) {
    throw new Error(`${label} 长度无效`);
  }
  let decoded;
  try {
    decoded = base64ToBuffer(normalized);
  } catch {
    throw new Error(`${label} 不是有效的 Base64`);
  }
  if (decoded.byteLength < minBytes || decoded.byteLength > maxBytes) throw new Error(`${label} 长度无效`);
  if (bytesToBase64(decoded).replace(/=+$/, '') !== normalized.replace(/=+$/, '')) {
    throw new Error(`${label} 不是规范的 Base64`);
  }
  return decoded;
}
