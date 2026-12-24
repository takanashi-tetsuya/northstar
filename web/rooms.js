// Group chat protocol parts without any user interface: addresses, the owner
// form of a private group, invitations and XEP-0402 bookmarks.
import { NS, bareJid, child, contactJid, localpart, xmlEscape } from './xmpp.js?v=20261223-4';

const MAX_NAME_CHARACTERS = 120;
const MAX_NICK_CHARACTERS = 64;
const MAX_REASON_CHARACTERS = 500;
const MAX_PASSWORD_CHARACTERS = 255;

export const ROOM_CONFIG = 'http://jabber.org/protocol/muc#roomconfig';

function shortText(value, limit) {
  const text = String(value ?? '').replace(/[\s\p{Cc}\p{Cs}]+/gu, ' ').trim();
  return [...text].slice(0, limit).join('');
}

// A password means exactly what it says, so it is used unchanged or not at all.
function roomPassword(value) {
  const text = String(value ?? '');
  return [...text].length > MAX_PASSWORD_CHARACTERS || /[\p{Cc}\p{Cs}]/u.test(text) ? '' : text;
}

function optionalJid(value) {
  try { return contactJid(String(value ?? '').split('/')[0]); } catch { return ''; }
}

export function validNick(value) {
  const nick = String(value ?? '').trim();
  return Boolean(nick) && [...nick].length <= MAX_NICK_CHARACTERS && !/[\p{Cc}\p{Cs}<>&/]/u.test(nick);
}

// A name alone means a room of this server; `room@service` names any room.
export function roomAddress(value, service) {
  const text = String(value ?? '').trim();
  return contactJid(text.includes('@') ? text : `${text}@${service}`);
}

export function roomRecord(jid, { name = '', nick, password = '' }) {
  return {
    jid,
    // The name that the room announces wins over the name a user gave it.
    givenName: shortText(name, MAX_NAME_CHARACTERS),
    roomName: '',
    name: shortText(name, MAX_NAME_CHARACTERS) || localpart(jid),
    // `nick` is the one in use; it differs while another client has the other.
    wantedNick: nick,
    nick,
    password,
    features: new Set(),
    members: new Map(),
    affiliates: new Map(),
    affiliatesReady: false,
    omemoRoomVerified: false,
    omemoRoomError: 'Room encryption context has not been verified yet',
    joined: false,
    joinState: 'idle',
    joinError: '',
    joinErrorCondition: '',
    joinAttempt: 0,
    nickAttempt: 0,
    mayCreate: false,
    automatic: false,
    unread: 0,
    kind: 'group',
  };
}

// Returns whether the visible name changed. A room without a title announces
// its localpart, which says nothing that the address does not say already.
export function nameRoom(room, { roomName, givenName }) {
  if (roomName !== undefined) room.roomName = shortText(roomName, MAX_NAME_CHARACTERS);
  if (givenName !== undefined) room.givenName = shortText(givenName, MAX_NAME_CHARACTERS);
  const local = localpart(room.jid);
  const announced = room.roomName.toLowerCase() === local ? '' : room.roomName;
  const name = announced || room.givenName || local;
  if (name === room.name) return false;
  room.name = name;
  return true;
}

// OMEMO needs to know every reader, so a new group is members-only and shows
// the real addresses. Everything else keeps the default of the service.
export function privateRoomForm(name) {
  const fields = [
    ['muc#roomconfig_roomname', shortText(name, MAX_NAME_CHARACTERS)],
    ['muc#roomconfig_persistentroom', '1'],
    ['muc#roomconfig_membersonly', '1'],
    ['muc#roomconfig_publicroom', '0'],
    ['muc#roomconfig_whois', 'anyone'],
  ];
  return `<x xmlns='${NS.X_DATA}' type='submit'><field var='FORM_TYPE' type='hidden'><value>${ROOM_CONFIG}</value></field>${
    fields.map(([field, value]) => `<field var='${field}'><value>${xmlEscape(value)}</value></field>`).join('')
  }</x>`;
}

// XEP-0045 7.8.2 (through the room) and XEP-0249 (directly from the inviter).
export function parseInvitation(message) {
  const user = child(message, 'x', NS.MUC_USER);
  const invite = user && child(user, 'invite', NS.MUC_USER);
  if (invite) {
    const jid = optionalJid(message.getAttribute('from'));
    if (!jid) return null;
    return {
      jid,
      from: optionalJid(invite.getAttribute('from')),
      mediated: true,
      reason: shortText(child(invite, 'reason', NS.MUC_USER)?.textContent, MAX_REASON_CHARACTERS),
      password: roomPassword(child(user, 'password', NS.MUC_USER)?.textContent),
    };
  }
  const direct = child(message, 'x', NS.CONFERENCE);
  const jid = direct && optionalJid(direct.getAttribute('jid'));
  const from = direct && optionalJid(message.getAttribute('from'));
  if (!jid || !from) return null;
  return {
    jid,
    from,
    mediated: false,
    reason: shortText(direct.getAttribute('reason'), MAX_REASON_CHARACTERS),
    password: roomPassword(direct.getAttribute('password')),
  };
}

// Invitations read back from the stored state of this browser.
export function storedInvitation(value) {
  const jid = optionalJid(value?.jid);
  if (!jid) return null;
  return {
    jid,
    from: optionalJid(value.from),
    mediated: value.mediated === true,
    reason: shortText(value.reason, MAX_REASON_CHARACTERS),
    password: roomPassword(value.password),
  };
}

export function parseBookmark(item) {
  const conference = child(item, 'conference', NS.BOOKMARKS);
  const jid = conference && optionalJid(item.getAttribute('id'));
  if (!jid) return null;
  const nick = child(conference, 'nick', NS.BOOKMARKS)?.textContent.trim() || '';
  return {
    jid,
    name: shortText(conference.getAttribute('name'), MAX_NAME_CHARACTERS),
    nick: validNick(nick) ? nick : '',
    password: roomPassword(child(conference, 'password', NS.BOOKMARKS)?.textContent),
    autojoin: ['true', '1'].includes(conference.getAttribute('autojoin')),
    extensions: child(conference, 'extensions', NS.BOOKMARKS),
  };
}

export function bookmarkPayload({ jid, name, nick, password, extensions }) {
  // Other clients keep their own data in <extensions/>; XEP-0402 asks everyone
  // to preserve it.
  const kept = extensions ? new XMLSerializer().serializeToString(extensions) : '';
  return `<conference xmlns='${NS.BOOKMARKS}' autojoin='true'${
    name && name !== localpart(jid) ? ` name='${xmlEscape(name)}'` : ''
  }>${nick ? `<nick>${xmlEscape(nick)}</nick>` : ''}${
    password ? `<password>${xmlEscape(password)}</password>` : ''
  }${kept}</conference>`;
}

export function nextNick(nick, attempt) {
  return `${[...nick].slice(0, MAX_NICK_CHARACTERS - 4).join('')}-${attempt + 1}`;
}

// The real address of the author of a group message, or '' where the room does
// not tell it. A nickname is no answer for an old message: somebody else may
// use it by now.
export function roomMessageAuthor(message, { archived, replayed, encrypted, occupant }) {
  const named = (name, namespace) => [...message.children]
    .filter((node) => node.localName === name && node.namespaceURI === namespace)
    .at(-1);
  // The archive names the author itself and stores no such claim of a member.
  if (archived) {
    const item = child(named('x', NS.MUC_USER), 'item', NS.MUC_USER);
    return bareJid(item?.getAttribute('jid') || '');
  }
  // The room announced who has the nickname. Only what it replays to somebody
  // who joins carries the author, behind anything that the author wrote.
  if (!replayed) return occupant;
  const author = bareJid(named('x', NS.MUC_SENDER)?.getAttribute('jid') || '');
  // Not every service names it. The keys of the present occupant prove whether
  // an encrypted message is theirs; nothing proves it for a readable one.
  return author || (encrypted ? occupant : '');
}

// Everybody who can read the room. A members-only room lists them all; in an
// open room only the occupants are known, and nobody else receives a message.
export function roomReaders(room, lists) {
  const readers = new Map();
  if (room.features.has('muc_membersonly')) {
    const hidden = lists.find((list) => list.error);
    if (hidden) throw hidden.error;
  }
  for (const { affiliation, jids } of lists) {
    for (const jid of jids || []) readers.set(jid, affiliation);
  }
  for (const member of room.members.values()) {
    if (!member.jid) throw new Error('群聊没有公开所有在场成员的真实地址');
    if (!readers.has(member.jid)) readers.set(member.jid, member.affiliation || 'none');
  }
  return readers;
}
