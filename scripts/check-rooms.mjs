import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

globalThis.DOMParser = class DOMParser {};
globalThis.XMLSerializer = class XMLSerializer {
  serializeToString(element) { return `<${element.localName}/>`; }
};

const {
  NS, XmppClient, bareJid, child, randomId, xmlEscape,
} = await import('../web/xmpp.js');
const { sameMessage } = await import('../web/history.js');
const {
  ROOM_CONFIG, bookmarkPayload, nameRoom, nextNick, parseBookmark, parseInvitation, privateRoomForm,
  roomAddress, roomMessageAuthor, roomReaders, roomRecord, storedInvitation, validNick,
} = await import('../web/rooms.js');

const element = (localName, namespaceURI, attributes = {}, ...content) => ({
  localName,
  namespaceURI,
  children: content.filter((item) => typeof item !== 'string'),
  textContent: content.map((item) => (typeof item === 'string' ? item : item.textContent)).join(''),
  getAttribute: (name) => attributes[name] ?? null,
});
const ROOM = 'team@conference.example.com';
const ALICE = 'alice@example.com';
const BOB = 'bob@example.com';

// Addresses and nicknames.
assert.equal(roomAddress(' Team ', 'conference.example.com'), ROOM);
assert.equal(roomAddress('team@rooms.example.org', 'conference.example.com'), 'team@rooms.example.org');
for (const value of ['', 'a b', 'team@', 'team@conference.example.com/nick', '<x>']) {
  assert.throws(() => roomAddress(value, 'conference.example.com'), `${value} must not name a room`);
}
assert.ok(validNick('爱丽丝 A.'));
for (const nick of ['', ' ', 'a/b', '<a>', 'a'.repeat(65), 'a\nb']) assert.ok(!validNick(nick));
assert.equal(nextNick('alice', 1), 'alice-2');
assert.ok(validNick(nextNick('a'.repeat(64), 3)));

// The title of the room wins over the name that a user or a bookmark gave it.
const room = roomRecord(ROOM, { name: 'Project', nick: 'alice', password: 'secret' });
assert.equal(room.name, 'Project');
assert.equal(room.wantedNick, 'alice');
assert.equal(nameRoom(room, { roomName: 'team' }), false, 'a localpart is not a title');
assert.equal(nameRoom(room, { roomName: 'Team\u0000 room' }), true);
assert.equal(room.name, 'Team room');
nameRoom(room, { roomName: '', givenName: '' });
assert.equal(room.name, 'team');

// OMEMO needs members with real addresses, so a new group must have both.
const form = privateRoomForm("Bob's <team>");
assert.ok(form.startsWith(`<x xmlns='${NS.X_DATA}' type='submit'>`) && form.includes(ROOM_CONFIG));
assert.ok(form.includes('<value>Bob&apos;s &lt;team&gt;</value>'));
for (const [field, value] of [['membersonly', '1'], ['persistentroom', '1'], ['publicroom', '0'], ['whois', 'anyone']]) {
  assert.ok(form.includes(`<field var='muc#roomconfig_${field}'><value>${value}</value></field>`), `${field} is missing`);
}

// Invitations through the room name the inviter inside, direct ones outside.
const mediated = parseInvitation(element('message', NS.CLIENT, { from: ROOM }, element('x', NS.MUC_USER, {},
  element('invite', NS.MUC_USER, { from: `${ALICE}/phone` }, element('reason', NS.MUC_USER, {}, ' Join\nus ')),
  element('password', NS.MUC_USER, {}, ' two  words '))));
assert.deepEqual(mediated, { jid: ROOM, from: ALICE, mediated: true, reason: 'Join us', password: ' two  words ' });
const direct = parseInvitation(element('message', NS.CLIENT, { from: `${BOB}/laptop` },
  element('x', NS.CONFERENCE, { jid: ROOM, reason: 'Hello' })));
assert.deepEqual(direct, { jid: ROOM, from: BOB, mediated: false, reason: 'Hello', password: '' });
assert.equal(parseInvitation(element('message', NS.CLIENT, { from: BOB }, element('x', NS.CONFERENCE, { jid: 'conference.example.com' }))), null);
assert.equal(parseInvitation(element('message', NS.CLIENT, { from: `${ROOM}/alice` }, element('x', NS.MUC_USER))), null);
assert.equal(parseInvitation(element('message', NS.CLIENT, { from: BOB }, element('body', NS.CLIENT, {}, 'hi'))), null);
assert.deepEqual(storedInvitation(JSON.parse(JSON.stringify(mediated))), mediated);
assert.equal(storedInvitation({ jid: 'nowhere' }), null);
assert.equal(storedInvitation(null), null);

// Bookmarks keep what other clients stored in them.
const bookmark = parseBookmark(element('item', NS.PUBSUB, { id: ROOM }, element('conference', NS.BOOKMARKS,
  { name: 'Team', autojoin: '1' }, element('nick', NS.BOOKMARKS, {}, 'alice'), element('extensions', NS.BOOKMARKS))));
assert.equal(bookmark.autojoin, true);
assert.equal(
  bookmarkPayload(bookmark),
  `<conference xmlns='${NS.BOOKMARKS}' autojoin='true' name='Team'><nick>alice</nick><extensions/></conference>`,
);
const plain = parseBookmark(element('item', NS.PUBSUB, { id: ROOM }, element('conference', NS.BOOKMARKS)));
assert.deepEqual([plain.autojoin, plain.name, plain.nick], [false, '', '']);
assert.equal(bookmarkPayload({ ...plain, name: 'team' }), `<conference xmlns='${NS.BOOKMARKS}' autojoin='true'></conference>`);
assert.equal(parseBookmark(element('item', NS.PUBSUB, { id: 'conference.example.com' }, element('conference', NS.BOOKMARKS))), null);

// Whoever can read a group must be known before anything is encrypted for it.
const forbidden = Object.assign(new Error('forbidden'), { condition: 'forbidden' });
const lists = [{ affiliation: 'owner', jids: [ALICE] }, { affiliation: 'admin', jids: [] }, { affiliation: 'member', jids: [BOB] }];
room.features = new Set(['muc_membersonly']);
assert.deepEqual([...roomReaders(room, lists)], [[ALICE, 'owner'], [BOB, 'member']]);
assert.throws(() => roomReaders(room, [...lists.slice(0, 2), { affiliation: 'member', error: forbidden }]), /forbidden/);
room.features = new Set(['muc_open']);
room.members.set('carol', { nick: 'carol', jid: 'carol@example.com', affiliation: '' });
assert.deepEqual(
  [...roomReaders(room, [{ affiliation: 'owner', error: forbidden }])],
  [['carol@example.com', 'none']],
  'an open room is read by its occupants only',
);
room.members.set('dave', { nick: 'dave', jid: '' });
assert.throws(() => roomReaders(room, lists), /真实地址/);

// What the client sends for a group.
const client = Object.create(XmppClient.prototype);
const sent = [];
client.sendRaw = (xml) => sent.push(xml);
client.sendIq = (xml, options) => { sent.push([xml, options.type, options.to]); };
client.joinRoom(ROOM, "al'ice", { password: '<secret>', history: false });
assert.equal(sent.pop(), `<presence xmlns='${NS.CLIENT}' to='${ROOM}/al&apos;ice'><x xmlns='${NS.MUC}'><history maxstanzas='0'/><password>&lt;secret&gt;</password></x></presence>`);
client.joinRoom(ROOM, 'alice');
assert.ok(sent.pop().includes(`<x xmlns='${NS.MUC}'></x>`));
client.setMucAffiliation(ROOM, `${BOB}/phone`, 'member');
assert.deepEqual(sent.pop(), [`<query xmlns='${NS.MUC_ADMIN}'><item affiliation='member' jid='${BOB}'/></query>`, 'set', ROOM]);
assert.throws(() => client.setMucAffiliation(ROOM, BOB, 'owner'));
assert.ok(client.inviteToRoom(ROOM, BOB).startsWith('invite-'));
assert.ok(sent.pop().includes(`<invite to='${BOB}'/>`));
client.declineRoomInvitation(ROOM, ALICE);
assert.ok(sent.pop().includes(`<decline to='${ALICE}'/>`));

// Who wrote a group message. The archive names the author; live, the nickname
// belongs to whom the room announced; only a replay carries the room's element.
const CAROL = 'carol@example.com';
const claim = (jid) => element('x', NS.MUC_SENDER, { jid });
const archivedAuthor = (jid) => element('x', NS.MUC_USER, {}, element('item', NS.MUC_USER, jid ? { jid } : {}));
const author = (children, options) => roomMessageAuthor(
  element('message', NS.CLIENT, { from: `${ROOM}/nick` }, ...children),
  { archived: false, replayed: false, encrypted: false, occupant: BOB, ...options },
);
assert.equal(author([claim(CAROL), archivedAuthor(`${ALICE}/phone`)], { archived: true }), ALICE);
assert.equal(author([], { archived: true, encrypted: true }), '', 'an archive that hides addresses leaves the nickname');
assert.equal(author([claim(CAROL), archivedAuthor('')], { archived: true }), '');
assert.equal(author([claim(CAROL), archivedAuthor(CAROL)]), BOB, 'a member named another author');
assert.equal(author([claim(CAROL)], { occupant: '' }), '');
assert.equal(author([claim(CAROL), claim(ALICE)], { replayed: true }), ALICE, 'the room adds its element last');
assert.equal(author([], { replayed: true }), '');
assert.equal(author([], { replayed: true, encrypted: true }), BOB);

// Run the current functions of the page on incoming messages.
const pageSource = fs.readFileSync(new URL('../web/client.js', import.meta.url), 'utf8');
const excerpt = (from, to) => pageSource.slice(pageSource.indexOf(from), pageSource.indexOf(to));
const messageSource = [
  excerpt('function scopedWireMessageId(', '// Waits for one conversation, or for all of them.'),
  excerpt('// The id under which `archive` stored', '// How far this browser has read an archive'),
  excerpt('function resourcepart(', 'async function sendEncryptedReceipt('),
].join('\n');

function page({ subscription = 'both' } = {}) {
  const group = roomRecord(ROOM, { name: 'Team', nick: 'bob' });
  group.archive = { synced: true, newest: null };
  group.members.set('bob', { nick: 'bob', jid: BOB });
  const state = {
    account: BOB,
    config: { domain: 'example.com' },
    archive: { synced: true, newest: null },
    contacts: new Map([[ALICE, { jid: ALICE, subscription }]]),
    messageLanes: new Map(),
    messages: new Map(),
    messagesReady: true,
    pendingMessages: [],
    rooms: new Map([[ROOM, group]]),
    securityModes: new Map(),
    unreadablePeers: new Set(),
  };
  const calls = { decrypted: [], receipts: [], invitations: [] };
  state.omemo = {
    ready: true,
    async decrypt(message, sender) {
      calls.decrypted.push(sender);
      if (sender !== ALICE) throw new Error('not a session of this sender');
      return { body: 'secret', trustState: 'tofu', receiptRequest: true };
    },
  };
  state.xmpp = { phase: 'online', sendMessage: (to) => calls.receipts.push(['readable', to]) };
  const context = {
    NS, bareJid, child, console, parseInvitation, randomId, roomMessageAuthor, sameMessage, state, xmlEscape,
    decodeAttachment: () => null,
    ensureContact: (jid) => {
      if (!state.contacts.has(jid)) state.contacts.set(jid, { jid, subscription: 'none', transient: true });
      return state.contacts.get(jid);
    },
    humanError: (error) => error.message,
    isOmemoMessage: (message) => Boolean(child(message, 'encrypted', NS.OMEMO2)),
    mergeMessages: (peer, messages) => state.messages.set(peer, [...state.messages.get(peer) || [], ...messages]),
    moveArchiveCursor() {},
    receiveInvitation: (invitation) => calls.invitations.push(invitation),
    renderConversations() {},
    renderMessages() {},
    sendEncryptedReceipt: async (to) => { calls.receipts.push(['encrypted', to]); },
    showTyping() {},
    storeMessage: async () => {},
  };
  const queueMessage = vm.runInNewContext(`${messageSource}\nqueueMessage;`, context);
  const receive = async (message, detail = {}) => {
    queueMessage({ element: message, archived: false, timestamp: null, ...detail });
    while (state.messageLanes.size) await Promise.all(state.messageLanes.values());
  };
  return { calls, group, queueMessage, receive, state };
}

let messageNumber = 0;
const message = (from, type, ...content) => element('message', NS.CLIENT, {
  from, to: BOB, type, id: `message-${messageNumber += 1}`,
}, ...content);
const encrypted = element('encrypted', NS.OMEMO2);
const text = (value) => element('body', NS.CLIENT, {}, value);
const catchup = { archived: true, purpose: 'catchup', room: ROOM, timestamp: '2026-12-24T10:00:00Z' };

// The author left, and somebody else has the nickname now.
{
  const { calls, group, receive, state } = page();
  group.members.set('alice', { nick: 'alice', jid: CAROL });
  await receive(message(`${ROOM}/alice`, 'groupchat', encrypted, archivedAuthor(ALICE)), { ...catchup, archiveId: 'a1' });
  await receive(message(`${ROOM}/bob`, 'groupchat', encrypted, archivedAuthor(ALICE)), { ...catchup, archiveId: 'a2' });
  await receive(message(`${ROOM}/alice`, 'groupchat', text('readable')), { ...catchup, archiveId: 'a3' });
  assert.deepEqual(calls.decrypted, [ALICE, ALICE]);
  assert.deepEqual(
    state.messages.get(ROOM).map(({ body, failed, outgoing, senderJid, senderNick }) => [body, failed, outgoing, senderJid, senderNick]),
    [['secret', false, false, ALICE, 'alice'], ['secret', false, false, ALICE, 'bob'], ['readable', false, false, '', 'alice']],
  );
  assert.deepEqual(calls.receipts, [], 'a receipt went to a group');
}

// Live, the author is the occupant at the time of arrival, whatever the message claims.
{
  const { calls, group, queueMessage, receive, state } = page();
  group.members.set('alice', { nick: 'alice', jid: ALICE });
  queueMessage({ element: message(`${ROOM}/alice`, 'groupchat', encrypted), archived: false, timestamp: null });
  group.members.delete('alice');
  group.members.set('carol', { nick: 'carol', jid: CAROL });
  await receive(message(`${ROOM}/carol`, 'groupchat', claim(ALICE), text('forged')));
  await receive(message(`${ROOM}/carol`, 'groupchat', claim(BOB), text('not mine')));
  assert.deepEqual(calls.decrypted, [ALICE]);
  assert.deepEqual(
    state.messages.get(ROOM).map(({ body, outgoing, senderJid }) => [body, outgoing, senderJid]),
    [['secret', false, ALICE], ['forged', false, CAROL], ['not mine', false, CAROL]],
  );
}

// A private message inside a group belongs to no conversation, also after
// leaving and on another client of its author. Nobody gets an answer.
{
  const { calls, receive, state } = page();
  const request = element('request', NS.RECEIPTS);
  await receive(message(`${ROOM}/alice`, 'chat', text('psst'), request));
  await receive(message(`${ROOM}/alice`, 'chat', element('x', NS.MUC_USER, {}, element('invite', NS.MUC_USER, { from: CAROL }))));
  state.rooms.clear();
  await receive(message(`${ROOM}/alice`, 'chat', text('psst'), request));
  await receive(element('message', NS.CLIENT, { from: BOB, to: `${ROOM}/alice`, type: 'chat', id: 'sent' }, text('psst')));
  assert.equal(state.messages.size, 0);
  assert.deepEqual([...state.contacts.keys()], [ALICE]);
  assert.deepEqual([calls.receipts, calls.invitations], [[], []]);
  await receive(message(ROOM, 'normal', element('x', NS.MUC_USER, {}, element('invite', NS.MUC_USER, { from: ALICE }))));
  assert.equal(calls.invitations.length, 1, 'an invitation of the room itself was dropped');
}

// A receipt shows that this user is online.
for (const [subscription, answered] of [['both', true], ['from', true], ['to', false], ['none', false], [undefined, false]]) {
  const { calls, receive, state } = page({ subscription });
  if (!subscription) state.contacts.clear();
  await receive(message(`${ALICE}/phone`, 'chat', text('hello'), element('request', NS.RECEIPTS)));
  await receive(message(`${ALICE}/phone`, 'chat', encrypted));
  assert.equal(state.messages.get(ALICE).length, 2);
  assert.deepEqual(calls.receipts, answered ? [['readable', ALICE], ['encrypted', ALICE]] : [], `subscription ${subscription}`);
}

console.log('browser group chat unit checks passed');
