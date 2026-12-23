import assert from 'node:assert/strict';

globalThis.DOMParser = class DOMParser {};
globalThis.XMLSerializer = class XMLSerializer {
  serializeToString(element) { return `<${element.localName}/>`; }
};

const { NS, XmppClient } = await import('../web/xmpp.js');
const {
  ROOM_CONFIG, bookmarkPayload, nameRoom, nextNick, parseBookmark, parseInvitation, privateRoomForm,
  roomAddress, roomReaders, roomRecord, storedInvitation, validNick,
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

console.log('browser group chat unit checks passed');
