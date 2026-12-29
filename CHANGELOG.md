# Changelog

All notable Northstar changes are documented here. Protocol support claims are
normative only in [XEP_MATRIX.md](docs/XEP_MATRIX.md), and unresolved release
boundaries are normative only in [docs/KNOWN_ISSUES.md](docs/KNOWN_ISSUES.md).

## [0.3.0] - Release notes (publication date: GitHub Releases)

[The 0.3 summary](docs/changelog/v0.3.md) describes the changes for users and
operators. This list contains all of them.

- Count failed logins for each pair of address and account. In 0.2.0 anybody
  could lock an account out by repeating wrong passwords for it. Addresses that
  the owner used in the last 30 days and FAST tokens are not affected by the
  failures of others, and one address can no longer try many accounts.
- Deliver messages from an address that many people share, such as an office or a
  VPN. In 0.2.0 the server refused everything that anybody there sent once 1,200
  messages, typing notifications and read markers had come from the address
  within a minute.
- Log every refused login with the address, the account and the reason, for
  example for fail2ban. The default of `RUST_LOG` is now `info`.
- **Changed default:** a new account needs an invitation
  (`INVITATION_REQUIRED=true`). Set it to `false` to keep open registration.
- Reset a forgotten password on the administration page, with
  `POST /api/v1/admin/users/{id}/password`, or on the host with
  `xmpp-server admin reset-password USERNAME` (migration 0255).
- Publish the administration page under Compose, on the loopback address of the
  host only. `WEB_ADMIN_BIND` may leave the loopback interface if
  `TRUSTED_PROXY_IPS` and `WEB_ADMIN_GATEWAY_TOKEN_FILE` are set; every request
  must then come through that proxy with the token.
- Start under Compose with a copy of `.env.example`. Its `LOG_DIR` named a
  directory that the container does not have, and the server never started.
- Load a renewed certificate on `SIGHUP`. `scripts/install-certificate.sh`
  verifies and installs one for the Compose deployment and works as a certbot
  deploy hook. Certificates with elliptic-curve keys pass the check with
  OpenSSL 4 as well.
- Check a deployment on its host with `scripts/check-deployment.sh`, which
  needs no development tools. `release-preflight.sh --production` includes it.
- End the connections of an account on a server without Redis when its sessions
  were revoked by a command on the host.
- Describe the installation of a public server from DNS to daily operation in
  the [installation guide](docs/INSTALL.md).
- Web client: keep conversations across reloads and new sign-ins. Decrypted
  messages are stored in the browser, sealed with keys of the same browser
  profile. They stay after signing out; **Remove this device and erase
  local encryption keys**, a remote retirement of the device and the switch
  **Keep message history in this browser** erase them. Earlier versions stored
  no decrypted text.
- Web client: accept the first key of a contact's device automatically, so
  that new users can talk before they compare fingerprints. This is less
  strict than before: a server that lies about the first key is not noticed
  until the fingerprints are compared. Changed keys still block, and once one
  device of a contact is verified, every new device of that contact needs
  confirmation.
- Web client: ask before a new device of the own account can read along. A
  notice shows its fingerprint and when it was first seen, and nothing is
  encrypted to it until the user confirms it. A line in the conversation says
  when a contact starts to use a new device.
- Web client: exchange OMEMO messages with applications that only implement
  the older version 0.3 (`eu.siacs.conversations.axolotl`), such as Gajim
  2.6.0. Each device is addressed in the newest version it announces.
- Web client: add group invitations, a member list, removal of members and
  account bookmarks. Groups created there are private rooms in which every
  member can write.
- Web client: open the encryption keys again after a first message was read but
  not answered. 0.2.0 refused them at the next sign-in with "Transferred OMEMO
  session is not canonical", and that browser could not sign in any more. The
  stored keys are intact and work again after the upgrade.
- Web client: stay connected while nobody types. The server ends a stream on
  which it hears nothing for `C2S_IDLE_TIMEOUT_SECONDS`, so a quiet page lost
  its connection and its groups every five minutes. A connection that died
  silently, for example during a sleep, is noticed and replaced.
- Web client: ask for a decision when a verified contact uses a new device,
  instead of reporting missing keys.
- Web client: change the password in the settings, localize dates and the
  remaining texts, fetch the newest messages missed while away, and reconnect
  with increasing delays instead of signing out after one failure.
- Send the web files with `Cache-Control: no-cache`, and confirm a browser's
  copy only when it carries the time of the installed file. A browser that kept
  files of 0.2.0 may need one reload after the upgrade.
- Add an [upgrade guide](docs/UPGRADE_FROM_0.2.0.md). With separate database
  roles, 0.2.0 needs the migrations first and
  `scripts/reconcile-database-roles.sh --apply` afterwards, which creates the
  new logins `northstar_storage` and `northstar_auth`.
- Accept a registration form that a client returns together with its labels, as
  Gajim does. Keep the stream open for up to 300 seconds while somebody fills
  it in, and answer pings meanwhile. Explain a refused registration or password
  change in words.
- Name the `jabber:client` namespace on stanzas sent over WebSocket and BOSH.
- Offer the room archive as `muc#roomconfig_enablearchiving` instead of
  `muc#roomconfig_enablelogging`, which means public logs. Gajim switches the
  latter off in every private room, which left those rooms without history.
  Owners of such rooms can switch the archive on again. The fields of the room
  configuration now have labels.
- Send a resumed stream (XEP-0198) the roster changes it missed (migration
  0254). The first roster change after a resumption used to close the
  connection, which could lose the request that caused it, such as accepting
  a contact.
- Federation with other server software: accept the certificates that public
  authorities issue today, which name server authentication alone. Northstar
  asked other servers for a certificate for client authentication, so
  certificate login never succeeded with a public certificate.
- Federation: understand Dialback answers that use the prefix declared on the
  stream header, as Prosody and ejabberd send them. Dialback with them always
  failed. Continue with Dialback when the other server refuses certificate
  login, as ejabberd 24.12 does with such certificates, let another server
  choose Dialback although its certificate is valid, and answer its Dialback
  questions on a stream that it has authenticated.
- Federation: try an unreachable server again at least every five minutes
  instead of every hour. Messages waited up to an hour after it came back.
- Ask applications for acknowledgements (XEP-0198 `<r/>`). Many acknowledge
  only when asked: their messages stayed unacknowledged, were delivered again
  after a reconnection, and the server closed the connection after 512 of
  them. `SM_MAX_UNACKED_STANZAS` is now 2048.
- Probe a quiet connection after half of `C2S_IDLE_TIMEOUT_SECONDS` and close it
  only when there is no answer. Applications that send nothing while nobody
  types lost their connection every five minutes.
- Allow 240 messages a minute for each account instead of 60, and add no
  penalty when an application without the proof of work reaches the limit.
  Typing notifications and read markers count as well, so a lively conversation
  in an ordinary application ran into the limit, and every further typing
  notification prolonged the refusal, up to hours.
- Deliver messages from the time offline before new ones that arrive during the
  sign-in. A new message could overtake older ones of the same sender.
- Show group messages in the web client whose author has left the group since,
  and never attribute them to whoever uses the nickname now.
- Take a person who leaves a room out of it at once. With an application that
  uses XEP-0198 the server kept the place for up to 90 seconds, and whoever
  joined meanwhile saw the person as present.
- Do not show private messages inside a group as group messages in the web
  client, and send delivery receipts and other automatic answers only to
  contacts who may see your presence.
- Deliver a message at once when it is sent at the moment the recipient comes
  online. Without a cluster it stayed in the offline queue until the next
  login, although the application was connected. Applications that sign in with
  Bind 2 now also get, with their first presence, what was stored since they
  signed in.
- Deliver offline messages after a connection broke while it received them. A
  client that came back within a minute got none of them until the login after
  that. The end of a connection now frees them at once. Once a minute the
  server also looks for stored messages whose recipient is connected, for
  example after a crash of the server or when a client came back without
  resuming its session.
- Keep a client visible after it started again without resuming its session, as
  a phone does when it closes an application. Five minutes later its contacts
  saw it go offline and the members of its rooms saw it leave, although it was
  connected. Its unconfirmed messages now arrive at the next login instead of
  after those five minutes.
- Resume a session (XEP-0198) when the client comes back before the server has
  noticed that the old connection is dead, as after a change from Wi-Fi to the
  mobile network. The server refused every such resumption.
- Keep what a room or another server sends while a client has lost its
  connection. A message or a presence that was on its way at that moment was
  lost without a trace, and room messages from other servers were refused, so
  that a room could remove the person (migration 0268).
- Show and archive a room message from another server only once. After an
  interrupted connection the other server sends a message again if it did not
  learn that it arrived, and the room took it for a new one unless the client
  of the sender had given it an `origin-id`.
- Keep a room message that waited for an interrupted connection to another
  server when its sender has gone offline meanwhile. The answer that the sender
  is gone passed the waiting message, and the room then refused it.
- Keep the messages of a room for a client that is away while the server
  restarts. When the client resumed its session, it was in the room again but
  never got what had been said in between. The messages were only in the
  history of the room. A cluster still has this gap, see `SM-CLUSTER-RESTART`
  in `docs/KNOWN_ISSUES.md` (migration 0269).
- Give a device that has lost its connection for a moment what the other
  devices of the account get meanwhile: messages, copies of sent messages,
  presence, changes of the contact list and of the block list, and PubSub
  events such as bookmarks. It resumed its session and never knew that it had
  missed them. Contacts who sign in during that time now see the device as
  online, and so do the other devices of the account.
- Tell a device that signs in which other devices of the account are online
  (RFC 6121).
- End a temporary room that nobody has been in for 24 hours. When the server was
  killed while people were in it, the room stayed forever and kept its name.
- Do not delay the events of all rooms for up to 30 seconds when a client
  resumes its session while one of them is on its way to it.
- Let a client start anew when it has missed something. When more waited for a
  client than the server keeps, the rest was dropped, and the client could
  resume its session and never knew. Strangers on other servers can fill at
  most a quarter of that space.
- Tell the devices of an account about each other's end when two of them
  disconnect at the same moment.
- Tell the rooms on other servers when a client leaves for good after it has
  resumed its session once. It stayed in the list of the people in the room.
- Send a room message to somebody who joins at the same moment. It could be
  missing from both the history and the live messages.
- Deliver receipts and read markers to a person who is offline. The sender got
  an error for each, and the ticks stayed missing.
- Send the current presence when a contact on another server is accepted. It
  used to arrive with the next change of the status.
- Show a person as offline when they withdraw the permission or remove the
  contact, on the same server and on others. They kept appearing online.
- Change the password from an XMPP application when the server uses separate
  database logins, as the Compose deployment does (migration 0256). It was
  refused with an internal error.
- Send the result of a password change or an account removal before the
  connection ends. With XEP-0198 the application only saw a lost connection.
- Do not let strangers register themselves as members of a members-only room.
  The registration of XEP-0045 made anybody a member who knew the address of
  the room, on the same server or another, and so opened the room and its
  archive. 0.2.0 has the same defect: check the member lists of such rooms
  after the upgrade (migration 0258).
- Remove the author and room data that a member adds to a group message, so
  that nobody can pose as another author.
- Do not name the people in a hidden or members-only room to other accounts of
  the server that ask for the list.
- Bound the work for one XML frame. Many nested namespace declarations in a
  small frame kept a processor busy for up to minutes, even before signing in.
  At most 64 declarations are now in scope at once, and a client that has not
  signed in may send at most 64 KiB in one element.
- Limit what other servers can use up: a room message asks for at most 20
  invitations, and what their users cause in rooms may fill half of the
  federation queue, so that local users can always send.
- Accept presence from other servers when the index of capabilities is full. A
  server that floods it displaces its own entries, and an application that
  never answers no longer blocks others of the same kind.
- Bound the memory for one connection: at most 4 MiB wait for an application
  that does not read or acknowledge. After five minutes the connection ends and
  can be resumed. Pages of an archive end at 1 MiB, lists of published items at
  4 MiB; the application asks for the rest.
- Check room passwords apart from account passwords, so that joins cannot block
  logins, and refuse more attempts for a while after five wrong passwords.
- Count only checked, wrong passwords against an account, so that a stranger
  who sends other requests in its name cannot slow its owner down, and store
  nothing for logins that merely ask (migration 0260). The administration page
  no longer depends on the count of an account.
- **Changed default:** publish the public ports of the Compose deployment on
  IPv4 only (`PUBLIC_BIND_ADDRESS`). Docker hands on IPv6 connections from one
  internal address, and all their users shared the limits for one address. The
  installation guide shows how to publish IPv6.
- Do not let strangers block the passkey login of an account by starting many
  logins in its name, and do not tell them which names have an account when a
  passkey login starts or a registration is refused. The database now protects
  the stored public keys of passkeys as well (migration 0261).
- Start the server however many files the upload directory has; more than
  16,384 kept it from starting. Failed or late storage work no longer stops
  the server either, and an upload is refused before the volume is full: 5 % of
  it, at most 1 GiB, stays free for the database.
- Limit the rooms that users of other servers can create: one remote user as
  many as an account, one remote domain a tenth of `MAX_MUC_ROOMS_TOTAL`, all
  remote users half of it. Existing rooms are not affected (migration 0259).
- Give each publisher of PubSub and PEP events, and all users of one other
  server together, at most an eighth of the event outbox, and PubSub nodes half
  of it. One account could fill it, and avatars, bookmarks and OMEMO device
  lists of everybody else then failed for an hour (migration 0262).
- Node owners can approve, change and remove the subscriptions of others but no
  longer subscribe people who did not ask for it. One other server holds at
  most a quarter of the subscriptions of a node.
- **Changed default:** users of other servers can no longer create PubSub nodes
  and MIX channels here (`FEDERATED_CREATION_ENABLED=false`). What they have
  keeps working, and MUC rooms are not concerned.
- Apply the block list of a user to the people who write in a MIX channel too,
  not only to the channel. Whoever is taken off the list of allowed addresses
  of a channel leaves it, and its lists and open invitations have a limit
  (migration 0263).
- Limit the messages that a user can get from other servers: 200 an hour from
  all strangers together, 150 of them from one domain, and 3,600 from one
  contact. Beyond that the sender gets an error; group chats that the user
  joined are not concerned.
- Let strangers on other servers use only a quarter of the offline queue of a
  user, and invitations from rooms another quarter. They could fill it, and
  then nobody could leave a message (migration `0266`).
- Charge the last item that a new subscriber gets to the subscriber. Somebody
  who subscribed again and again could stop the PubSub and PEP publishes of
  another user. Notifications for a server that is gone or blocked no longer
  use up the share of the publisher either.
- Leave room for the invitations of the owners and administrators of a MIX
  channel. A single participant could use up all of them. The invitations of
  somebody who is banned from the channel no longer work.
- Ask before the web client trusts an old device of the own account that had no
  keys at first and publishes some later. Such a device no longer stops
  messages from being sent.
- Deliver the error of a message that another Northstar server refused. It was
  dropped as malformed, so nobody learned that the address does not exist or
  that a limit was reached. A server that writes the namespace on every element
  is understood as well.
- Send a PubSub or PEP notification once in a cluster. Two nodes that looked for
  work at the same moment could both take it (migration `0265`).
- Hand the answers of the MIX service of another server to the client that
  asked it. Asking for the channels and reading the archive of a channel got no
  answer, and errors and private messages of a channel were lost.
- Never store the pages of another archive that a client reads. Without
  `REQUIRE_ENCRYPTED_ARCHIVE`, reading the history of a room on another server
  filled the archive of the reader with copies.
- Name the cause when a backup image of another version refuses the database,
  and say in the upgrade guide that every image has to be built again.
- Do not tell other servers which names have an account when they ask for a
  vCard or for features.
- Keep the change log of one contact list below 8 MiB (migration 0264).
- Limit inbound connections of other servers in total, per address and in the
  time before they authenticate, and limit Dialback verifications.
- Retry after temporary Dialback errors instead of returning messages, and keep
  room members of other servers when this server is short of capacity.
- Return messages to a domain that does not exist after three attempts, not
  after up to seven days.
- Count every message of an application against its allowance, also those with
  unknown content, and large ones once for each 16 KiB. Delivery receipts,
  which others cause, have an allowance of their own.
- Remove an archive id that claims to come from this server from a message to a
  room.
- Do not tell strangers which names have an account: about half of the unknown
  names were answered with an SCRAM iteration count that no account has.
- Let applications with ordinary SASL resume a session after a short
  interruption, and any application after a change of network. The defaults of
  `SM_REQUIRE_SAME_DEVICE` and `SM_IP_BINDING` are now `false` and `none`. An
  application that names its device in SASL2 can still resume only sessions of
  that device.
- Let applications built on libstrophe, such as Profanity, sign in. They ended
  the connection because `<enabled/>` said `resume='false'`.
- Put the file name at the end of a download address. Applications recognise
  pictures and name files by it, and an encrypted file has nothing else to go
  by.
- Let users back in at once after the server stopped without closing its
  sessions (a crash, a killed process or a power failure). For up to two
  minutes the server treated the old sessions as live: it did not answer a
  resumption and refused a login with the same resource. A single server now
  ends them when it starts (migration 0257).
- Start the server of the Compose deployment again after a reboot of the host
  or a restart of Docker (`restart: unless-stopped`). An XEP-0133 `shutdown`,
  which is off by default, therefore acts like `restart` there;
  `XMPP_RESTART_POLICY=on-failure` changes this.
- Let a new connection take the place of an earlier one of the same account
  and resource, which often belongs to a network that is gone. The server
  refused the new one with a conflict until it noticed that the old one was
  dead.
- Let an application back into its rooms right after the server restarted or
  the connection was lost. The occupant that its earlier connection left behind
  refused every nickname as a conflict for up to 90 seconds, so applications
  such as Gajim gave up and stayed outside.
- Tell members from other servers when the server of a room restarted. They
  lost their place without a word and their applications went on showing a
  room that no longer sent them anything. They now get the notice that local
  members already had (status 332) and can join again (migration 0257).
- Keep members from other servers in a room when the connection between the
  servers ends. Every member that had joined over that connection was removed
  without being told, for example when its server restarted or, with Prosody,
  after five quiet minutes. A member now leaves when it says so, when its
  server answers that it is gone, or when its server could not be reached for
  about 15 minutes, and it is told in the last case (status 333).
- Believe another server that a contact went offline, over whichever connection
  it says so. After a restart of that server the news was dropped, and the
  contact stayed online on the screen. The server also no longer forgets which
  events the contacts of another server want when a connection ends, so they
  keep learning about new devices and avatars.
- Send what waits for another server as soon as that server is back. The
  oldest message could wait for up to five minutes more, and after a crash of
  this server for up to two (migration 0257).
- Name `urn:xmpp:extdisco:2` once in the features of the server, and only
  while a TURN or STUN server is configured. With TURN it appeared twice, which
  makes the capabilities of the server invalid (XEP-0115).
- Accept several files at once. Every upload changes one shared row, and the
  server refused an upload with a 409 or 503 when another one, of any account,
  held that row. Applications do not repeat a refused upload, so files sent
  together were lost. The server now waits for a moment, and requests above the
  limit per address wait for their turn instead of failing. The cleanup worker
  no longer occupies both connections of the storage pool for seconds after an
  upload.
- Send PEP events, such as a contact's new OMEMO device, to contacts on other
  servers. Their server asks an account's application which events it wants, and
  Northstar refused the question because a server is in nobody's contact list.
- Finish room events that nobody can receive any more, or that their recipient
  blocks, at once. The server tried each of them 16 times over hours, wrote a
  warning every time and kept a failure record.
- Offer uploads only on the upload service in service discovery. The server's
  own address announced them as well, twice, and refused them, so an application
  that asked there could not send files.
- Build the Windows package again, and check it in CI.
- `scripts/check-deployment.sh` reports image tags in `.env` that do not match
  the version of the files.
- Cluster: deliver a lost private message of a room also when the node of its
  recipient takes up the retry. That attempt was wasted before, and with bad
  luck every one until the message expired after 120 seconds.
- Keep the type and label of an emptied secret field in a returned form, so
  that clients do not show the next password in clear text.
- Give the lease of a REST request back after lock contention. A sign-in or
  registration that met one was refused for up to 180 seconds.
- Accept `localhost`, `127.0.0.1` and `[::1]` alike as the browser origin when
  `PUBLIC_URL` names one of them over plain HTTP.
- Update SQLx to 0.9.1 and object_store to 0.14.3. The lock file now carries
  `libsqlite3-sys` 0.40 and no longer carries `humantime`, so the RustSec
  ignores for RUSTSEC-2026-0459 and RUSTSEC-2026-0542 are removed; only the
  chrono notice (RUSTSEC-2026-0543) remains, through object_store.
- Deliver PubSub and PEP notifications on every cluster node that holds a
  resource of the recipient, not only the first node that accepts, and carry
  presence-based `pubsub#show-values` to the other nodes. A bare-JID
  notification now reaches only available resources with a non-negative
  priority, as other headline messages do (RFC 6121).
- Widen the outbound XML gate to every production Rust file, with a zero
  budget for unlisted files, and build the PIE export, STARTTLS and stream
  close fragments, host-meta, operator notices and several XEP payloads with
  the structured XML builder. Escaping now replaces characters XML 1.0 forbids
  and keeps tab, newline and carriage return in attribute values. Fix PIE
  import losing those characters in attributes and MAM stanza-id reassertion
  producing malformed XML when the stanza has a self-closing child.
- Rename the server's Cargo package and binary target from `rust-xmpp-server`
  to `northstar-server`. The installed release executable is still
  `xmpp-server`. Log targets under `rust_xmpp_server` move to
  `northstar_server` (update `RUST_LOG` filters), and the sample Prometheus
  job is now `northstar-server`.
- Complete S2S outbox deliveries on peer ACK when XEP-0198 is negotiated,
  with bounded acknowledgement waits and retries after disconnection.
- Add optional Web Passkeys with one-use challenges and device-bound XMPP login.
- Persist cross-node account revocations with account changes, retaining events
  across lost Redis notifications and acknowledging each node separately.
- Let standard registration clients wait for rate limits to clear; send private
  PoW challenges only after explicit opt-in.
- Require Extended Master Secret for TLS 1.2 and reject invalid XML characters
  before the browser sends a stanza.
- Validate account push sources, IQ response senders and MAM archive identities
  in the browser client before updating local state or completing requests.
- Reply to browser-resource pings and return errors for unsupported IQ requests.
- Use the canonical account returned by login for XMPP authentication, and allow
  contacts on other XMPP domains subject to server federation policy.
- Stop upload lease renewal when the request is cancelled.
- Set certificate fixture key identifiers explicitly for OpenSSL 4 compatibility.
- Hide a retracted MIX channel message in subscribers' personal MAM, HTTP
  history and PIE export as well, including when the retraction arrives before
  the original or as a verified remote reflection.
- Let message retraction and MUC moderation succeed while a legal hold covers
  the message: online history shows the tombstone and the held original stays
  available to governed export.
- Return `northstar-legal-hold-chain-v3` from new legal-hold exports, adding
  each record's display change (retraction or moderation) to the hashed record;
  exports started before the upgrade finish in v2.
- Render local and federated MUC MAM results with the same projection.
- Keep concurrent federated MUC MAM requests within the S2S outbox row, byte
  and per-domain limits.
- Deliver MUC groupchat, retractions, private messages, voice requests and
  invitations only to the occupants committed with the command, so a reused
  nickname or a replaced room never receives them.
- Hide real JIDs in delayed MUC management events when either the policy
  committed with the event or the policy at delivery hides them.
- Leave an MUC room with status 332 when a stream resumption cannot prove its
  suspended occupancy, instead of restoring it.
- Answer an owner's configuration request for an expired locked room with
  item-not-found, and a federated ping to the sender's own occupant from that
  occupant.
- Reserve 8 MiB stacks for runtime threads, so debug builds no longer abort on
  deep MUC invitation paths.
- Keep a MIX channel's PAM membership, subscriptions and roster item in step
  with its Core membership, and push each roster change with the version and
  annotation committed together.
- Forward the invitation and ANON preferences of a remote MIX PAM join to the
  remote channel.
- Apply MIX preference, information and configuration forms only to the
  submitted fields, against the locked channel, and accept configuration only
  from the owner at that moment.
- Answer service discovery for a hidden MIX channel exactly as for an absent
  one, and let a channel creation succeed when linking its MUC mirror fails.
- Deliver durable MIX messages only to the account that held the address when
  they were queued, so an account recreated under the same name does not
  receive the old account's messages.
- Return relayed MIX IQ replies and their timeouts only to the original
  connection, and give a retried federated MIX invitation its original token.
- Expire all stale MIX presence at startup, including rows that were locked or
  beyond the first page.
- Deliver a message to a recipient online only on another cluster node
  immediately instead of on replay, and send bare-JID messages to the
  highest-priority non-negative resource across the cluster.
- Deliver personal messages only to the exact account, sign-in and connection
  chosen when the message was accepted, so a recreated account or a replaced
  connection never receives them.
- Reject messages, retractions and Push changes from a connection whose
  password was changed or whose account was reset or disabled.
- Apply blocks, privacy lists and roster changes made just before a message
  commits, and deny messages when a selected active privacy list has gone
  until the client selects one again.
- Let a retraction cancel its original while it is still queued offline and
  unclaimed, refuse retractions marked no-store, and let a recreated account
  reuse retraction IDs.
- Apply the client message policy to S2S and component traffic.
- Deliver the queued copy on Bind 2 when its archived copy has gone, and
  recheck block and privacy policy before each replayed message.
- Send Message Carbons only to resources that had Carbons enabled when the
  message was accepted and still have them enabled at delivery.
- Take Push response counts from one snapshot and never send a stale Push
  claim.
- Drop rate-limited client error messages silently.
- Deliver roster pushes to each resource in version order, never older than
  its last roster request, repairing a gap from the roster journal or
  resynchronizing the resource. A resource that requests a version older
  than the pushes it already received gets the complete roster.
- Push blocklist changes in revision order and recover lost pushes within 30
  seconds (migration 0165).
- Answer an automatically approved federated subscription with subscribed
  instead of an error, and acknowledge a revocation with unsubscribed.
- Deliver federated presence, probe replies and subscription notices to
  resources on every cluster node, and drop S2S presence whose sender domain
  differs from the authenticated peer.
- Send no reply to presence probes from blocked contacts.
- Apply roster grants, blocks and privacy lists to full-JID IQs and cached
  capability answers; denied requests get service-unavailable.
- Send unavailable on block only to contacts that could see the user, and
  restore presence on unblock only when both sides' policy allows it. A
  domain/resource block now matches only that exact JID.
- Stop renewing an expired active privacy list on policy reads, and consider
  resources on every cluster node when changing or removing the default
  privacy list.
- Use the default privacy list for PEP notifications only when the resource
  has no active list.
- Omit denied occupants' presence and history when joining an MUC room, and
  apply the receiving resource's privacy list to MIX channel copies.
- Send unavailable presence at the end of a session to the audience captured
  before it ended, retrying a refused target once.
- Reject privacy and blocklist commands from a connection whose password was
  changed or whose account was reset or disabled.
- Settle both subscription directions when removing a disabled local contact.
- Fix a deadlock between a MIX presence-sharing change and a roster update on
  the same item.
- Reject re-enabling an account whose deletion has started, through both the
  REST API (409) and XEP-0133.
- Stop the last enabled administrator from deleting its own account
  (`not-allowed`). Add `xmpp-server admin promote USERNAME`, which uses the
  migrator credentials to make an enabled account an administrator.
- Hide a MUC room still awaiting its initial configuration from a new account
  that reuses a deleted creator's address, in disco and MUC MAM.
- Fix deadlocks between concurrent administrator account changes: REST status
  changes and XEP-0133 account commands now queue on the administrator lock
  before locking any account.
- Keep sessions that sign in with the new password while a password change
  commits: XEP-0077 and REST password changes now end only the sessions and
  resumable streams that predate the change, on every node.
- Stop a new account at a deleted account's address from inheriting its MIX
  channel owner and administrator roles. A channel whose last owner account is
  deleted is frozen until a server administrator assigns owners through the
  channel's configuration form; participants can still leave and read it.
  Owner and administrator lists can no longer name a local address that has no
  account. Migration `0167` drops existing local roles that cannot be tied to
  the current account and freezes channels left without owners.
- Stop a new account at a deleted account's address from inheriting its PEP
  subscriptions to other accounts' nodes, with their subids, quota use and
  last-item replay. Migration `0168` binds new subscriptions of local accounts
  to the account; existing subscriptions count only for an account created no
  later than the subscription.
- Start every node of a new deployment that shares the same bootstrap
  administrator configuration: a node that loses the empty-database bootstrap
  to another node now uses the committed administrator instead of failing.
- Count public registrations, not current accounts, against
  `REGISTRATION_RATE_PER_HOUR`: deleting an account no longer frees its slot,
  and accounts created by an administrator no longer use one. An invitation
  that expires while its registration waits for it is now rejected.
- Accept registration on every node as soon as an administrator reopens it:
  a node whose cached setting still reads closed no longer refuses the
  submission, and a node whose cached setting still reads open refuses it
  before consuming the proof of work or deriving the password.
- Let an HTTP registration retry with the same idempotency key and body
  after a refusal that clears on its own (registration closed, hourly limit
  or account capacity reached) without solving a new proof of work.
- Report an OMEMO recovery transfer whose deadline has passed as `expired`
  in the source poll and transfer responses whether or not the cleanup job
  has run; a swept transfer used to read `revoked`. The poll judges both
  deadlines by database time, not the node's clock.
- Add `POST /api/v1/admin/users/{id}/revoke_credentials` for a compromised
  account: it ends the account's sessions and deletes its Passkeys and
  unconsumed OMEMO device transfers, which password changes and disabling
  keep (migration 0170).
- Finish an XEP-0077 account removal only under the deletion request's
  lease: the client path leases its own request, and a finalizer whose lease
  expired (a paused recovery worker, or a client path the worker took over)
  no longer tears down sessions, deletes the account or sends its
  cancellation presence.
- Commit a deleted account's `unsubscribe`/`unsubscribed` presence for remote
  contacts to the durable S2S outbox in the deleting transaction, on the
  XEP-0077 and the administrator path alike: a crash after the deletion no
  longer loses them, and administrator deletions now send them. Contacts on
  the services this server hosts receive none, and a peer whose outbox
  allowance is full loses its cancellation rather than holding the deletion
  back.
- Deliver a deleted account's `unsubscribe`/`unsubscribed` presence to its
  local contacts only on the exact account incarnation the deleting
  transaction locked, each ahead of the roster push it caused: an account
  recreated at a contact's address no longer receives the former account's
  cancellation, and contacts connected to other cluster nodes now receive it.
- Deliver the same exact cancellation presence and reverse roster pushes to
  the local contacts of accounts deleted through the XEP-0133 administrator
  commands, which sent them none; a contact the same batch deletes receives
  nothing.
- Refuse the publication of a login whose device epoch a later login on the
  same device already published, instead of activating it with an epoch
  already stale, and lock the account before the epoch stage so publication
  can no longer deadlock against account deletion.
- Recheck the account generation when a resource binding or inline stream
  resumption without a device identifier is published: a password change,
  disable or account recreation committed between authentication and the
  success response now refuses the session instead of making it routable.
- Stop concurrent FAST logins of one account from deadlocking each other in
  PostgreSQL: finalization no longer upgrades its account lock, and every
  FAST write of a device now runs in one lock order behind a per-device
  gate, so logins on other devices of the account never wait for it.
- Refuse a login for an account other than the stream's `from` address
  before checking its password: on SASL2 such a login could record a
  successful sign-in or upgrade the stored verifier before it was refused.
  It now counts against the login rate limit on SASL2 and FAST as it already
  did on legacy SASL.
- Read the account states and device epochs of the periodic session
  authorization sweep in one statement, so a single pass no longer
  disconnects a session for a device replacement committed after an account
  change it missed.
- Read the MAM metadata of a SASL2 Bind2 response after the binding
  commits, so it no longer omits messages archived while the binding was
  being committed. A request that also offers inline stream resumption no
  longer fails on that read when the resumption succeeds, and a read that
  fails after the binding committed closes the stream instead of reporting
  an authentication failure.
- Stop deriving SCRAM upgrade material that is never stored when a passkey
  is added or removed: the password step now only verifies the password.
- Stop failing a password login when another login of the same account
  upgraded its stored SCRAM verifier during password verification, as two
  nodes with different iteration settings could do. The later login now
  succeeds and keeps the verifier the earlier one stored.
- Replay a completed REST login without verifying its password again. The
  replay is already bound to the same request body and a still-live session,
  so a retry no longer fails when password verification is overloaded or its
  backend is unavailable.
- Stop issuing a Passkey challenge prepared from credentials that changed
  before it was stored. Such a ceremony could only fail after the user
  completed it on their authenticator: adding a Passkey neither excluded a
  key added meanwhile nor counted it toward the 10-key limit, and signing in
  offered a key version that can no longer be accepted. The start now
  prepares its options again, and reports that the service is busy if the
  credentials keep changing.
- Undo the group chat part of a XEP-0198 resume when a later step of the
  resume fails, as it could when the server was short of memory. The rooms
  stay with the suspended stream, so a later resume can still restore them,
  instead of being left half-moved.
- Keep a stream resumable when storing its XEP-0198 state times out as the
  client disconnects. Contacts no longer see it go offline, and the retry no
  longer fails because the session's lease was already released. If the
  state is never stored, the session ends when it would have expired.
- Deliver the updates a client deferred with XEP-0352 (Client State
  Indication) when it resumes its XEP-0198 stream; they were dropped when
  the stream was suspended. Updates beyond the stream's replay limits are
  still dropped.
- Advertise the FAST exporter mechanism before the endpoint and unbound
  ones, so clients that follow the server's order use the only token proof
  bound to its connection. All three mechanisms remain available.
- Revoke a resumable XEP-0198 stream that was being stored while its
  account's password changed or the account was disabled: the change now
  waits for the stream and then revokes it, instead of leaving it resumable
  under the old credentials. Selecting a privacy list no longer takes the
  session's lease for writing (migration 0171).
- Keep accepting XMPP clients when the server runs out of file descriptors
  or socket buffers. The listener now waits a second and tries again, and
  the readiness check reports the node as not ready until it accepts again;
  before, one such error stopped the node. A connection that fails while it
  is being accepted is skipped.
- Stop writing to a TCP client once its session is revoked, as WebSocket
  already did: stanzas still queued for it are no longer sent.
- Use the current certificate for STARTTLS when it was replaced after the
  client connected but before it started TLS.
- Answer a BOSH session request refused for lack of capacity with the
  XEP-0124 condition `policy-violation`, as the other capacity refusals
  already did, instead of the undefined `resource-constraint`.
- Keep renewing the other clustered session routes when one renewal fails;
  the pass stops early only after three failures in a row, and the node
  still reports itself not ready until a pass succeeds.
- Finish every other claimed row of an account-wide, global or
  authorization-generation SM teardown when one row's effects fail, then
  report the failure; the failed row is retried after its lease.
- Admit BOSH browser clients from the same origins as WebSocket: the origin
  of `PUBLIC_URL` and those in `WEBSOCKET_ALLOWED_ORIGINS`. BOSH responses no
  longer send `Access-Control-Allow-Origin: *`; they name an admitted origin
  and send `Vary: Origin`. A request from any other origin is terminated with
  `policy-violation`, and its preflight is refused with 403. Requests without
  `Origin`, from native clients, are unaffected.
- Count an IPv6 client's connections against `MAX_CONNECTIONS_PER_IP` by its
  /64 network, so rotating addresses within one network no longer escapes the
  limit; `CONNECTIONS_PER_IP_IPV6_PREFIX` (32-128, default 64) sets the prefix
  and 128 restores exact addresses. An IPv4-mapped IPv6 address now counts as
  its IPv4 address.
- Tell a client why the server ended its session. TCP and WebSocket streams
  now end with a stream error before closing: `conflict` when another
  connection replaced the session, `not-authorized` after a password change,
  credential revocation, account disable or deletion, `policy-violation` when
  an administrator or a policy ended it, and `system-shutdown` when the server
  is stopping or can no longer confirm the session. TCP previously closed
  without a word, and WebSocket sent a bare `<close/>`. BOSH reports a
  replaced or deauthorised session as `remote-stream-error` carrying the
  stream error, instead of `system-shutdown`. Shutdown still leaves an SM
  session resumable.
- Leave stream management off when the server refuses to enable it because
  it cannot size the session's queued stanzas; the refusal previously left
  SM half-enabled, still counting stanzas and answering acknowledgement
  requests for a session the client was told had failed.
- Let operators set the native client TLS handshake and idle limits with
  `C2S_TLS_HANDSHAKE_TIMEOUT_SECONDS` (default 15),
  `C2S_NEGOTIATION_IDLE_TIMEOUT_SECONDS` (default 15) and
  `C2S_IDLE_TIMEOUT_SECONDS` (default 300). The defaults are the former fixed
  values, and streams advertise the configured idle limits as XEP-0478
  `idle-seconds`.
- Deliver the reply to a stanza whose stream management checkpoint outlasts
  the frame budget, then close the stream with `connection-timeout` and keep
  it resumable. The stanza was already counted in the acknowledged `h`, but
  the connection previously closed with `internal-server-error`, dropped the
  reply and refused resumption.
- Refuse new uploads from a disabled account, including one being deleted:
  a slot request is answered with `forbidden` and a PUT into a slot issued
  earlier is rejected, while re-sending an upload that already completed is
  still accepted (migration 0172). A slot request refused because the
  database was busy is still answered with `resource-constraint` but is no
  longer logged as exhausted quota.
- Retry the last database step of an upload when another upload briefly
  holds the capacity lock, instead of answering 503 after the whole file was
  sent and making the client send it again.
- Release an upload's claim when its lease renewal gives up, so the client's
  retry a second later can upload again instead of waiting for the lease to
  lapse. A node with a different storage backend now refuses the upload
  before reading the file.
- Serve uploaded files with `Cache-Control: private`, so shared caches no
  longer keep serving a file after its owner deletes it.
- Clean up interrupted uploads on versioned S3 buckets: the attempt's object
  is found with HEAD and deleted at its exact version, instead of failing for
  about 13 hours, dead-lettering and keeping its capacity charged.
- Answer a request that finds its anti-abuse state held by another request
  (for example a second request from the same address) as retryable: HTTP
  returns 503 `service_unavailable` and XMPP registration and password
  change return `wait/resource-constraint`, instead of a 500 or
  `internal-server-error` logged as a server fault.
- Keep logins, registrations and password changes across the cluster
  available while a report, appeal, administrator change or retention policy
  change is running. These requests now reserve their `Idempotency-Key` in a
  short transaction of their own, and a failed attempt still leaves no
  record of the key. A retry with the same key that finds the original
  request still running, including a login, registration or password change,
  is answered 409 at once and told to retry a second later instead of
  waiting for the original request.
- Keep a moderation case whose appeal or legal hold was created while the
  retention purge was choosing what to delete; previously the purge could
  delete the report together with the new appeal.
- Stop failing one of two simultaneous first logins of the same account
  while the welcome message is claimed; exactly one login delivers it.
- Update serde_json to 1.0.157. Untrusted JSON that embeds a crafted raw
  value can no longer bypass the nesting limit and overflow the stack
  ([RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html)),
  and raw values read from a map are validated
  ([RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html)).
- Write FAST tokens only through typed database functions; the runtime
  database login loses its direct access to the token table (migration
  0173). A compromised server process can no longer revive a revoked token,
  reset its replay counter, extend its strong-authentication chain or write
  one for a disabled account. Upgrade every node together: an older node's
  FAST logins fail once grants are reconciled.
- Write REST API sessions only through typed database functions; the
  runtime database login keeps read access to the session table only
  (migration 0174). Every login, passkey logins included, now writes an
  audit row, and a compromised server process can no longer extend a
  session, move it to another account or open one for a disabled or rotated
  account. Upgrade every node together: an older node's REST logins fail
  once grants are reconciled.
- Stage and publish XEP-0388 user-agent login epochs only through typed
  database functions; the runtime database login keeps read access to the
  published epochs only (migration 0175). A compromised server process can no
  longer lower a device's epoch, publish one without its own live
  connection, or stage one for a disabled or rotated account. Upgrade every
  node together: an older node's SASL2 logins with a user-agent id fail once
  grants are reconciled.
- Lease, renew, release and hold account-deletion finalization requests only
  through typed database functions; the runtime database login keeps read
  access to the requests only (migration 0176). The retry delay after a
  failed finalization is now derived in the database from the attempt count,
  2 to 1024 seconds, so a compromised server process can no longer postpone
  or erase a pending deletion. Upgrade every node together: an older node's
  deletion finalizer fails once grants are reconciled.
- Create and revoke registration invitations, and hold one for an idempotent
  replay, only through typed database functions that also write the audit
  row; the runtime database login keeps read access to invitations only
  (migration 0177). A compromised server process can no longer create an
  unaudited or unbounded invitation, attribute one to an account that is not
  an enabled administrator, or reinstate a revoked or exhausted one. Upgrade
  every node together: an older node's invitation administration fails once
  grants are reconciled.
- Prepare, seal, consume and revoke OMEMO device transfers, and clean expired
  ones, only through typed database functions that also write the audit row;
  the runtime database login keeps read access to the recovery counters,
  transfers and poll capabilities only (migration 0178). A compromised server
  process can no longer roll back the consumed high-water fence, reopen or
  re-target a terminal transfer, consume a transfer without advancing the
  account's authorization generation and revoking its sessions and FAST
  tokens, or mutate a transfer without the account's live API session at the
  expected generation. Upgrade every node together: an older node's OMEMO
  recovery requests and recovery cleanup fail once grants are reconciled.
- Enable, disable, claim and settle XEP-0357 push registrations only through
  typed database functions; the runtime database login keeps read access to
  the registrations and their delivery correlations, and none to the enable
  rate limits (migration 0179). A compromised server process can no longer
  exceed the 16-registration quota or the 30-per-minute enable limit, register
  or disable on behalf of an account at a stale authorization generation,
  settle a correlation from another service, or reuse a correlation after it
  expires. The claim now counts spooled messages and pending subscriptions in
  one snapshot. Upgrade every node together: an older node's push
  registrations and push settlement fail once grants are reconciled.
- Fix XEP-0313 preference changes failing with `insufficient_privilege` under
  reconciled grants: the runtime login cannot lock the account row it held
  while replacing the preferences. The replacement now runs in one typed
  database function that takes that lock as the migration owner, and the
  runtime login keeps read access to the preferences only (migration 0180). A
  compromised server process can no longer write another account's
  preferences, a stale account's preferences, more than 500 JIDs or a JID with
  two policies. Upgrade every node together.
- Acquire, renew and release XEP-0160 offline replay leases only through
  typed database functions; the runtime database login keeps no privilege on
  the leases (migration 0181). A compromised server process can no longer
  read another resource's lease owner, take over a lease before it expires,
  renew or release a lease it does not own, or set a lease outside 75 to 300
  seconds. Upgrade every node together: an older node's offline replay fails
  once grants are reconciled.
- Append to and replace XEP-0198 resumption queues only through typed
  database functions; the runtime database login keeps read access to the
  queues only (migration 0182). A compromised server process can no longer
  queue a stanza for a session that is not suspended or has expired, exceed
  16384 stanzas or 64 MiB, append without advancing the outbound counter, or
  rewrite the queue of a session another connection owns. Upgrade every node
  together: an older node's stream resumption and suspension fail once grants
  are reconciled.
- Bind, renew, acknowledge, release and expire BOSH response fences over
  spooled messages only through typed database functions; the runtime
  database login keeps read access to the fences only (migration 0183). A
  compromised server process can no longer fence a message without the
  replay claim it holds, take over a live fence of another response, keep a
  fence beyond 300 seconds past its renewal or five minutes past its first
  ownership, renew an expired fence, or consume a fenced message without the
  owning session's acknowledgement. MIX response fences are unchanged.
  Upgrade every node together: an older node's BOSH delivery of spooled
  messages fails once grants are reconciled.
- Run the five triggers that keep message identity admissions in step with
  their spooled, archived and federation projections as owner-only database
  functions (migration 0184). Deleting a spooled message, an archived message
  or a federation outbox row keeps releasing or detaching its admission after
  the runtime database login loses its write access to the admission ledgers,
  and no database login can call the trigger functions directly.
- Admit, look up and expire the identities of spooled offline messages only
  through typed database functions; the runtime database login keeps read
  access to the admissions and no privilege on their capacity ledger
  (migration 0185). A compromised server process can no longer admit an
  identity for a message spooled to another recipient, exceed 4096 live
  admissions per recipient or 32768 per capacity shard, keep an admission
  beyond the offline retention plus one day, or remove one that still names a
  spooled message. Upgrade every node together: an older node fails to spool a
  message that carries an identity once grants are reconciled.
- Renew an offline replay lease at one database instant (migration 0186).
  The renewal from migration 0181 read the clock twice, so a renewed lease
  outlived its requested lifetime by a few microseconds.
- Admit, upgrade, release and expire personal message identities only
  through typed database functions; the runtime database login keeps read
  access to the admissions and loses its write access (migration 0187). A
  compromised server process can no longer admit an identity without a keyed
  authenticator and a durable projection, replace keyed evidence, remove an
  account's admissions outside that account's deletion, or expire an
  admission that still has a projection or whose delivery ended less than 720
  hours ago. Upgrade every node together: an older node fails to accept a
  chat message that carries an identity once grants are reconciled.
- Lease and complete welcome message and message-of-the-day deliveries only
  through typed database functions; the runtime database login keeps read
  access to the deliveries and loses its write access (migration 0188). A
  compromised server process can no longer lease a service message for a
  disabled account or a stale authentication generation, complete another
  lease's delivery, or remove delivery records that ended less than 90 days
  ago. Upgrade every node together: an older node stops delivering service
  messages once grants are reconciled.
- Keep S2S outbox usage in per-domain counters that triggers update, so an
  enqueue no longer counts and sizes the whole outbox while it holds the
  outbox lock (migration 0193). With 100,000 queued stanzas the admission
  check took about 13 ms and now takes under 1 ms. The counters include
  expired rows the sweep has not removed yet, so admission reads the exact
  live usage only when they reach a limit, and the limits mean what they did
  before. The runtime database login has no direct access to the counters.
- Move the personal retraction replay evidence behind eight typed database
  capabilities (migration 0194). The runtime login keeps only read access to
  `personal_retraction_intents` and `personal_retraction_action_projections`,
  so it cannot forge, rewrite or delete replay evidence, record a second
  projection plan, or bind a delivery the intent did not request. Upgrade
  every node together: an older node fails personal retractions once grants
  are reconciled.
- Accept XEP-0461 message replies that omit the `to` attribute. The
  specification only recommends it, and such replies were rejected with
  `bad-request`. A `to` that is present is still checked as a JID.
- Close four quota gaps that let one party crowd out others:
  - MIX IQ relays from requesters on one remote server now share a budget
    of 64 pending relays, since a remote server can mint any number of
    bare JIDs. Local requesters are not counted against it.
  - S2S resumption slots and replay memory are also capped for all domains
    under one registered name (twice one domain's share), so free
    subdomains cannot take every resumable session.
  - OMEMO recovery polling keeps at most 64 active /64 windows per IPv6 /48
    and 1,024 per /32, so one network block cannot fill the table.
  - On an open PubSub node, other publishers can no longer use up the
    creator's storage quota: the creator is charged only for their own
    items, and other publishers are refused once the total is full.
- Delete a retracted message's offline copy when its delivery claim has
  expired. The copy was kept and delivered again after the retraction.
- Limit each roster to 1,000 contacts by default (`ROSTER_MAX_ITEMS`,
  1 to 100000). Adding a contact past the limit, by roster set or by a
  subscription, is refused with `policy-violation`; updating existing contacts
  still works, and lowering the limit keeps the contacts already stored.
- Store an RFC 8266 comparison key with each MUC nickname reservation and
  live occupancy (migration `0195`) and make it unique per room. Nickname
  conflict checks now look up the key instead of normalizing every nickname in
  the room under the room lock, and the database stops two writers from taking
  nicknames such as `Alice` and `alice`. `migrate` fills the keys of existing
  rows; nicknames that already collide keep working for their holders.
- Move MIX delivery recipients and their BOSH response fences behind eighteen
  typed database capabilities (migration 0196). The runtime login keeps only
  read access to `mix_delivery_recipients` and `mix_bosh_delivery_fences`, so
  it cannot insert a recipient out of order, change a lease without its exact
  token, skip retry attempts, or remove a live BOSH fence it does not own.
  Upgrade every node together: an older node fails MIX deliveries once grants
  are reconciled.
- Move every runtime write and lock on spooled offline messages behind
  nineteen typed database capabilities (migration 0197). The runtime login
  keeps only read access to `offline_messages`, so it cannot release or
  acknowledge a copy under another delivery's claim, hold a claim longer than
  300 seconds, or retract or expire a copy that a live claim, a Stream
  Management queue, a BOSH response or a legal hold still owns. Upgrade every
  node together: an older node fails offline delivery once grants are
  reconciled.
- Move every runtime write and lock on the personal message archive behind
  twelve typed database capabilities (migration 0198). The runtime login
  keeps only read access to `message_archive`, so it cannot rewrite an
  archived message that a legal hold or a display overlay protects, store a
  MIX channel message twice, or expire held history. Upgrade every node
  together: an older node fails message archiving once grants are
  reconciled.
- Withdraw the runtime login's direct access to the three suspended-session
  helpers from migration 0114 (migration 0199). Only the resumption queue
  and OMEMO recovery capabilities call them now, so the runtime can no longer
  advance a suspended stream's counter or expire its resumption state
  outside those checks. Startup health now reports a leftover runtime grant
  on them. Upgrade every node together: an older node fails its role check
  once grants are reconciled.
- Let the runtime login take the whole-table locks it still needs through six
  typed capabilities (migration 0200). Without them, legal holds, held-record
  and audit exports, retraction, offline queue clearing and archive display
  changes failed with a permission error once grants from migrations 0197 and
  0198 were reconciled; the audit export lock on `audit_log` failed under
  production grants before that. The runtime lock gate now also checks
  `LOCK TABLE` modes against the runtime's privileges.
- Tighten the message capabilities (migration 0201). The retention sweeps
  clamp their cutoff to the database clock, so a runtime caller can no longer
  delete messages from the last day by passing a future cutoff, and a
  recipient's offline expiry refuses a negative default that used to empty
  the queue. Offline queue clearing and the archive and audit `SHARE`
  barriers act only for an enabled administrator. A personal display change
  now goes through one capability that rewrites the stanza or writes the
  legal-hold overlay itself, so the runtime keeps only read access to
  `personal_archive_display_changes`. Upgrade every node together.
- Move the first eight MUC tables behind database capabilities (migration
  0202). Room reservation, configuration, affiliations, MUC message storage,
  origin admissions, retention policies, display overlays and API destroy
  intents now go through functions that enforce one live room and owner, keep
  outcasts from registering a nickname, clamp MUC archive retention like the
  personal archive, and limit the archive `SHARE` barrier to an enabled
  administrator. The runtime keeps only read access to these tables. A
  disabled administrator can no longer change a room's retention policy.
  Upgrade every node together.
- Move the cluster MUC operation journal, outbox, delivery items, dead
  letters and their capacity ledgers behind database capabilities (migration
  0203). The functions accept only an operation for an event the room has
  allocated, a delivery whose digest and shard match its payload and id, and
  settlement by the live claim. The runtime keeps only read access to these
  seven tables. Upgrade every node together.
- Move cluster MUC occupancies behind database capabilities (migration
  0204). Joining checks the occupant's stored affiliation, the room's
  configuration and capacity, and the occupancy epoch the room allocated.
  Renewal, transitions, nickname changes and expiry act only on the exact
  occupancy owned by the calling node, and a room's occupancies are revoked
  only for a recorded destroy or locked-room expiry. The runtime keeps only
  read access to the table. Upgrade every node together.
- Hold a clustered room's lock while a join checks its capacity, so two
  joins can no longer both take the last seat (migration 0205). Applying a
  room configuration now removes an occupant who has become an outcast, as
  changing their affiliation already did.
- Move PEP node, item and subscription writes and locked reads behind
  database capabilities (migration 0206). The functions require an enabled
  owner account, store items only when the node persists them and trim them
  to the node's maximum, bind a subscription only to the enabled account that
  matches the subscriber JID, cap each node at 10,000 subscriptions and derive
  roster cancellation from the stored roster. The runtime keeps only read
  access to the three tables. Upgrade every node together.
- Serialize inserts of PEP subscriptions into one node, so two concurrent
  inserts can no longer both pass the 10,000-subscription limit
  (migration 0207).
- Move abuse report, report evidence and appeal writes and locked reads
  behind database capabilities (migration 0208). The database now derives
  each evidence item's hash, source and time from the reporter's own visible
  archived message, requires an enabled reporter or appellant, applies the
  moderation state rules and audits every moderation attempt. The runtime
  keeps only read access to the three tables. Upgrade every node together.
- Move anti-abuse actor states, proof-of-work challenges and challenge issue
  windows behind database capabilities (migration 0218). Actor-state
  contention is still a retryable busy outcome, a first-use state removed by
  cleanup is recreated and locked again, and a stored state is only written
  under its lock and never moves back to an older sequence. Issue limits and
  the global active-challenge limit are checked under the same capacity lock
  the runtime takes. The runtime keeps only read access to the three tables.
  The moderation purge now accepts a retention ceiling of 0 (no ceiling) or
  30 to 36,500 days; `MODERATION_RETENTION_DAYS` between 1 and 29 makes the
  purge job fail with an error instead of deleting anything. Upgrade every
  node together.
- Move rated-message proof admissions and their shard capacity counters
  behind database capabilities (migration 0222). A message admission is still
  reserved, reclaimed and accepted only under its key lock, with the same
  lease and payload checks, and the per-account limit of 4,096 and the
  per-shard limit of 32,768 live admissions are now checked by the database
  under locks it takes itself. The runtime keeps only read access to the two
  tables. Upgrade every node together.
- Move the anti-abuse key deployment authority and its history behind
  database capabilities (migration 0223). Bootstrap, the start of a key
  overlap, its sealing and the retirement of the previous key are each
  checked by the database under the same deployment lock as before, and the
  previous key is still retired only after its deadline and once no live
  durable row still needs it. The runtime keeps only read access to the two
  tables. Upgrade every node together.
- Move audit log writes behind a database capability (migration 0224). The
  server now records every audit event through one function that checks the
  action name and the details shape and lets the database choose the row's
  id and time; the runtime keeps only read access to the audit log. Upgrade
  every node together.
- Move account retention policy changes and legal hold creation behind
  database capabilities (migration 0209). A policy changes only for the
  account itself or an administrator, and an account that is not an
  administrator can only shorten its own retention. A legal hold is created
  only by an enabled administrator and records all its targets or none. The
  runtime keeps only read access to `user_retention_policies`, `legal_holds`
  and the six legal hold target tables. A hold title longer than 256
  characters is now rejected as invalid input. Upgrade every node together.
- Move the snapshot leases of paginated audit and legal hold exports, and the
  display cutoff of a legal hold export, behind database capabilities
  (migration 0210). Only an enabled administrator opens a lease, the database
  chooses its snapshot time, high-water mark, cutoff and expiry after the same
  writer barriers as before, and only the administrator who opened it
  continues or completes it. The runtime keeps only read access to
  `governance_export_leases` and `legal_hold_export_display_cutoffs`.
- Fix a race where an account with no retention policy yet could lengthen its
  own retention past a value an administrator was setting at the same time.
  Changes to one account's policy now wait for each other (migration 0210).
- Move MIX channel, role, access list, invitation and MUC mirror writes and
  locked reads behind database capabilities (migration 0211). The functions
  lock the channel and repeat the revision, frozen-state and role checks,
  keep the per-creator channel quota under the creator's lock, keep at least
  one owner, spend an invitation once and only on an allowlist channel, and
  admit nobody new to a frozen channel. The runtime keeps only read access to
  the six tables. Upgrade every node together.
- Move roster items, the roster change journal and pending presence
  subscriptions behind database capabilities (migration 0212). Each roster
  change bumps the roster version and journals itself in one call, the
  roster item limit and the federated pending caps are counted under the
  owner's account lock, and subscription requests need enabled accounts.
  The runtime keeps only read access to the four tables. Upgrade every node
  together.
- Move the S2S and component outbox and its enqueue generation row behind
  database capabilities (migration 0226). Admission still counts under the
  outbox advisory lock and the generation row, and only an admitted row
  advances the generation; the database derives the admission key and draws
  every claim's lease token, a lapsed lease can no longer be renewed, and
  expiry still leaves a row with a live lease to its owner. The runtime keeps
  only read access to both tables. Upgrade every node together.
- Move the PubSub and PEP event outbox, its ordering streams, capacity
  counters and dead letters behind database capabilities (migration 0225).
  Shard and per-domain capacity are counted under the same rows the capacity
  trigger locks, and a full queue now refuses the mutation cleanly; the
  database draws every claim's lease token, and a lapsed lease can no longer
  be renewed. The runtime keeps only read access to the five tables. Upgrade
  every node together.
- Move XEP-0054 vCards and XEP-0049 private XML storage behind database
  capabilities (migration 0221). The 8 MiB private storage budget is counted
  under the same account lock the server already takes, so concurrent writes
  cannot pass it, and a disabled account's vCard can no longer change. The
  runtime keeps only read access to both tables. Upgrade every node together.
- Move XEP-0016 privacy lists, default lists and active selections behind
  database capabilities (migration 0219). The 64-list limit is counted under
  the same account lock the server already takes, so concurrent list
  creations cannot pass it; a list that is the default or selected cannot be
  removed; and an expired active selection is never renewed. The runtime
  keeps only read access to the four tables. Upgrade every node together.
- Move XEP-0191 blocklists and their revision journal behind database
  capabilities (migration 0217). A block or unblock that changes the list
  advances the revision and journals the change in the same call, and the
  1,024-pattern limit is counted under the same account and block policy
  locks the server already takes, so concurrent blocks cannot pass it. The
  runtime keeps only read access to the three tables. Upgrade every node
  together.
- Move MIX business-intent replay, federated MIX IQ results and MIX source
  retraction facts behind database capabilities (migration 0231). A
  federated result is read and journaled under the same per-request lock the
  server already takes, so a writer that skips the lookup still waits, and a
  retraction fact is recorded only while both source locks are held. The
  runtime keeps only read access to the three tables. Upgrade every node
  together.
- Move the hosted MIX PAM membership projection and its subscription rows
  behind database capabilities (migration 0233). Remote joins and leaves take
  the same account and per-membership locks as before, complete or roll back
  only through their pending PAM request, and keep only the nodes that were
  requested; hosted memberships copy the channel participant's nick and nodes.
  The runtime keeps only read access to the two tables. Upgrade every node
  together.
- Move the MIX PAM operation journal behind database capabilities (migration
  0234). An operation becomes terminal only once its membership is resolved,
  enters reconciliation only after its deadline, keeps the fixed 90-second
  result lease, and counts delivery retries from the stored attempt count,
  dead-lettering the result at 20 attempts. The runtime keeps only read access
  to the journal. Upgrade every node together.
- Keep a PubSub node's limit of 10,000 subscriptions when an entity
  subscribes itself (migration 0235). Only owner subscription changes checked
  it before, so self-subscriptions could grow a node past the limit. The
  server now answers a subscription to a full node with the same limit error
  as the per-account limit; a subscriber that already holds a live
  subscription can still resubscribe. Upgrade every node together.
- Bind the REST administrator and account-owner database capabilities to the
  caller's own API session bearer (migration 0236). Creating and releasing a
  legal hold, the four governance export lease steps, the legal hold export
  lock, clearing the offline queue and changing a room or account retention
  policy now hash the presented bearer and lock the actor's account and live
  session until commit, so arbitrary runtime SQL can no longer act in an
  administrator's name with only their id. The previous actor-only database
  signatures are dropped. Upgrade every node together.
- Bind the remaining REST administrator database capabilities to the caller's
  own API session bearer (migration 0237). Creating and revoking an
  invitation, moderating a report or appeal, setting island mode and manually
  reconciling an operation or target now need the administrator's live
  bearer too. Changing an account's status, revoking a compromised account's
  credentials and retrying an upload dead letter compared the session's
  digest, which the runtime can read; they now take the bearer and hash it in
  the database. The five administrator SHARE barriers that only other
  capabilities call are no longer granted to the runtime. Upgrade every node
  together.
- Bind the account owner's own REST database capabilities to the caller's
  API session bearer (migration 0238). Changing the password, the recovery
  generation, passkey registration challenges, registration and removal, the
  OMEMO recovery prepare, seal, consume and revoke steps, and the session hold
  every REST mutation takes compared the session's digest, which the runtime
  can read; they now take the bearer and hash it in the database. Role
  reconciliation and the database init script now set
  `log_parameter_max_length=0` and `log_parameter_max_length_on_error=0` on
  the runtime role so statement logging never writes the bearers, and warn
  instead of failing when the control role is not a superuser. Run role
  reconciliation once after upgrading every node together.
- Move the decision to issue authentication material out of the runtime
  database login (migration 0239). A new `northstar_auth` login, opened as a
  separate pool from `AUTH_DATABASE_URL_FILE`, issues one-time grants bound
  to the account, its generation and the exact material; REST API session
  creation, FAST token issuance and the SCRAM upgrade at login now write
  only with a matching grant, and the XMPP password change capability moves
  to the new login. Production deployments need the new
  `northstar_auth_password` and `auth_database_url` secrets and role
  reconciliation before upgrading every node together.
- Bind XEP-0133 command sessions to stream credentials (migration 0240).
  After resource binding or an XEP-0198 resume the authentication pool
  records a credential for the stream's live-session lease; a command
  session needs the live credential of the administrator's stream, and a
  command claim stops working once that stream disconnects, moves, expires
  or its account's password changes or it is disabled. Commands open during
  the upgrade must be started again. Upgrade every node together.
- Bind the API operation journal's actor to the administrator's API session
  bearer (migration 0241). Enqueuing an administrator operation and both
  cancels now prove the administrator with its own bearer, and the journal
  records the generation the database reads, so the workers that claim,
  cross the point of no return, revoke or record a room destroy intent act
  only on an actor the database proved. Reconcile exact grants right after
  the migration and upgrade every node together.
- Take the registration decision away from the runtime database login
  (migration 0242). Registration now consumes a one-time grant from the
  `northstar_auth` login bound to the new account and its credentials, reads
  the invitation requirement and hourly limit from a database policy that
  only that login sets, and hashes the invitation itself. The policy starts
  invitation-only until a node applies its configuration at startup, so
  upgrade every node together and check the startup log line.
- Bind C2S MUC actors to stream credentials (migration 0243). A MUC change
  (affiliations, configuration, subject, roles, moderator retraction,
  destruction, room creation and a local join) now needs an actor proven in
  the same transaction by the stream credential of that actor's own live
  stream, and the database checks that actor's affiliation and role against
  XEP-0045's minimum. The database learns the hosted XMPP domain from the
  migrator, so a hosted account can no longer be passed off as remote. A
  lease renewal no longer waits for a running XEP-0133 command. Reconcile
  exact grants right after the migration and upgrade every node together.
- Release the initial live reservation of a direct message whose COMMIT
  outcome is unknown. When the reply to COMMIT was lost but the transaction
  committed, the stored row kept a reservation nothing would route, so
  replay skipped it for 60 seconds and a woken node then waited 300 seconds;
  a message to an online recipient could arrive about five minutes late.
  C2S and S2S ingress now release that exact claim and refresh the wake;
  without a stored row nothing changes.
- Keep a peer-domain credential withheld until an unbound domain is
  released. A failed release used to be followed by a re-issue under the
  still-live lease, which kept the unbound domain provable.
- Reproduce the cluster fault races of `ARCH-CLU` and `ARCH-CLU-DEGRADE` on
  one machine (`scripts/cluster-fault-db-wsl.sh`): the direct-commit gate
  and fence through COMMIT, both degraded admission policies, COMMIT cut
  before and after the server commits, cancelled and terminated
  transactions, a wake another node claims by polling, and the revocation
  worker's 2-second budget and critical stop. Multi-node mode stays
  experimental; see `docs/architecture/cluster-fault-evidence.zh-TW.md`.
- Refill MUC groupchat that a cluster node missed (migration 0250). The
  admission transaction numbers each groupchat and retraction per room, the
  cluster envelope carries the number, and each node tracks what every local
  occupant route received. Within a few seconds, worker
  `muc-groupchat-repair` sends missing messages from the room archive with a
  `<delay/>`, and a message the route already has is not sent again.
  Groupchat in rooms without logging is detected and counted but not
  refilled. Reconcile exact grants right after the migration; nodes can be
  upgraded one by one. Design and residuals:
  `docs/architecture/cluster-reliability.zh-TW.md`.
- Reconcile roster pushes and subscription requests across cluster nodes
  (migration 0251). Every 30 seconds worker `roster-reconcile` reads the
  roster version and aged pending requests of each node's local resources.
  A resource whose roster stays behind for two rounds gets the missing
  pushes from the roster journal, and an available resource gets pending
  subscription requests at least 60 seconds old that it never received; a
  request already delivered live to that connection is not sent again.
  Reconcile exact grants right after the migration; nodes can be upgraded
  one by one.
- Resend MUC private messages, voice requests and declines that a cluster
  node missed (migration 0252). A delivery to an occupant on another node
  is kept for up to 120 seconds in a bounded outbox and sent to that node
  only; the node acknowledges it once delivered or definitively dropped,
  and worker `muc-private-outbox` sends unacknowledged deliveries again. A
  connection does not receive the same delivery twice. Reconcile exact
  grants right after the migration; nodes can be upgraded one by one.
- Show a contact offline when its unavailable presence was lost between
  cluster nodes (migration 0253). Each node remembers the contacts its
  local resources last saw available on other nodes, and every 60 seconds
  worker `presence-liveness` checks whether they still have a session; a
  contact missing two checks in a row is sent as unavailable, so such a
  ghost clears within about three minutes. Presence content is still not
  stored. Reconcile exact grants right after the migration; nodes can be
  upgraded one by one.
- Require the peer-domain credential for remote PubSub, PEP and MIX actors
  too (migration 0249). A federated PubSub request, PEP subscription, MIX
  IQ or MIX message now carries the credential of the S2S or component
  connection it arrived on, and the database proves the remote actor's
  domain with it. Grants are unchanged; upgrade every node together.
- Require a peer-domain credential for remote MUC actors (migration 0248).
  After an inbound S2S connection passes dialback or SASL EXTERNAL, or a
  component passes its handshake or binds a domain, the authentication
  login issues a credential for that connection and stores only its digest
  with the verified domains. A remote actor's MUC change, room creation or
  occupancy now needs that credential, for a domain that connection
  verified; the hosted domain can never be a peer domain. Reconcile exact
  grants right after the migration and upgrade every node together.
- Recognise the hosted domain however it is spelled (migration 0247). A
  hosted account written with an upper-case, full-width or trailing-dot
  domain was taken for a remote actor and needed no stream credential; such
  spellings now count as hosted, and a remote domain the database cannot see
  is in canonical form (an A-label, non-NFC text, characters IDNA rewrites)
  is refused. Grants are unchanged; the migration applies only to a `UTF8`
  database (the disaster-recovery drill's `initdb` now asks for `UTF8`).
- Bind abuse report and appeal creation to the reporter's REST bearer
  (migration 0246). Both are reached only from REST, but `0236`-`0238` left
  them out, so runtime SQL could file a report or an appeal for any enabled
  account. They now need the reporter's own live API session, checked with
  the same helper as the other REST capabilities. The two report row locks
  that only legal holds call are private now. The two capabilities drop their
  old signatures, so reconcile exact grants right after the migration and
  upgrade every node together.
- Bind C2S MIX actors to stream credentials (migration 0245). A channel,
  access-list, invitation, participant, nickname, preference, subscription or
  retraction change by an actor of the hosted domain needs a live stream
  credential of that bare JID, a change keyed by a participant id needs that
  participant's own stream, and a MIX-PAM membership change needs the
  account's stream for the requester's bare JID (0233 compared localparts
  only). An actor of another domain carries none. The client fetches the
  credential only for `set` IQs and retractions, so ordinary messages stay off
  it. The 18 capabilities drop their old signatures, so reconcile exact
  grants right after the migration and upgrade every node together.
- Bind C2S PEP and PubSub actors to stream credentials (migration 0244). A
  PEP change needs the stream credential of the owner's own live stream, a
  local PEP subscriber needs its own (the account and the bare JID must both
  match, so a subscription is no longer bound by localpart alone), and a
  PubSub change by a hosted JID needs a stream credential of that bare JID;
  an actor of another domain carries none. PEP delete, purge and retract now
  check the owner, which they never did. The 24 capabilities drop their old
  signatures, so reconcile exact grants right after the migration and upgrade
  every node together.
- Move the MIX delivery queue (events, recipient sequences, the capacity
  ledger, dead letters and remote-node hand-off fences) behind database
  capabilities (migration 0230). The outbox limits are checked under the same
  admission lock every producer already takes, so a producer cannot pass them
  by skipping the lock, and a full outbox refuses a dead-letter requeue before
  anything is written. The runtime keeps only read access to the five tables.
  Upgrade every node together.
- Move MIX channel event writes and locked reads behind database
  capabilities (migration 0220). Storing an event derives the publisher's
  address from the participant row and applies the channel's message history
  limit and the current-state retention under the channel row lock the
  runtime takes; presence refreshes, retractions and expiry act only on the
  publisher's own presence items, and message retraction repeats the channel's
  retraction rules. The runtime keeps only read access to `mix_events`.
  Upgrade every node together.
- Fix MIX nickname changes so they cannot get around a channel that requires
  registered nicknames, or take a nickname another address registered on the
  same service (migration 0220).
- Move MIX participant, subscription, preference and registered nickname
  writes and locked reads behind database capabilities (migration 0214). A
  join counts the channel's participants under the same channel locks the
  runtime takes and repeats the visibility, nickname, ban, allow list and
  frozen-state checks under them; nickname changes and registrations check
  for collisions under the runtime's nickname locks. The runtime keeps only
  read access to the five tables. Upgrade every node together.
- Fix a race where deleting a newly named MIX channel owner's or
  administrator's account during a configuration change could leave the
  channel without that owner. The configuration now fails and is retried
  (migration 0214).
- Move API idempotency records and the admission capacity row behind
  database capabilities (migration 0213). Admission still answers busy at once
  when another request holds the capacity row, and it now counts and inserts
  under that same lock inside the database, with the per-account and
  cluster-wide limits fixed there. Every later write to a record checks the
  request's lease token in the database. The runtime keeps only read access
  to `api_idempotency_records` and `api_idempotency_capacity`.
- Move the API operation journal, the operation kind registry and operation
  targets behind database capabilities (migration 0216). A worker still claims
  one operation or target without waiting on one another worker holds, and
  every later write checks the worker's lease token in the database.
  Cancellation, expiry, revocation and manual reconciliation each lock the
  operation before they change it, so a racing reconciliation waits and then
  finds the operation already resolved. The runtime keeps only read access to
  the three tables. Upgrade every node together.
- Move startup deployment capacity reconciliation behind a database capability
  (migration 0232). Expired-lease cleanup, the configuration epoch rules, the
  usage and per-account checks, allocation repair, shard budgets and account
  counters now run in one typed function that counts under the same table lock
  that blocks every account, room and session create, and rolls back every
  write when it refuses. The runtime keeps only read access to the four
  deployment capacity tables. Upgrade every node together.
- Move cluster signing-key authority and node-instance leases behind database
  capabilities (migration 0229). Key reconciliation, instance claims,
  heartbeats, releases and the direct-commit fences now run in typed functions
  that keep the cluster key authority lock, enforce the key generation and
  single-live-process rules in the database, and append the instance history in
  the same call. The runtime keeps only read access to the four cluster
  authority tables, and the two history tables stay append-only. Upgrade every
  node together.
- Move admin runtime settings behind database capabilities (migration 0227).
  A runtime setting change now requires an enabled administrator whose
  authority generation is current, waits on a per-setting lock, and writes its
  audit row in the same call. Startup seeding can only insert missing settings
  or close registration. The runtime keeps only read access to the settings
  table. Upgrade every node together.
- Move PubSub affiliations, subscriptions and the digest queue behind
  database capabilities (migration 0228). A subscriber can subscribe,
  reconfigure and unsubscribe only itself, only a node owner can approve a
  pending subscription or change affiliations and other subscriptions, and a
  node always keeps an owner. The per-account subscription limit is now
  counted under a lock on the bare JID, so two resources of one account can
  no longer pass the limit together. The node subscription limit and the
  digest queue limits are checked under the same locks as the server, and
  digests can be released or acknowledged only after they are claimed. The
  runtime keeps only read access to the three tables. Upgrade every node
  together.
- Move PubSub node, item and collection writes and locked reads behind
  database capabilities (migration 0215). The functions enforce the creator's
  node and storage quotas under the same locks as the server, the node's item
  limit, payload size and publish model, collection ownership, the
  association policy and the child limit, and give every new node its owner.
  The runtime keeps only read access to the node, item, collection-edge and
  redirect tables. Upgrade every node together.
- Clear a banned user's reserved room nickname when a clustered admin batch
  makes them an outcast, as a single-node ban already did.
- Answer a malformed MIX request with a `bad-request` error. A client's
  malformed request used to close its own stream with an internal error, and
  one from a remote server closed the whole inbound S2S stream from that
  domain, which the peer then resent and lost again after resumption. An
  invitation for a server or service JID is now refused the same way.
- Answer a federated MIX profile relay request from a bare JID, or from a
  remote MIX service address that is not a participant, with `bad-request`,
  and drop a relay result from a domain that does not own its sender. Both
  used to close the whole inbound S2S stream from that domain.
- Report the first failed listener-stress worker as a CI error annotation.
  A pair that failed before a parent barrier used to leave only the barrier's
  exit status in the job log; its redacted failing check now appears too. A
  federation server or relay that exits during the workload is reported with
  its exit status and final warnings before the slower fixture cleanup.
- Stop treating time in which the whole server process did not run as a hung
  critical worker. A worker's silence watchdog now credits its own late ticks
  against the silence, up to one more limit, so a CPU-starved server no longer
  stops itself while its worker waits on a timer. A worker that stays silent
  on a running process still stops the server, after at most twice its limit.

## [0.2.0] - Release notes (publication date: GitHub Releases)

- Fixed deadlocks when sessions of the same account resume concurrently, while
  preserving the lock that prevents deletion of an in-use privacy list.
- Reduced the initial WebSocket read buffer from 128 KiB to 8 KiB per connection;
  larger frames still use the existing size limits.
- Updated scheduled fixtures for bounded password work, SASL2 device-bound
  resumption, completed transport cleanup, cluster peer discovery and exact
  duplicate ACK payloads.
- Enabled the pinned parser fuzz toolchain in GitHub-hosted runners.
- Increased MIX fixture credential admission to half the available CPUs, up to
  four operations, preserving protocol assertions and worker deadlines.
- CI runs 5×50 for PRs and main, 20×50 periodically, and 100×50 on explicit
  manual selection. Load, cluster fault and parser fuzz tests are mandatory
  in every source CI run; development branch and tag pushes no longer duplicate
  PR/main CI.

- Updated Rustls to 0.23.45 to fix TLS 1.3 handshake boundary validation
  ([RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285.html)).
- Reused the bounded upload queue snapshot query plan on PostgreSQL backends
  while preserving current-data reads and the existing capability boundary.
- Made Federation test cleanup verify socket ownership so another process
  reusing an ephemeral port is not mistaken for a leaked listener.
- Gave the shared PostgreSQL stress fixture more CPU scheduling weight when
  competing with the server processes, retaining all test deadlines.
- Reduced runtime-control query work by reading settings and federation rules
  in one SQL snapshot. The pressure observer prepares its activity query once
  and reads fresh backend state on every sample, with bounded timeout recovery.
- Reused verified runtime binaries within each CI run and private fixture
  certificates across stress rounds. Added phase timings, coordinated client
  admission and bounded cleanup while retaining the full stress matrices.
- Updated installation, release, governance and validation documents; added
  the human/AI collaboration notice and streamlined third-party attribution
  and source comments.
- Added complete Windows x64 and Linux x64 package manifests and installation
  instructions, native PostgreSQL startup/resource verification, default-user
  Docker startup checks, and fresh draft-download checksum/provenance checks.
  A verified draft is prepared for manual publication; build previews publish
  neither a Release nor GHCR images.

- Added migration `0139` to repair expired upload-cleanup admission without
  changing its public capability: the queue's named primary-key conflict target
  avoids an ambiguous PL/pgSQL output-column reference, and the replacement
  function is re-pinned to the installation schema. The embedded migration
  ledger, role-attestation count and operations documentation now advance
  together to the 139-entry `0001`–`0140` chain.
- Added migration `0140` to make the final physical upload projection release
  its logical retained owner exactly once, including a multi-row deletion.
  The two capacity-delete triggers now evaluate the final-owner predicate
  before their row disappears; physical recovery counters remain per locator.
- Repaired CI fixture topology so administrative integration requests use the
  readiness-published loopback-only management listener, not public HTTP.
  The Redis-only MUC fixture now seeds and verifies the same signed peer
  authority envelope that the production cross-node path requires.
- Fixed the S2S outbox test's random UUID substring false positive and made the
  backup image ship every SQL policy file used by its offline dump validator;
  the static capability gate now guards that image/runtime dependency contract.
- The complete change set from the previous committed `0.1.0` baseline is
  recorded in the [0.2 development changelog](docs/changelog/v0.2.md).
- Cargo, Compose, OCI, backup and OpenAPI metadata now identify the current
  pre-1.0 development line as `0.2.0`. Version `1.0.0` is reserved until one
  exact artifact and target environment satisfy every applicable production
  qualification gate in the release checklist.
- Rebuilt the current documentation set around one compatibility matrix, one
  known-issues register, an operations manual, a release checklist and an
  explicitly historical archive; added a loopback-only development profile and
  contributor/security policies.
- Expanded the program authority model from module-level ownership into exact
  admission, parsing, authentication, authorization, transaction, external
  execution, publication, reconciliation and audit responsibilities. It now
  inventories every top-level service, all 23 supervised workers plus the
  cleanup observer, service capability, pool/role, private state family,
  secret/key owner, configuration source, failure owner and verification
  layer. CI compares unique documented worker/service identities with production
  source and also locks worker criticality, continuous/one-shot mode,
  watchdog presence and immediate/draining shutdown semantics rather than
  enforcing only aggregate field counts. The ledger explicitly records current
  boundaries that are weaker than the target design, including startup admin
  bootstrap, taskless health observers, non-attested identity-audit credentials,
  PIE file/audit ordering and parent-environment secret retention.
- Closed three supervision gaps exposed by that ledger. Cluster authority loss
  now returns its exact terminal error to the critical worker guardian before
  the guardian cancels the process, while operator cancellation remains clean.
  Administrator session-cleanup lease renewal is structured as a child future
  of the exact effect instead of a detachable Tokio task. The PostgreSQL SM
  notification listener emits an independent five-second liveness heartbeat
  into a fifteen-second watchdog even while LISTEN traffic is quiet.
- Pinned the release Rust toolchain, added Cargo repository metadata, and added
  OCI source/revision/version/license labels plus project license notices to all
  Northstar images.
- Added tag-driven release preparation for `0.2.0`. It builds a complete Linux
  AMD64 tarball plus raw ELF binary and a complete Windows AMD64 ZIP plus raw
  executable, generates `SHA256SUMS` and GitHub build provenance, publishes the
  `northstar`, `northstar-backup` and `northstar-database-grants` Linux AMD64
  images to GHCR, records their exact refs in `IMAGE_DIGESTS`, and prepares a
  draft GitHub Release for manual review. This changelog does not claim that the
  draft has been published or predeclare hashes from a run that has not occurred.
- Added `deploy/docker-compose.release.yml` for deploying the three release
  images without a local build. It requires Docker Compose `2.24.4` or newer;
  production operators replace the convenient `:0.2.0` defaults with the exact
  digest refs from the successful tag run.
- Added a side-effect-free `xmpp-server --version` identity check. Linux AMD64
  remains the production baseline; the Windows AMD64 package is for development
  and evaluation.
- Production preflight now validates the independent command database role and
  fails closed when its Compose/Docker validation cannot run. Parser fuzzing now
  joins the heavy runtime envelopes as a scheduled/manual-only CI job instead
  of running on ordinary push or pull-request events.
- Hardened incremental XML framing against stale UTF-8 byte offsets when a
  defensive adapter replaces a rejected incomplete buffer. RFC 7395 parsing now
  explicitly resets pending per-message scan state without discarding the XML
  entity's declaration state.
- PubSub Atom notification summaries now enforce their byte ceiling at a UTF-8
  character boundary instead of panicking when the limit intersects a
  multibyte character.
- Registration now fails closed if its durable runtime control row is missing;
  migration `0125` replaces the capability without weakening schema or role
  isolation. `INVITATION_REQUIRED` is documented as the shared REST/XEP-0077
  invitation-policy switch.
- CI now hashes canonical LF-only migration bytes, pins the exact Rust 1.97.1
  builder digest, uses a genuinely loopback PostgreSQL runtime fixture, and
  exercises production-shaped upload capacity and disaster-recovery rollback.
- CI runtime fixtures and the pinned container build now use a fail-preserving
  command wrapper and deterministic, tested failure summarizer. Annotations name
  the exact fixture, prioritize root errors over cleanup noise, apply
  defense-in-depth credential redaction, escape UTF-8 workflow commands safely
  and enforce a strict encoded-size budget. The two-domain federation fixture
  also retries harmless duplicate ephemeral-port selections while keeping
  explicit operator-supplied port collisions fatal.
- Container identity qualification now distinguishes an image-owned service
  account from an effective Compose process identity and reports the observed
  and expected UID:GID on failure. PostgreSQL validates the `postgres` account
  used after its intentional root bootstrap, while Grafana is tested with its
  explicit `472:0` runtime override rather than incidental account metadata.
- Corrected the profile-storage integration oracle to use the RFC 7622 native
  U-label form for XEP-0292 bare-JID ItemIDs. Punycode A-labels remain confined
  to DNS and TLS boundaries; publication, notification, retrieval and
  retraction continue to share one canonical Unicode identity.
- The quoted-schema database-role fixture now replays each ordinary migration
  in its own transaction while honoring explicit `-- no-transaction`
  migrations, matching SQLx's migration contract. This preserves the atomic
  table-lock cut-overs in `0126`/`0128` without placing concurrent-index
  migrations `0035`–`0037` in an invalid transaction block.
- Runtime schema attestation now follows the connection's already pinned
  schema, so privilege-separated and isolated-schema deployments cannot read a
  different `public` migration ledger. Authentication database fixtures also
  use one fresh schema per exact test.
- Strict XEP-0198 same-device policy no longer issues an unusable resume bearer
  to legacy SASL clients that cannot present a SASL2/XEP-0388 device UUID; they
  retain ordinary Stream Management with `resume=false`.
- Competing XEP-0198 resume claims are now event driven. Migration `0127`
  versions every durable SM transition and emits a commit-ordered,
  schema/session/version-only PostgreSQL notification. A supervised dedicated
  listener fans these hints into race-safe session watches; subscribe-then-
  recheck closes lost wakeups, while exact route/cancellation/database lease
  boundaries replace the former fixed 10 ms and 500 ms polling loops.
- Migration `0127` now uses PostgreSQL's unqualified `LEAST`/`GREATEST`
  special expressions. Schema-qualifying these parser expressions as catalog
  functions made a fresh migration fail before the server could start; both
  static SQL guards and the authenticated migration ledger cover the repair.
- SM notifications now advance a one-shot process-local edge sequence instead
  of trusting the retained payload version for deduplication. A stale or forged
  high `state_version` causes at most one extra authoritative read and cannot
  make the waiter spin or suppress a later lower real notification.
- Pending resume claims release their process memory reservation between
  authority probes. Exact local live owners may be cancelled only when the
  full JID, connection, account and SM session incarnation all match; cross-node
  ownership remains database-authoritative. Listener reconnect generation,
  participant RAII and Arc-identity cleanup prevent silent notification gaps
  and stale watch-slot accumulation.
- Counted durable stanzas on connections without active Stream Management now
  remain owned by the socket write-boundary completion path. A debug-only
  assertion previously treated this valid path as impossible and could panic a
  C2S WebSocket actor during ordinary durable delivery.
- Administrative kick and actor shutdown now complete one exact RFC 7395
  terminal sequence. Live writes remain cancellable, but the already-latched
  cancellation can no longer cancel its own `<close/>` and WebSocket Close
  frames; a one-shot state prevents duplicate shutdown sequences.
- Explicit terminal protocol actions now own the whole bounded WebSocket
  sequence: final IQ replies, any terminal stanza, the RFC 7395 `<close/>`, and
  the WebSocket Close frame. Account deletion and password replacement may
  revoke every account resource before returning, but that cancellation can no
  longer overtake the initiating connection's final result; ordinary live and
  Stream Management writes remain cancellation-aware.
- Upload capability projections now explicitly convert the historical
  `VARCHAR(255)` content type to their declared PostgreSQL `TEXT` return type,
  preventing first PUT and public-file retrieval failures.
- Federated MIX-PAM completion now distinguishes direct `<join/>` and
  `<leave/>` success payloads. Remote leave previously reached the strict join
  parser, leaving the local PAM operation pending until timeout even though the
  peer had completed it successfully.
- Orderly shutdown now drains the already-claimed MIX and PAM delivery batch
  before its worker exits. This prevents a cancelled future from retaining the
  per-recipient head lease and blocking post-restart messages until lease
  expiry.
- Upload database fixtures now isolate incompatible immutable capacity-policy
  profiles in separate schemas. Authentication publication tests also verify
  that expiry cleanup uses `SKIP LOCKED` without deleting a protected lease,
  then reclaims it after the publication transaction releases the lock.
- Protocol integration now treats the equivalent XML empty-element forms
  `<unblock/>` and `<unblock></unblock>` alike. The abuse-key rotation test also
  expires each generated proof while exercising issuance-window continuity, so
  the independent active-challenge ceiling cannot mask the intended boundary.
- Orderly server shutdown now closes outbound S2S actors at debug level without
  incrementing federation-failure metrics. Cancellation diagnostics distinguish
  that lifecycle event from a live certificate session explicitly revoked by
  the active CRL.
- Single-node MUC subject changes now use their own transactionally authorized
  path instead of requiring a clustered occupancy row. Local and federated room
  actors are revalidated against the exact room epoch, account/affiliation and
  role before the subject changes; plaintext subjects update room state without
  entering MAM when encrypted-only archive policy is active. Clustered rooms
  continue to use their durable operation/outbox path.
- CI protocol fixtures now use an explicit RFC-compatible low-cost SCRAM profile
  instead of running production password-hardening parameters in a debug build,
  and isolate runtime logs. Concurrent report/appeal validation now treats the
  global idempotency admission lock's documented `Busy` result as retryable
  rather than as an impossible test outcome.
- Single-node federated MUC moderators can now approve voice requests without a
  nonexistent clustered occupancy row. The room, authenticated remote actor and
  target transport incarnation are revalidated under the room mutation gate
  before the participant role is broadcast.
- Message retraction tombstones retain only structurally valid direct
  XEP-0359 `stanza-id` elements, and personal MAM output reasserts the queried
  account's archive UUID as its authoritative ID. This repairs historical
  tombstones while preserving valid provenance from other authorities.
- The concurrent PoW capacity regression now expires the exact challenge
  returned by its successful account request, so challenges created by earlier
  isolated-database cases cannot make the restart/capacity assertion flaky. It
  also removes only the challenge UUIDs and randomized global-capacity rows it
  created before the next test reuses that isolated schema.
- The federation no-store persistence probe now terminates its temporary
  PL/pgSQL trigger function correctly; the missing dollar-quote delimiter had
  stopped the fixture before it could exercise the live S2S route.
- The same federation probe now sets its isolated schema through connection
  options. Its former `SET; SELECT` command returned `SET\n0`, falsely
  reporting persisted content even though every durable projection count was
  zero; the exact zero-persistence assertion remains unchanged.
- OMEMO 2/SCE validation now keeps XEP-0420's required direct `<store/>`
  structural marker separate from XEP-0334 persistence policy. A message that
  also carries `<no-store/>` is accepted for an existing authenticated live S2S
  route while remaining ineligible for the S2S outbox, MAM and offline storage;
  omitting the required `<store/>` from a payload message remains an error.
  Failed volatile route admission now emits a domain-only debug diagnostic
  without logging stanza content.
- Protocol integration derives its exact six-row personal archive delta from
  a pre-flow baseline, accounting for one retained self-message tombstone, its
  separately auditable retraction action and both owner projections of two
  encrypted peer messages. It also verifies the tombstone/action shapes.
- The session-identity PostgreSQL fixture now creates a structurally valid
  capability-backed admin command session after migration 0108 made its
  32-byte bearer hash mandatory.
- The durable MUC-invitation failure fixture now includes the complete
  retention and legal-hold authority relations read by production admission,
  and uses fully addressed server-authoritative federation stanzas. It now
  proves that the injected outbox trigger is the actual failure source before
  checking transaction rollback, instead of passing because of a missing
  fixture relation or pre-admission stanza validation.
- Runtime table privileges now come from one complete positive relation
  manifest rather than a broad CRUD grant followed by exception revocations.
  Grant reconciliation, existing-volume audit, Rust startup attestation and
  static migration-lifecycle checks consume the same per-table SELECT/INSERT/
  UPDATE/DELETE policy. A new, removed or reclassified table that is not
  reflected in the manifest fails closed; owner-held tables, immutable
  journals and MIX capacity authorities retain their exact least-privilege
  profiles.
- Restore now proves the existing target is recoverable under the canonical
  database grant authority before taking its rollback dump or entering the
  connection-fenced cutover. The incoming payload must match the exact current
  migration ledger and closed-world schema: its private validation PostgreSQL
  now recreates the production-shaped unprivileged roles, restores as the
  migrator rather than a superuser, and runs the same exact reconciliation
  before the real target is touched. Rollback compensation uses the
  same authority's lifecycle resolver for a genuinely empty/bootstrap target,
  the migration-`0113` prepare state, or the exact current state. Unknown,
  partial and noncanonical targets fail before cutover. Disaster-recovery
  fixtures now retain their sentinels as canonical `users` plus `vcards` rows
  instead of introducing test-only `public` tables outside the relation
  manifest.
- Restore cutover no longer multiplexes maintenance control, transaction
  arbitration, replacement SQL and compensation through one command path. A
  persistent maintenance controller owns only the connection fence; a target
  coordinator owns the database-local maintenance/transaction barriers and
  post-barrier `pg_xact_status(xid8)` query; separate pre-opened primary and
  compensation executors perform incoming and rollback replacement. Each
  executor calls `pg_current_xact_id()` before READY. The parent strictly binds
  that XID to the exact restore, target, kind, barrier and worker in an fsynced
  journal before sending destructive SQL, and the replacement commits with
  synchronous durability. Only PostgreSQL `committed` or `aborted` advances the
  generation state; READY/DONE, EOF and process exit never do. Cleanup first
  closes the exact active worker so an incomplete stream rolls back before the
  coordinator waits. After new connections are disabled, cutover verifies that
  exactly the three recorded target backend PIDs and no peers remain. Unknown,
  in-progress or no-longer-retained XID status preserves the hard fence and
  recovery evidence rather than granting the migrator broader configuration
  privileges. The journal writer now completes short writes and propagates
  file/directory fsync failure before any destructive byte is sent. Connection
  fencing re-reads the exact `pg_database.datallowconn` value after both disable
  and release, and clears local fence state only after the catalog converges.
- Restore's four live PostgreSQL backends no longer rely on multiple Bash
  `coproc` instances. Bash only reliably tracks one coprocess, so maintenance
  control, target coordinator, primary and compensation sessions now use separate private FIFO pairs with
  explicit process IDs and parent-owned descriptors. Registered startup-only
  `O_RDWR` anchors prevent a child exit between FIFO opens from blocking the
  parent; both anchors are removed before the session becomes usable. FIFO names
  are then unlinked, every new worker drops inherited session and replay-floor-
  lock descriptors, and short-lived `pg_dump`/`pg_restore` children do the same.
  Closing the selected worker input therefore produces a real EOF.
- The MUC authorization race fixture now revokes an owner to `none` and proves
  that the mutation returned `Applied` before expecting an unauthorized
  affiliation-list snapshot. Demotion to `member` was not a revocation in a
  members-only, non-anonymous room: members intentionally retain access to the
  owner/admin/member lists needed to construct a complete OMEMO recipient set.
- The message-PoW restart fixture now follows the canonical personal-message
  admission graph rather than the legacy offline-only admission table. It
  correlates each anti-abuse admission with the exact PoW challenge UUID,
  verifies the bounded completed personal-delivery tombstone by actor, target
  and origin-id, and constructs the pre-route crash cut in one transaction by
  removing the exact personal authority before its exact queue projection.
  Same-stream IQ/database-state barriers and ordered recipient-presence
  barriers replace fixed sleeps; exact replays reuse the original PoW UUID and
  nonce, and a reset WebSocket is a failure rather than evidence of no
  duplicate. Restart verification rejects any queue row carrying the unique
  crash marker rather than rechecking only a pre-restart UUID. The offline-row
  deletion trigger can therefore no longer turn the synthetic crash into a
  completed replay that suppresses the intended restart takeover.
- The MIX runtime fixture now establishes an ordered recipient outbox/capability
  barrier before live group delivery, separates C2S admission from asynchronous
  delivery, keeps the normal delivery deadline so latency regressions remain
  visible, and retains fixture-owned rolling logs on failure.
- MIX capacity release is now a write-once, transactionally consumed
  PostgreSQL journal rather than a
  hot-bucket mutation in the delivered stanza's ACK transaction. Recipient and
  final event deletion atomically append independent release facts without a
  capacity advisory lock; the next producer folds every currently eligible
  fact into the exact ledger before checking the row/byte ceilings. All
  delivery-producing application-service operations share a fair clone-safe
  gate before PgPool checkout, then take the blocking schema-local database
  fence as the transaction's first statement. Same-process contention neither
  consumes waiting pool connections nor becomes a false capacity rejection;
  cross-process writers wait before owning any business row lock. Normal ACKs
  therefore cannot return `55P03` merely
  because another producer is reserving capacity. ACK deletes only its exact
  leased recipient, so even a 5,000-recipient event has no shared completion
  lock; bounded `SKIP LOCKED` GC remains a maintenance optimization for empty
  events and sequence rows, not the admission correctness path.
  Runtime has read-only access to release facts: owner-held trigger functions
  append them and one allowlisted SECURITY DEFINER drain applies and deletes
  them atomically. The existing event-leading recipient unique index keeps
  drain/GC parent probes indexed at the 100,000-row queue ceiling.
  Concurrent dead-letter requeues elect one event-template creator with
  `INSERT ... ON CONFLICT DO NOTHING RETURNING`, so only the physical creator
  reserves template capacity, and multi-recipient producers acquire global
  recipient sequence rows in canonical JID order.
  PostgreSQL/I/O failure leaves the durable 90-second lease for ordinary
  at-least-once recovery instead of entering a timing-based retry loop, and the
  authoritative stanza ID remains the recipient-side deduplication key.
  The isolated MIX database suite now holds the producer fence while committing
  an ACK, then proves release reconciliation rollback and committed recovery are
  both exact.
  Migration 0126 is a stopped-writer cut-over: every pre-0126 runtime and MIX
  worker must be stopped before it is applied, and old/new writers must not run
  concurrently.
- Migration 0128 makes capacity reclamation authoritative instead of
  timing-dependent. MIX delivery orphan cleanup and release-ledger folding
  commit before producer admission, so a later hard-cap rejection cannot roll
  back the progress needed to leave a false-full state. A completion that
  commits after that reconciliation is a later linearized state transition;
  the following admission observes it without relying on a fixed retry count,
  worker page size or maintenance cadence.
- MIX-PAM now uses owner-maintained exact global/per-account counters under a
  fixed lock order. A clone-shared FIFO service gate precedes PgPool checkout;
  runtime has no direct counter or operation INSERT/DELETE authority, and the
  insertion capability atomically revalidates the enabled account, pending
  membership and durable S2S outbox projection. Startup fails closed on counter
  drift. The 10,000-global/64-per-account ceilings remain explicit hard resource
  boundaries, not contention or reclamation retries.
- The asynchronous verified-capability presence fallback is now an atomic
  insert-if-absent operation under the channel lock. A delayed capability job
  can no longer overwrite a newer explicit MIX presence such as
  `<show>away</show>` with a synthetic empty available state.
- XEP-0115 processing now keeps one authoritative observation per accepted
  available full JID. Local ownership is fenced by the exact connection and
  observation generation; federated ownership adds both the authenticated
  connection and a same-stream observation ID. Available/unavailable changes,
  disco correlation and their PEP/MIX side effects cross the same per-resource
  ordering boundary, so a stale response or teardown cannot recreate a newer
  resource state.
- Verified observations retain the complete bounded `+notify` projection and
  the two MIX feature decisions they consume. Raw disco XML and cross-resource
  summary reuse are optional byte-bounded caches: expiry or eviction can cause
  another query or a disco proxy miss, but cannot change PEP/MIX interest.
  Pending effect bits live on the observation; the bounded wake queue is only a
  deduplicated scheduling hint. Saturation/worker restart requests an immediate
  rescan, while failures sleep to the earliest retained retry deadline; separate
  alternating local/federated ready queues prevent starvation without a fixed
  polling loop. Retry timestamps affect when work runs, never whether accepted
  semantic work still exists. Explicit global/per-domain federated-resource
  ceilings reject the presence with `resource-constraint` before routing.
  Independent observation-summary byte pressure leaves verification pending
  for later retry instead of
  recording truncated or negative OMEMO/PEP/MIX interest.
- Production qualification still requires the target-environment and external
  gates in [the release checklist](docs/RELEASE_CHECKLIST.md).

## [0.1.0] - Historical baseline

- Initial pre-1.0 Northstar baseline at Git commit
  `998396915ab38a9deadf47ae871be561e11f7ef2`, with migrations `0001`–`0013`.
- The complete delta from this baseline to `0.2.0` is maintained in
  [the 0.2 development changelog](docs/changelog/v0.2.md).

## Historical development snapshots

Point-in-time handoff, validation and planning reports are retained under
[`docs/archive/`](docs/archive/). They are evidence of prior work, not current
feature or security declarations.

[0.2.0]: https://github.com/takanashi-tetsuya/northstar/releases/tag/v0.2.0
[0.1.0]: https://github.com/takanashi-tetsuya/northstar/commit/998396915ab38a9deadf47ae871be561e11f7ef2
