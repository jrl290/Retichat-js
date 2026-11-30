# The switch session's answers to the findings (2026-11-29)

What changed in `app.js` and the libraries after the findings in
`OLD_TESTS.md`, and the decisions taken (the coordinator agreed with all of
them). All of it is on `web-switch` from commit 5962392. The tests that
compile `app.js` methods one by one need the new members below in their
sandboxes, and their expectations brought to the decisions; what they check
about the web client's behaviour stays.

## New members of RnsClient

- `_lossWatch` (a Map: packet hash hex → a callback `({ unsent, reason })`).
- `_requestKeptWhenLost(link, path, data, options, heardLost)`: a request
  with lib/reticulum's `failOnLost: false`; once it is `delivered` as a
  packet it registers `heardLost` in `_lossWatch` under
  `toHex(request.packetHash)`, and forgets it when the response settles.
- `_onPacketsLost({ hashes = [], reason, unsent = [] })` (signature as
  before) now also calls, and removes, the `_lossWatch` entry of each lost
  hash: `heardLost({ unsent: unsent.includes(hash), reason })`.
- `_propagationCopies` (a Map: message id → the propagated copy's lib/lxmf
  OutgoingMessage while it is made ready).

## Changed methods

- `_uploadForDistro` sends through `_requestKeptWhenLost`; its `heardLost`
  calls `_distroUploads.neverLeft(upload, ...)` when unsent, else
  `_distroUploads.lost(upload, ...)`. A late `[true]` then proves it after all
  (DistroUploads `onLateProof`). Its failure handler is async: for code
  `failed` it reads the request Resource's own cause
  (`await request.upload.done` rejecting with a code, such as `no-interface`,
  which is "never left").
- `sendChannelMessage` publishes through `_requestKeptWhenLost`; its
  `heardLost` calls `_channelPublishes.failed(tracked, "its packet was lost
  (...)")`, and rfed's later answer makes the post "sent".
- `_distroSealed(entry, distroKey)` (declaration as before) gives the kept
  bytes, or a Promise of them when it encrypts now; `_buildDistroSync` awaits
  it.
- `_oweDistroMessage` reads `DistroManager.identity`, `.lxmfDeliveryHash` and
  `.pubKey` once, before its first await, and owes the entry under that key.
- `_propagateMessage` keeps its copy in `_propagationCopies` until the copy is
  `sent` or `failed`; the direct proof callback in `_dispatchMessage` calls
  `this._propagationCopies.get(msgId)?.cancel(...)` first; a copy failing
  `cancelled` does nothing more.
- `PrivacyFilter.lxmfAccept` refuses a message when
  `groupEntriesOf(record.groupFields)` (lib/group_sync.js) has a GROUP_ID and
  no 32-hex id.
- The RFed link's `up` handler calls
  `this._endpoint?.setConnectionRoundTrip?.(link.rtt)`.
- `connect()`: removes every `rns_exchange_creds_*` key from localStorage;
  sets `this._lxmf` only after `lxmf.start()` and `setPropagationNode`.
- `_exchangeIsBlocked` and `_exchangeIsStopped` test `this._iface !== iface`.
- `_parsePropagationNodeLimits` gives null when a limit is not a number of KB
  from 0 up.
- `_rfedOpening`'s failed handler: `lostByExchange: link.closeReason?.code === "lost"`.
- `_onRfedLinkClosed`'s line prints the close's code and reason.
- `App._generateDistro`, `App._showDistroImport` and the transfer import's
  `doImport` are async and await `DistroManager`.
- `PeerRatchets.encryptedTo` is gone.

## After group C's findings (commit after 436e8bf)

- `_identityFor(sourceHex)` (new, async): the identity the endpoint holds
  for that address, else the contact row's key when it gives the address,
  else null. `_recordOfRead` and `_decideHeldGroupChangesNow` use it, so a
  Group member's key kept by `_rememberGroupMemberKeys` counts at once.
- The accept and leave case of `_handleGroupMessage`: when a change of the
  same member for the same group is held, `_decideHeldGroupChanges()` runs
  first and this change is taken after it (`.then(take)`); the creator's
  status answer goes from there. Otherwise as before.
- `PrivacyFilter.lxmfFilter`: the look hands `acceptsSource` only
  `{ groupId, groupAction }` (no GROUP_SENDER); `acceptsSource` logs a line
  when it drops.
- `_onDeliveryNotification`: a message that carries a reaction (0x40,
  `readReaction`) is taken as a received message (`_recordOfRead`, then
  `_takeLxmfMessage`, in `_messageChain`), not as a notification.
- `_takeLxmfMessage`: a message with no content, no attachment and a ticket
  field (any form; lib/lxmf hands over as a notification only its own) is
  not stored, as before the switch ("delivery notification ... not one we
  are waiting on — not stored"). **Decision:** no empty bubble for stock
  LXMF's [expires, ticket]; a test that expects such a message filed changes.
  The Distro path (`_handleDistroBlobNow`) drops it the same way, after its
  own notification check, and answers false (it reads `Field.TICKET`).
- `_handleChannelPacket`: a poster's key, kept on its row, is handed to the
  endpoint (`_rememberLxmfKey`).
- `_markGroupPeerReady(memberHash, { fresh = true } = {})`: as it was.

## Libraries

- lib/lxmf `OutgoingMessage.cancel(why)`: stops a send not yet handed to the
  node; it fails `cancelled`.
- lib/lxmf `peekFields` (the filter's look) keys the fields as `readMessage`
  does (a float key at the top is no field).
- `lib/message_fields.js` `decodeValue` decodes with lib/reticulum's msgpack.
- lib/retichat_message.js: `receivedRecord` (the record with the carried-key
  check), and the record's `groupFields` (Group entries and custom triple
  from the payload's bytes), which every routing read takes.

## Decisions

1. **A request on any path other than the two pushes gets no answer.** A
   link answers only the paths it serves, and RFed.md §3.4 counts "no answer
   within Reticulum's own request timeout" as not delivered; the app links
   only to nodes of version 3, which send no other. Tests expect no answer
   there (the node's request times out), not `[false, "invalid"]`.
2. **Group and Channel sync times go as uint 64 (0xcf)**, lib/reticulum's
   smallest form and the shared vectors' own bytes. The old int 64 form is
   still read. Tests expect 0xcf for what the web writes, and still read the
   int 64 variant (accept_web_form_int64_at_ms) as a form the web takes.
3. **Fields that are not msgpack at all refuse the payload whole**, as
   LXMF_BEHAVIOUR.md §5.4 said then. Since 73bc69d §5.4 makes such a payload
   no message instead: still dropped, but a push of one is answered
   `[false, "failed"]`, not `[true]`.
4. **A ratchet is kept across loads for a peer with a ContactStore row**,
   not for every destination encrypted to.
5. **The filter's first look reads a float key inside 0xD1 as its number**;
   the record (the bytes) reads none, and decides at the second step, so
   such a message is never kept. Tests expect that outcome; a float key at
   the top level is no field at either step now. *Since 4383319 (L13):*
   the first look reads no float key inside 0xD1 either, as the record does;
   only an integer key of any width is a field number, at every level, and
   a str, bin, nil or boolean key is no field.
6. **A send the interface refused starts no §1 watch.** It never left the
   device, and fails at once in front of the user (D3); lib/reticulum never
   reports it as handed on, so nothing waits for its answer. A test expects
   no watch there (distro_channels).
