# Message stamps: what changed in app.js and lib/lxmf (web-stamps)

`LXMF_BEHAVIOUR.md` §8.4, "Making a stamp for a recipient", §8.3,
"Propagation stamps", and James's decisions, which the description does not
say yet (the coordinator has them):

- 2026-11-29: no Cancel button; a max stamp setting, with an estimate of the
  time a stamp takes; above the setting, Send asks first, saying how long
  the stamp takes here; the setting starts at 20.
- 2026-11-30: no progress bar and no time left: a message a stamp is being
  made for shows a distinct stamping mark, a rubber stamp in place of the
  hourglass. The same for propagation stamps: the propagation node's stamp
  is made the same way, in a Web Worker, and its message shows the same
  mark while it is made.
- 2026-11-30, later: channel posts the same. A post's stamp (RFed.md §4.2,
  the cost the RFed node announces) is made by the same worker as the
  node's other stamps, and the post shows the same mark meanwhile.

The tests that compile `app.js` methods one by one need the new members
below in their sandboxes (the hot paths call them with `?.`), and a
stand-in for lib/lxmf's `send()` needs its new parts. What the tests check
about the web client's behaviour stays, except where §8.4 moves a wait: a
send, and its waits, start once the message's stamp is on it.

## lib/lxmf

- `LxmfClient.send(message, { method, unreachable, stamp, maxStampCost })`
  makes the message's stamp first, unless the message has one or `stamp` is
  null (decided before: none). A ticket from the recipient comes first,
  made at once, whatever the cost; otherwise the work at the cost the
  recipient asks now; otherwise none. A stamp of work above `maxStampCost`
  (the client's `maxStampCost` unless the send gives one; none by default)
  is not made: the send fails at once, code `stamp-cost`, and
  `outgoing.stampCostAsked` is the cost asked. It returns an
  `OutgoingMessage` with:
  - `ready`: a Promise of the message (with its stamp) once the stamp is on
    it and its send starts; it rejects when the send fails before that;
  - `state` `"stamping"` while its message stamp is made or waits its turn
    (set within `send()` itself); after `ready`, `outgoing.message` is the
    stamped message;
  - `stamping`: `{ cost, for }` while a stamp that takes work is being made
    for it, or waits its turn, null otherwise; `for` is `'recipient'`
    (§8.4, before the message goes) or `'node'` (§8.3, before its upload to
    the propagation node). Each such stamp is a `stamping` event (that
    object) when it is asked for, then a `stamped` event (the same) once it
    is made; one never made ends with the send's `failed`;
  - a message asked to go `opportunistic` goes `direct` when its stamp takes
    it past 295 bytes of content.
- The propagation node's stamp (§8.3) is made by `client.nodeStamps`, a
  `StampMaker` of its own, so a long message stamp never holds an upload
  back. Cancelling a propagated send while its stamp is made stops the work.
- `LxmfClient.costAskedBy(hash)`: the cost the address asks (1 to 254), or
  null. `ticketFor(hash)` as before; both take bytes or hex.
- `StampMaker` (`client.stamps`, `client.nodeStamps`): stamps of work one at
  a time, in the order asked, in a Web Worker (`stamp_worker.js`), on the
  page where there is no Worker. `make(material, cost, rounds)` gives
  `{ done, cancel(why) }`. `measure({ fresh })`: how fast stamps are made
  here, `{ triesPerSecond, workblockSeconds }`, in a worker of its own,
  kept until asked `fresh`; `estimateSeconds(cost)`. No progress is told.
- The tries draw their candidates from 64 KB of random bytes at a time: a
  worker makes about 1.9 million tries a second where it made 557,000 with
  a draw of 32 bytes for each try.
- `withStamp(message, stamp)` (`lib/lxmf/message.js`, imported by `app.js`):
  the message with its stamp, stock's bytes.

## New members of RnsClient

- `_stampingSends` (a Map: message id → `{ contactHash, outgoing }`): the
  DMs whose message stamp is being made.
- `_stampingNow` (a Map: message id → how many of its sends wait for a
  stamp), `isStamping(msgId)`, `_countStamping(conversationHash,
  messageId, on)` (one more or one fewer, and the conversation's marks
  redrawn), and `_showStamping(outgoing, conversationHash, messageId)`:
  follows a send's `stamping` and `stamped` (and `failed`) and counts it.
- `_postEnvelopes` (a Map: an envelope's LXMF hash → `{ groupId, postId }`):
  a Group post's envelopes while they are handed to delivery.
- `_stampAllowance` (`{ contactHash, cost }` or null): the user's yes to a
  stamp above the setting, taken by their next send to that contact.
- `maxStampCost()` (20 unless set; stored as `maxStampCost`),
  `setMaxStampCost(value)` (1 to 254; also lib/lxmf's), `stampAskedAbove(
  contactHash)` (`{ cost, max }` or null), `allowStamp(contactHash, cost)`,
  `stampEstimate(cost, { fresh })`.
- `_followStamp(outgoing, contactHash, messageId)`: when `outgoing.state` is
  `"stamping"`, sets the record `"queued"`, `waitFor: "stamp"` and
  `stamping: true`, adds it to `_stampingSends`, and redraws. When
  `outgoing.ready` settles it sets `stamping: false` and `lxmfStamp` (hex,
  or `""` for none), and moves a record still waiting for its stamp to
  `"sending"`; when it rejects, the record fails with `sendError` (why:
  above the max stamp setting, or the stamp not made).

Gone since 2026-11-30: `_stampProgress`, `_onStampProgress`,
`onStampProgress`, `stampState`.

## Changed methods

- `sendMessage`: takes the user's yes (`_stampAllowance`, kept on the record
  as `stampAllowed`); a DM whose recipient asks a stamp of work it will make
  (within the setting, or allowed) is stored `"queued"`, `waitFor:
  "stamp"` from the start, not `"sending"`. `_dispatchMessage` the same.
- `_sendPacket`: passes `maxStampCost: record.stampAllowed` when allowed,
  calls `_followStamp` and `_showStamping`, adds its listeners as before,
  then `await outgoing.ready`, so `_dispatchMessage` arms the propagated
  copy's wait and the 30 s ceiling only once the stamp is made. A stand-in
  `send()` must give `ready` and `message`, and a `state` other than
  `"stamping"` when there is no stamp to make.
- `_propagateMessage`: puts the direct message's stamp (`record.lxmfStamp`)
  on the copy with `withStamp`; `""` sends it with `stamp: null`; none
  recorded calls `_followStamp` on the copy's send. Every copy's send is
  followed by `_showStamping` (the node's stamp). A copy with attachments
  counts a stamp still to come against the node's per-sync limit.
- `_sendGroupEnvelope` keeps a post's envelope in `_postEnvelopes`;
  `_deliverGroupEnvelope` takes it out and follows its direct send and its
  copy with `_showStamping` on the post's record, looked up when the first
  stamp is asked for.
- `_computePropagationStamp` (Distro Sync): made by lib/lxmf's
  `nodeStamps` (a `StampMaker` of its own before connect), with
  `PROPAGATION_STAMP_ROUNDS`, not on the page; at cost 0, 32 zero bytes.
- `sendChannelMessage`: a post's stamp, when the node asks one, is made by
  the same maker (`Rfed.postStamp(channel, post, cost, { maker })`, which
  `lib/rfed_channel.js` `channelComputeStamp` hands SHA-256(channel | post)
  and its 16 rounds), the post counted stamping meanwhile
  (`_countStamping`).
- `sendReaction` and `_dispatchReaction`: above the setting only with the
  user's yes; without one it is not sent, nor applied.
- `connect()`: lib/lxmf's `maxStampCost` is the setting.
- `_armSendCeiling`: a message in `_stampingSends` is not failed at 30 s.
- `_failSending`: fails a DM waiting for its stamp too, and clears `waitFor`.
- `_dispatchQueued`: first fails each DM left waiting for a stamp an earlier
  page was making, "its stamp was still being made when the page closed".
- `_deliverGroupEnvelope`: the direct send first; the 5 s fallback once
  `direct.ready` settles, carrying its stamp; a stamp that could not be made
  leaves the copy to make its own; above the setting the member is not sent
  it, and `GroupDeliveryEvidence.refuse` counts it not delivered.
- `App._deleteContact`: stops each stamp being made for that conversation.
- `App.sendMessage` (the composer) and `App._react`: a contact who asks for
  a stamp above the setting is asked about first
  (`App._askAboveMaxStamp`: who asks, the cost, the setting, and the
  average time here); declined, nothing is sent, the draft stays, and the
  composer says why.
- Settings: "Message stamps", Max stamp, with "A stamp of cost N takes about
  T on this device, on average", measured afresh when Settings opens.
- The status mark of the user's messages: `App._shownStatus(m)` is
  `"stamping"` while a stamp is being made for the message, or waits its
  turn (a DM waiting for its message stamp; any message with
  `RnsClient.isStamping`, queued or sending), otherwise its status.
  `_statusIcon("stamping")` is an em space that style.css draws a rubber
  stamp over (`.msg-status.stamping`, pressing down and lifting; still for
  reduced motion), with the hover text "Making a stamp for this message"
  (`_statusTitle`). DMs, Group posts and channel posts alike. The bubble,
  `_updateMsgStatusDOM`,
  `_syncOpenChatStatuses` and the status redraw in `_wire` show
  `_shownStatus`. No note, no bar, no time left, no Cancel button.
- `_packDM` is unchanged, its signature too.

## Results

2026-11-29 (the max stamp setting, with the progress bar since removed):

- `npm test`: 1,356 tests, 1,330 pass, 26 skipped (the page tests), none
  failing; `npm run test:full`: 1,356 of 1,356. The LXMF end to end
  against stock: 29 of 29 in Node and in the browser. The real app: the
  question at cost 21 (declined: nothing sent; accepted: stamped and taken
  by stock); at cost 16 nothing asked.

2026-11-30 (the stamping mark; the node's stamp in the worker):

- `npm test`: 1,356 tests, 1,330 pass, 26 skipped, none failing; `npm run
  test:full`: 1,356 of 1,356. One root test's sandbox gained `StampMaker`
  and `PROPAGATION_STAMP_ROUNDS` for the Distro Sync stamp (a subagent,
  under the old-tests rule; what it checks is unchanged).
- The LXMF end to end against stock: 28 of 28 in Node and 28 of 28 in the
  browser (the progress check went with the progress). The upload to the
  stock lxmd tells its stamp, `stamping node 10` then `stamped node 10`,
  made in a Web Worker in the browser.
- The real app, with the local RFed node (it asks 16 with a flexibility of
  8, so its stamp is made at 8) and the stock peer: at cost 24 (the max
  set to 24), the bubble showed the stamp mark, with its hover text, for
  the 5 to 9 s the stamp took, then sending, then ✓✓, stock taking it.
  With the peer offline and asking none, the message showed sending; 5 s
  later its copy for the node had its stamp made (cost 8, 1,000 rounds, by
  `nodeStamps`), the mark showing for 49 ms; then sending, then ✓ once the
  node took it.

2026-11-30, later (channel posts):

- `npm test`: 1,356 tests, 1,330 pass, 26 skipped, none failing; `npm run
  test:full`: 1,356 of 1,356. The sandboxes of `channel_send_status.test.mjs`
  and `distro_channels.test.mjs` gained `StampMaker` (a subagent, under the
  old-tests rule; what they check is unchanged).
  `switch-tests/rfed_channel.test.js` checks a post's stamp made by a
  `StampMaker`: SHA-256(channel | post), 16 rounds, worth the cost.
- The real app, the rig's RFed node asking 22 of a post (`RFED_POST_COST`,
  new in `switch-tests/app-e2e/run.js`): a post showed the stamp mark for
  the 4 s its stamp took, then sending, then ✓ once the node had it. The
  first try showed none: the redraw of a channel's marks (the status redraw
  in `_wire`) still drew the plain status. It draws `_shownStatus` now, as
  for DMs and Group posts.

## Open

- The max stamp setting covers what contacts ask; the stamps a node asks,
  its propagation stamp and a channel post's, are made whatever it asks
  (the stock lxmd here announces 13 with a flexibility of 3, so the web
  client stamps at 10; the rig's RFed node asks 8 of a post).
- A page in the background makes stamps more slowly (a hidden tab here: a
  few times slower).
