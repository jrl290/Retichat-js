# Message stamps: what changed in app.js and lib/lxmf (web-stamps, 2026-11-29)

`LXMF_BEHAVIOUR.md` §8.4, "Making a stamp for a recipient". The tests that
compile `app.js` methods one by one need the new members below in their
sandboxes, and a stand-in for lib/lxmf's `send()` needs its new parts. What
the tests check about the web client's behaviour stays, except where §8.4
moves a wait: a send, and its waits, now start once the message's stamp is
on it.

## lib/lxmf

- `LxmfClient.send(message, { method, unreachable, stamp })` makes the
  message's stamp first, unless the message has one or `stamp` is null
  (decided before: none). A ticket from the recipient comes first, made at
  once, whatever the cost; otherwise the work at the cost the recipient asks
  now; otherwise none. It returns an `OutgoingMessage` with:
  - `ready`: a Promise of the message (with its stamp) once the stamp is on
    it and its send starts; it rejects when the send fails before that
    (code `cancelled` when the stamp was cancelled);
  - `state` `"stamping"` while the work goes on (set within `send()`
    itself), and `stampCost`;
  - the events `stamping` (`{ cost }`) and `stamped` (the stamped message);
    after `ready`, `outgoing.message` is the stamped message;
  - a message asked to go `opportunistic` goes `direct` when its stamp takes
    it past 295 bytes of content.
- `LxmfClient.costAskedBy(hash)`: the cost the address asks (1 to 254), or
  null. `ticketFor(hash)` is as before.
- `withStamp(message, stamp)` (`lib/lxmf/message.js`, imported by `app.js`):
  the message with its stamp, stock's bytes.

## New members of RnsClient

- `_stampingSends` (a Map: message id → `{ contactHash, outgoing }`): the
  DMs whose stamp is being made.
- `_followStamp(outgoing, contactHash, messageId)`: when `outgoing.state` is
  `"stamping"`, sets the record `"queued"`, `waitFor: "stamp"` and
  `stamping: true`, adds it to `_stampingSends`, and redraws (`_onMsg`).
  When `outgoing.ready` settles it sets `stamping: false` and `lxmfStamp`
  (hex, or `""` for none), and moves a record still waiting for its stamp
  to `"sending"`; when it rejects, the record fails with `sendError` (why),
  and redraws.
- `cancelStamp(contactHash, msgId)`: the user's Cancel on a DM waiting for
  its stamp; its send is cancelled ("you cancelled it while its stamp was
  being made"), and the next stamp in line starts.

## Changed methods

- `_sendPacket`: after `this._lxmf.send(message, { method })` it calls
  `this._followStamp(outgoing, contactHash, messageId)`, adds its listeners
  as before, then `await outgoing.ready`, then reads
  `outgoing.message.representation` when `method` is `"opportunistic"`. So
  `_dispatchMessage` arms the propagated copy's wait and the 30 s ceiling
  only once the stamp is made. A stand-in `send()` must give `ready` (for
  example `Promise.resolve(message)`) and `message`, and a `state` other
  than `"stamping"` when there is no stamp to make.
- `_propagateMessage`: when the copy is the same message, it reads
  `record.lxmfStamp`: a hex stamp is put on the packed copy with
  `withStamp`; `""` sends it with `{ method: "propagated", stamp: null }`;
  none recorded calls `this._followStamp(...)` on the copy's send. Only for
  a copy with attachments, under the node's per-sync limit, with no stamp
  recorded, it asks `this._lxmf.ticketFor(...)` and
  `this._lxmf.costAskedBy(...)` to count a stamp still to come.
- `_armSendCeiling`: at its 30 s, a message in `_stampingSends` is not
  failed; the ceiling starts again once its `outgoing.ready` settles.
- `_dispatchQueued`: first fails each DM record left `"sending"` with
  `stamping` true and not in `_stampingSends` (a stamp an earlier page was
  making), with `sendError` "its stamp was still being made when the page
  closed".
- `_deliverGroupEnvelope`: the direct send goes first, and the 5 s fallback
  is scheduled on `direct.ready` (a microtask later when no stamp is
  needed); the copy sends `direct.message` (with `{ stamp: null }` when that
  has no stamp). A test that checked the fallback armed at once lets `ready`
  settle first.
- `App._deleteContact`: cancels each send in `RnsClient._stampingSends` for
  that conversation ("its conversation was deleted").
- `sendMessage` and `_dispatchMessage`: a DM whose recipient asks a cost
  (`costAskedBy`) and gave no ticket (`ticketFor`) is stored `"queued"`,
  `waitFor: "stamp"` from the start, not `"sending"`.
- `_failSending` fails a DM waiting for its stamp too, and clears its
  `waitFor`.
- `_packDM` is unchanged, its signature too.
- The DM bubble of a message waiting for its stamp: the hourglass, "Not sent
  yet: it waits for the stamp the recipient asks for.", and a Cancel button.

## Results (2026-11-29, web-stamps)

- `npm test`: 1,350 tests, 1,324 pass, 26 skipped (the page tests), none
  failing; `npm run test:full`: 1,350 of 1,350.
- LXMF end to end against stock `rnsd` with PostInterface, a stock peer and
  `lxmd`: 26 of 26 in Node and 26 of 26 in the browser. The stock peer asks
  a cost in its announce and enforces it. A message stamped at cost 8 is
  taken (the stamp made in a Web Worker in the browser, 214 ms); one with a
  short stamp is proved, then dropped by stock; at cost 40 the work goes on
  until the send is cancelled, and nothing reaches the peer; the page's
  longest pause meanwhile was 8 ms; the peer's ticket replaces the stamp at
  cost 40, with no work; a nil in the next announce replaces the cost.
- The real app in a browser, with the local RFed node: a DM to the stock
  peer at cost 8 goes with its 32-byte stamp, kept on the record, and is
  taken; at cost 40 it stays "sending" past the 30 s ceiling, its bubble
  saying the stamp is being made; a reload then shows it failed, "Not sent:
  its stamp was still being made when the page closed", and the peer got
  nothing; with the peer's ticket, a DM at cost 40 goes with the 16-byte
  ticket stamp and is taken within 3 s.

- With the coordinator's three points (after James confirmed no highest
  cost), the real app against the stock peer at cost 40: the DM was stored
  not yet sent (the hourglass) and stayed so, never "sending"; its bubble
  said why, with a Cancel. A second DM, sent after the peer lowered its cost
  to 8, waited behind it. A click on Cancel failed the first (the cross,
  "Not sent: you cancelled it while its stamp was being made"; it never
  reached the peer), and the second's stamp started: it went from not yet
  sent to sending to proved within 1.3 s, and the peer took it.

## Open

- No highest cost (James confirmed): only cancelling stops the work.
- A Group post to a member who asks a cost stays "sending" while that
  member's stamp is made, and nothing cancels it; its other members may
  have it already. Members are Retichat clients, which ask no cost today.
- Propagation stamps (§8.3, to the node) are still made on the page, with
  yields, as before; they could use the same worker.
