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
  `"stamping"`, sets `stamping: true` on the record, adds it to
  `_stampingSends`, and redraws (`_onMsg`). When `outgoing.ready` settles it
  sets `stamping: false` and `lxmfStamp` (hex, or `""` for none); when it
  rejects, `sendError` (why), and redraws.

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
- `_packDM` is unchanged, its signature too.
- The DM bubble shows "Making the stamp the recipient asks for, before it
  goes" while `m.stamping`.
