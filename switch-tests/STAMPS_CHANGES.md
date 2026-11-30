# Message stamps: what changed in app.js and lib/lxmf (web-stamps, 2026-11-29)

`LXMF_BEHAVIOUR.md` §8.4, "Making a stamp for a recipient", and James's
decision of 2026-11-29, which §8.4 does not say yet (the coordinator has it
for the description): no Cancel button; a max stamp setting, with an
estimate of the time a stamp takes; and a real indicator of the stamp part
of a send. Above the setting, Send asks first, saying how long the stamp
takes here; the setting starts at 20.

The tests that compile `app.js` methods one by one need the new members
below in their sandboxes, and a stand-in for lib/lxmf's `send()` needs its
new parts. What the tests check about the web client's behaviour stays,
except where §8.4 moves a wait: a send, and its waits, start once the
message's stamp is on it.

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
  - `state` `"stamping"` while the work goes on or waits its turn (set
    within `send()` itself), and `stampCost`;
  - `stampProgress`: `{ cost, tries, expected, startedAt }` once its work
    has started (`expected` is 2^cost, the tries a stamp takes on average),
    null while it waits its turn; and the events `stamping` (`{ cost }`),
    `stamp-progress` (that object) and `stamped` (the stamped message);
    after `ready`, `outgoing.message` is the stamped message;
  - a message asked to go `opportunistic` goes `direct` when its stamp takes
    it past 295 bytes of content.
- `LxmfClient.costAskedBy(hash)`: the cost the address asks (1 to 254), or
  null. `ticketFor(hash)` as before; both take bytes or hex.
- `StampMaker` (`client.stamps`): stamps of work one at a time, in the order
  asked, in a Web Worker (`stamp_worker.js`), on the page where there is no
  Worker. Progress about four times a second. `measure({ fresh })`: how
  fast stamps are made here, `{ triesPerSecond, workblockSeconds }`, in a
  worker of its own, kept until asked `fresh`; `estimateSeconds(cost)`.
- The tries draw their candidates from 64 KB of random bytes at a time: a
  worker makes about 1.9 million tries a second where it made 557,000 with
  a draw of 32 bytes for each try.
- `withStamp(message, stamp)` (`lib/lxmf/message.js`, imported by `app.js`):
  the message with its stamp, stock's bytes.

## New members of RnsClient

- `_stampingSends` (a Map: message id → `{ contactHash, outgoing }`): the
  DMs whose stamp is being made.
- `_stampProgress` (a Map: message id → its `stampProgress`) and
  `_onStampProgress` (listeners), `onStampProgress(fn)`.
- `_stampAllowance` (`{ contactHash, cost }` or null): the user's yes to a
  stamp above the setting, taken by their next send to that contact.
- `maxStampCost()` (20 unless set; stored as `maxStampCost`),
  `setMaxStampCost(value)` (1 to 254; also lib/lxmf's), `stampAskedAbove(
  contactHash)` (`{ cost, max }` or null), `allowStamp(contactHash, cost)`,
  `stampEstimate(cost, { fresh })`, `stampState(msgId)` (`{ text, fraction
  }` for the bubble).
- `_followStamp(outgoing, contactHash, messageId)`: when `outgoing.state` is
  `"stamping"`, sets the record `"queued"`, `waitFor: "stamp"` and
  `stamping: true`, adds it to `_stampingSends`, follows its progress, and
  redraws. When `outgoing.ready` settles it sets `stamping: false` and
  `lxmfStamp` (hex, or `""` for none), and moves a record still waiting for
  its stamp to `"sending"`; when it rejects, the record fails with
  `sendError` (why: above the max stamp setting, or the stamp not made).

## Changed methods

- `sendMessage`: takes the user's yes (`_stampAllowance`, kept on the record
  as `stampAllowed`); a DM whose recipient asks a stamp of work it will make
  (within the setting, or allowed) is stored `"queued"`, `waitFor:
  "stamp"` from the start, not `"sending"`. `_dispatchMessage` the same.
- `_sendPacket`: passes `maxStampCost: record.stampAllowed` when allowed,
  calls `_followStamp`, adds its listeners as before, then `await
  outgoing.ready`, so `_dispatchMessage` arms the propagated copy's wait
  and the 30 s ceiling only once the stamp is made. A stand-in `send()` must
  give `ready` and `message`, and a `state` other than `"stamping"` when
  there is no stamp to make.
- `_propagateMessage`: puts the direct message's stamp (`record.lxmfStamp`)
  on the copy with `withStamp`; `""` sends it with `stamp: null`; none
  recorded calls `_followStamp` on the copy's send. A copy with attachments
  counts a stamp still to come against the node's per-sync limit.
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
- The DM bubble of a message waiting for its stamp: the hourglass, "Not
  sent yet: it waits its turn for the stamp the recipient asks for." or
  "Not sent yet: making the stamp the recipient asks for, about T left.",
  and a bar of the work done against the work expected; past it, "It is
  taking longer than usual: a stamp is found by chance." Both go once it
  goes (`_updateMsgStatusDOM`). No Cancel button.
- `_packDM` is unchanged, its signature too.

## Results (2026-11-29, web-stamps)

- `npm test`: 1,356 tests, 1,330 pass, 26 skipped (the page tests), none
  failing; `npm run test:full`: 1,356 of 1,356.
- LXMF end to end against stock `rnsd` with PostInterface, a stock peer and
  `lxmd`: 29 of 29 in Node and 29 of 29 in the browser. The stock peer asks
  a cost in its announce and enforces it: a message stamped at cost 8 is
  taken; one with a short stamp is proved, then dropped; at cost 40 (no
  highest cost set) the work goes on until the send is cancelled, nothing
  reaching the peer, the page responsive meanwhile, and its progress told
  about four times a second from the worker; with a highest cost of 20, a
  stamp of 40 is refused at once, and nothing is sent; the device's speed
  is measured; the peer's ticket replaces the stamp at cost 40, with no
  work; a nil in the next announce replaces the cost.
- The real app in a browser, with the local RFed node and the stock peer:
  Settings shows the section, 20, and the estimate. At cost 21, Send asked
  "Stock peer asks for a stamp of cost 21 with each message, above your max
  stamp of 20 (Settings). Making it takes about 1 second on this device, on
  average, and the message waits until it is made. Make the stamp and
  send?". Declined, nothing was sent, the draft stayed, and the composer
  said why. Accepted, the bubble showed the hourglass, the note and the bar
  (0%, 22%, 45%, 68%, 91%, "about 1 second left"), then sending and proved,
  the note and bar gone; stock took it. At cost 16 nothing was asked; the
  stamp was made and the message proved and taken.
- Earlier, with the Cancel the coordinator asked for (since removed): the
  DM stayed not yet sent and the next stamp in line started on a cancel.

## Open

- A Group post to a member who asks a stamp within the setting stays
  "sending" while that member's stamp is made; above it, that member is not
  sent it and the post shows failed. Members are Retichat clients, which ask
  no cost today.
- A page in the background makes stamps more slowly (a hidden tab here: a
  few times slower); the time left follows the live speed.
- Propagation stamps (§8.3, to the node) are still made on the page, with
  yields, as before; they could use the same worker.
