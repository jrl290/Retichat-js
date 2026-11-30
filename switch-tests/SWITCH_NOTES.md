# The switch: the web client onto lib/reticulum, lib/post and lib/lxmf

Branch `web-switch` (from `browser-lxmf`), worktree `Retichat-js-web-switch`.
The web client's networking moves off `lib/rns` (translated from the
Python RNS and LXMF) onto the libraries written from the descriptions;
then `lib/rns` and `lib/shims` are deleted.

Written with AI assistance (Claude, an AI model made by Anthropic), MIT,
"Copyright (c) 2026 jrl290". The same rules hold as for `lib/lxmf`
(`lxmf-tests/PROVENANCE.md`): nothing in `lib/rns` or `lib/shims` is opened
beyond our own five files there, nor the tests at the root.

## Stages

1. **Foundations** (done): `lib/hashes.js`; our helpers out of `lib/rns`
   (`msgpack_raw.js`, `group_fallback.js`, `msgpack_keys.js`,
   `rfed_channel.js`); the `lib/` modules off `lib/rns`.
2. **The core**: connecting, identities, announces, direct messages each
   way with the app's delivery marks, attachments, reactions, names, the
   propagation node. A run of the real web client in a browser against
   stock LXMF.
3. **RFed**: the RFed link, pushes, notify, backup, Channels.
4. **Distros and Groups.**
5. **Removal** (done): `lib/rns`, `lib/shims` and their libraries in the
   import map (the map now holds only `buffer`); the old root tests ported
   or dropped by fresh-context sessions under the same read rules
   (`OLD_TESTS_BRIEF.md`, `OLD_TESTS.md`: 26 dropped, 74 ported, every
   finding fixed or decided, `SWITCH_ANSWERS.md`). Our five files had moved
   out first (`lib/msgpack_raw.js`, `lib/group_fallback.js`,
   `lib/msgpack_keys.js`, `lib/rfed_channel.js`, and `lib/post/` in place of
   `post_interface.js`), and our message-field helpers into
   `lib/message_fields.js`; then `lib/rns` with its LICENSE and `lib/shims`
   went in one commit. README's notices say what outside code remains
   (`buffer` and its two dependencies). The run on the private test network
   comes later, on James's word.

Browser runs so far (the real app in Chromium, against a local PHP node,
stock `rnsd` with PostInterface, a stock LXMF peer and `lxmd`): direct
messages each way, propagated messages, and Groups between two web clients
on two origins (invite, accept, the creator's status, posts each way, and a
post to a member who was away, fetched from `lxmd` when it came back).

With the local RFed node (`switch-tests/app-e2e/run.js` starts it; see
"The local RFed node"), two web clients, A and B, then B taking A's Distro
as the user's second device:
- the RFed link: the node's announce read (version 3, a post's cost, takes
  backups), identify, `/hello` accepted, LXMF's terms at the node, the
  propagation `/get`, and `/backup` answered with no node to name;
- Channels: join (subscribe), a post with its stamp, and live delivery to
  the other subscriber each way; a new subscriber gets only what arrives
  after it subscribes (RFed.md §3.2);
- Distros: `/distro/register` and `/distro/announce` from both devices; a
  stock peer's propagated message to the Distro fanned out to both; a direct
  message sent as the Distro, signed as it and proved, with its sent copy as
  Distro Sync (a Resource, proved by the node) filed on B as the user's own;
  Channel membership syncs (join, leave) applied on B; Group syncs (create,
  post) applied on B; a Channel post signed as the Distro filed on B as the
  user's own; and B pulling what was queued while it was away (`/distro/pull`
  at its next hello);
- a stock peer's propagated message to B's own address pushed live over the
  RFed link and kept (`lib/lxmf` answerPush).

**The final runs** (2026-11-29, web-switch at f191674, after the answers to
L15 and L16, the reaction ticket check and §5.4 of 73bc69d):
- `npm test`: 1,340 tests, 1,314 pass, 26 skipped (the page tests), none
  failing; `npm run test:full` (the page tests too): 1,340 of 1,340.
- LXMF end to end against stock `rnsd` with PostInterface, a stock peer and
  `lxmd`: 19 of 19 in Node and 19 of 19 in the browser, no §1 line. The
  browser run had failed at the 32,000-byte message: the page polled for it
  with a chain of short timers, which a hidden tab slows to about one a
  minute, so a message proved at 16 s went unseen past the 60 s bound. The
  wait now ends on the message event itself (d9d02e8); the bound is the
  same, and the run passes with the pane hidden.
- The real app, two web clients with the local RFed node: direct messages
  with a file and an image each way with the stock peer (fields 05, 06 and
  the ticket, its signature valid); a Group (invite, accept, a post each
  way); a Channel (join, a post each way through the node); a Distro made on
  A and taken by B, a message sent as it (signed as the Distro, proved), its
  sent copy filed on B by Distro Sync, and a Channel join synced to B. No
  errors in the app or the node's log; nothing left running, the node's
  folder deleted.

After S1 (our helpers from `lib/message_fields.js`), attachments each way
with the stock peer: the web client's file and GIF reached it in fields 0x05
and 0x06 (`"gif"`), proved; the peer's file and WebP image were filed here as
"peer-notes.txt" (0x05) and "webp" (0x06), as before the switch.

Seen on the way, not changed (as before the switch): a Distro message a
device drops (a Channel sync whose name the join form refuses) is answered
`[false]`, so the node keeps it queued. It came back once, in the
`/distro/pull` page at B's next hello, beside the one item queued while B
was away; nothing B had filed came back (one reconnect seen). Stock LXMF takes minutes here to make a propagation stamp
at the node's cost of 16.

## Read for the switch

- From Retichat-js: `index.html`, `app.js`, the `*.js` files directly in
  `lib/`, and our five files in `lib/rns/` (`rfed_channel.js`,
  `msgpack_keys.js`, `msgpack_raw.js`, `group_fallback.js`,
  `interfaces/post_interface.js`). `app.js` was mapped by a local model
  reading it alone (`offload_read`, explicit path).
- RFed's spec, `~/Offline/Reticulum/RFed/spec/` (`RFed.md`, `Channel.md`).
- Stock RNS 1.5.2, as a black box: four channel hashes worked out through its
  public API (`RNS.Identity.from_bytes`, `RNS.Destination.hash`), now
  constants in `rfed_channel.test.js`.

## What changed in meaning

- Making, loading and signing with an identity is asynchronous
  (WebCrypto): `DistroManager.init/generate/importHex/importUri`,
  `sealForSync`, `Rfed.distroRegistrationSignature`,
  `Rfed.distroAnnounceData`, and everything in `rfed_channel.js`. Hashes and
  addresses are worked out at once (`lib/hashes.js`).
- Decoded msgpack gives bytes as `Uint8Array` (or a `Buffer` when the bytes
  read were one), maps as `Map`.
- `group_status.js boundSenderKey` gives the bound public key, not an
  Identity.
- `rfed_channel.js` reads a post through `lib/lxmf/message.js`, so a payload
  of fewer than four elements is no post.
- `lib/lxmf` reads a message's fields keyed as the phones key them (the old
  client's rule; LXMF question L13), and cleans an announced name with
  `display_name.js` (LXMF question L9, narrowed).
- The own ratchets stay in stock RNS's ratchet file form in storage
  (`{signature, ratchets}`, as before the switch), and are handed to
  `lib/reticulum` in its own form (`{keys, signature}`): `lib/ratchet_store.js`,
  tested against a file stock RNS 1.5.2 wrote. Without it every existing user
  would have lost their ratchets at the switch.
- Received messages, and Distro blobs, are handled one at a time in the
  order they came, as the synchronous handlers took them; a PULL page's
  blobs are each handled before the next.
- On the Distro path a delivery notification is what `LXMF_BEHAVIOUR.md` §9
  says one is, as on the direct path: no content, no attachment, and the web
  client's own ticket. A message with no content and only LXMF's own
  `[expires, ticket]` is now a message there, not a dropped notification.
- After the old tests were ported (their findings and the decisions are in
  `switch-tests/SWITCH_ANSWERS.md`): Group and Channel sync times go as a
  uint 64; a request on a path that is no push gets no answer; fields that
  are not msgpack at all make the payload no message (LXMF_BEHAVIOUR.md
  §5.4; until 73bc69d it was refused whole); a ratchet is kept across loads only for a peer with a contact row; a
  message with no content, no attachment and only stock LXMF's ticket is not
  filed; a received message's fields are always read now (an ext is kept as
  read), so "Part of this message could not be read." no longer appears; a
  deleted conversation's key stays with the endpoint until the page reloads.
- `lib/lxmf` takes every payload stock LXMF takes, but a map
  (LXMF_BEHAVIOUR.md §5.4 since 73bc69d): bytes after the payload's value
  (still in the hash), nil fields (no fields), elements after the stamp, and
  any time, title and content. A time that is no number, or an integer above
  2^63 − 1, reads as 0; a title or content that is neither bin nor str reads
  as empty. Before, each of these was no message. A payload that is not
  msgpack at all is no message, where it was refused whole, so a push of one
  is answered `[false, "failed"]` now, not `[true]`.
- An answer to a path request no longer counts as a Group member announcing
  again, so it never closes the link a Group message is on (found in the
  browser run: a member's accept failed "closed by this end"). A real
  announce still closes the held link, as before; that link is now
  `lib/lxmf`'s, which direct messages share.

## The local RFed node

The app runs use RFed's node in Python (`~/Offline/Reticulum/RFed/python` on
RFed main, the code the NAS's new node runs) as a black box, as the
coordinator set it up (2026-11-29): started with its own `--config` and
`--rnsconfig` folders on the harness's `rnsd`, read only through its log and
`status.json`; no file under `RFed/python` is opened. What it should do is
RFed's spec, `RFed/spec/RFed.md`. One RFed node at a time on this Mac, and
nothing left running after a run; its folder (and so its identity) is
deleted after each run.

Left for the staging run, because a local run cannot cover them:
1. **Push bridges** (RFed.md §6.4). The bridges are Rust programs that need
   Apple's and Google's keys, and nothing gets a Rust build on this Mac.
   Live delivery over the RFed link (§3.4) is covered here.
2. **A backup answer that names another node** (§7). With one node, the
   backup answer names no other node; the case where a second node is named
   needs two nodes.

## Questions

**S1. Our own message features inside the old LXMF file.** `app.js` takes
from `lib/rns/lxmf/lxmf.js`, which this work may not open, helpers that are
the web client's own rather than LXMF's:
- attachments: `setAttachmentFields`, `outgoingImage`, `mimeForName`,
  `isImageAttachment`, `attachmentsFromFields` (which attachment goes in
  field 05 and which in 06, the image type names, what is skipped on
  reading);
- Distro messages: `routingFields`, `distroSentCopyFromFields`,
  `distroControlType`, `distroTransferKeyFromFields`;
- and readers that may only wrap our own `lib/` modules:
  `distroChannelSyncFromPayload`, `distroGroupSyncFromPayload`,
  `groupEntriesOfPayload`, `sentHashFromFields`, `setSentHash`,
  `reactionOfPayload`, `extractGroupFields`.
RFed.md says sent copies, control messages and identity transfer "belong in
documents of their own". Either a session that may read the file moves our
own functions out of it (as was done for the five files above), or the
description is written. *For now: stages 1 to 3 go on without them.*

*Answer (the coordinator, 2026-11-29):* the description session moves the 16
helpers, all ours by their history, out of the translated files into a new
file of ours under `lib/`, on `lxmf-description`; anything that cannot be
separated cleanly is described in `LXMF_BEHAVIOUR.md` instead. When it lands
and the coordinator says so, `lxmf-description` is merged here, that file is
read, and the stand-ins in `lib/retichat_message.js` (each marked S1) are
replaced by it or checked against it.

*Done (lxmf-description d3f4fcb merged through browser-lxmf, 902b667):*
`app.js` takes our helpers from `lib/message_fields.js` (its one import
moved to `./msgpack_raw.js`, where that file sits on this branch), and
`lib/retichat_message.js` keeps only the record and `groupInfoOf`, now
`extractGroupFields` behind the Distro-marker rule of `group_sync.js`. The
stand-ins differed from our helpers, so the switch had changed these until
now: the photo sent as 0x06 is the last one, its type as named ("jpg"); a
received image is named by its type ("png") and audio by its mode
("audio.ogg"); a file named neither str nor bin is "attachment.bin"; the
MIME table and which attachments show as images; 0x05 is written before
0x06; a reaction is read from the payload's bytes, its target any bytes; a
sent copy's recipient is lowercased before its check; custom text from a
bin replaces broken UTF-8; a Group id of 32 hex is read lowercased; member
keys must be whole base64 keys, the last of a repeat winning. Left: the old
reader's own wrapper around `extractGroupFields` (`groupInfo`), and
`groupFieldsOfPayload`, which the description session offers to move too.

*S2, done (lxmf-description d0821fb, merge aa30b17; 9daab09):* both moved,
with `pickEntries` and `fieldsOffset`; `decodeValue` now decodes with
`lib/reticulum`'s msgpack. The record carries `groupFields`, the Group
entries and custom triple as the payload's bytes hold them, as the old
reader did; its Group info and every routing read take it. The
Distro-marker rule the stand-in had is gone (the old reader had none).
The same merge brought the repository's own copies of the display name,
Retichat field and Group status vectors (byte for byte LXMF-rust's, checked
against it only when that folder is there), and
`tools/group_status_vectors.mjs --check` passes against both copies.
