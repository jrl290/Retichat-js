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
5. **Removal**: `lib/rns`, `lib/shims` and their libraries in the import
   map; then a run on the private test network.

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
