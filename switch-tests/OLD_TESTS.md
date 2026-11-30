# The old root tests: ported or dropped

Part 1 of 2 (2026-11-29), under the read rules of `OLD_TESTS_BRIEF.md`: every
root test file, helper and JSON vector given a verdict, the dropped ones
deleted, `.htaccess` and `package.json` brought to the new import map, and the
files to port split into three groups. Nothing is ported yet: the rows below
say what each port checks and what in the new code it maps to, for the
sessions of part 2.

**Counts.** Test files: 74 to port, 26 dropped. Helpers: 5 to port, 1
dropped. JSON vectors: 3 kept, 2 dropped. Of the 74, 13 pass today and need
nothing of their own (marked "as is"); a few more need only a path changed.

## The old names and the new ones

What every port maps, so the rows need not repeat it:

| Old | New |
|---|---|
| `lib/rns/identity.js` `Identity` (made at once, `getPublicKey()`) | `lib/reticulum` `Identity`: `await Identity.create()`, `fromPrivateKey`, `fromPublicKey`; `publicKey`, `hash`, `hashHex`; `sign`, `verify`, `encrypt`, `decrypt` are async |
| `lib/rns/destination.js` `Destination.hash(identity, "lxmf", "delivery")` | `lib/hashes.js` `addressOf(publicKey, "lxmf.delivery")`, `addressHexOf`, `destinationHash(name, identity)`, at once |
| `lib/rns/cryptography.js`, `@noble/hashes` | `lib/hashes.js` `sha256`, `truncatedHash` (at once); `lib/reticulum/crypto.js` `hkdf`, `sha256` (async) |
| `@noble/curves`, `aes-js` | nothing: `lib/reticulum` `Identity` (WebCrypto X25519, Ed25519, AES) |
| `lib/rns/msgpack.js`, `msgpackr` | `lib/reticulum/msgpack.js` `encode`, `decode`, `raw`, `float64`: bytes read back as `Uint8Array`, maps as `Map` |
| `lib/rns/lxmf/lxmf_message.js` `LXMessage` | `lib/lxmf` `packMessage`, `readMessage`, `validityOf`, `Validity` |
| `lib/rns/lxmf/lxmf_router.js` `LXMRouter` | `lib/lxmf` `LxmfClient` (`send`, `compose`, `fetch`, `answerPush`, `receivePropagated`, `linkTo`; events `message`, `notification`); clients in process: `lxmf-tests/helpers.js` (`Medium`, `addClient`, `introduce`, `addNode`, a propagation node) |
| `lib/rns/lxmf/lxmf.js` (attachment, Distro and group readers, `FIELD_*`) | `lib/retichat_message.js` (the S1 stand-ins), `lib/lxmf` `Field`, `reactionField`, `lib/retichat_field.js`, `lib/group_sync.js` |
| `lib/rns/link.js`, `packet.js`, `resource.js`, `reticulum.js`, `transport.js`; `test_link_pair.mjs` | `lib/reticulum` `Endpoint` (`addDestination` with `acceptLinks`, `openLink`, `send`, `remember`), `Link`, `LinkState`, `PendingRequest`; two endpoints joined in process (see `test_link_pair.mjs`) |
| `lib/rns/interfaces/post_interface.js` | `lib/post/post_interface.js` `PostInterface` (options `url`, `identity`, `name`, `clock`, `fetch`, `page`, `beacon`; events `registered`, `up`, `down`, `stopped`, `lost`) |
| `lib/rns/rfed_channel.js`, `msgpack_keys.js`, `msgpack_raw.js`, `group_fallback.js` | the same files directly in `lib/` (ours, moved out); `rfed_channel.js` is async |
| `test_virtual_time.mjs` | `lib/reticulum` `VirtualClock`, the `clock` option of `Endpoint` and `PostInterface` |

In `app.js`: connect()'s router handler is now the method
`_takeLxmfMessage(lxmfMsg)`, given `await _recordOf(event)` for each `message`
event of lib/lxmf's client (`lib/retichat_message.js` `messageRecord`).
`PropagatedHeld`, `LxmfSeen`, `OutboundTickets`, `_ingestPropagatedBlob`,
`_onPropagatedPush`, `_buildPropagationPacked`, `_sendWithProgress`,
`_sendOverPeerLink`, the propagation link's own methods, `recallLxmfIdentity`,
`rfedRequestTimeoutMs`, `RESPONSE_MAX_GRACE_MS` and `TRAFFIC_TIMEOUT_FACTOR`
are gone: lib/lxmf's client does that work, and keeps what it remembers in
`lxmfStore()` under the old keys. Changed: `_onRfedLinkPush(link, path, data)`,
`_onPacketsLost({ hashes, reason, unsent })`,
`_deliverGroupEnvelope(memberHash, message, onDelivered)`,
`_markGroupPeerReady(memberHash, { fresh })`,
`_handleDistroGroupMessage(data, record, srcHex, entries)`,
`_computePropagationStamp(material, target)`. Now async: `_dispatchMessage`,
`_sendPacket`, `_handleChannelPacket`, `_handleDistroChannelSync`,
`_sealForDistroSync`, `_sendDistroViaLxmf`, `_acceptGroupInvite`,
`_takeGroupStatuses`, `_takeGroupStatusElement`, `sendReaction`.

## Every file

In the order gone through: the helpers, the tests, the JSON vectors.

| File | Verdict | Why |
|---|---|---|
| `test_app_source.mjs` | ported | Imports no old code (its `lib/rns/cryptography.js` import went first); the generic cutters are unchanged. `installPropagated` and `propagatedHeld` are gone (lib/lxmf's work). `messageHandler(env)(self)` is connect()'s handling of a lib/lxmf `message` event: `_recordOf(event)` (lib/retichat_message.js `receivedRecord`), then `_takeLxmfMessage(record)`; it resolves to the record. `GROUP_STATUS_METHODS` take today's signatures and `_decideHeldGroupChangesNow`; `GROUP_DISTRO_METHODS` `_handleDistroGroupMessage(data, record, srcHex, entries)`; `installGroupSelf` reads `me.publicKey`. New for group C: `compileMethod`/`installMethods` (a method whose defaults read `this.`, or whose signature holds a brace), `RECORD_METHODS` and `recordEnv()` (`_recordOf`, `_recordOfRead`, `_knownIdentity`, `_checkSigned`, `_rememberLxmfKey`), `appImports()` (every name app.js imports, bound as the page binds it). Since 35aa554: `_identityFor` in `RECORD_METHODS` (a test gives `recordEnv` its ContactStore, else no row is held), and `messageHandler` binds lib/lxmf's `Field`. |
| `test_group_net.mjs` | ported | Imports no old code. Each `groupClient` (async now) is lib/lxmf's `LxmfClient` on an endpoint of `lxmf-tests/helpers.js`'s `Medium`, given the real PrivacyFilter as `filter` and `accept`, with connect()'s `message` chain (`_recordOf`, `_takeLxmfMessage`) and `_onDeliveryNotification`; keys reach its endpoint as the page gives them (`lxmfKeysToRemember`, `_rememberLxmfKey`, `know()`). The edge: what the app hands `_lxmf.send` is recorded in `sent` (via "packet" or "resource" by lib/lxmf's rule, or "propagation"), `receive(packed)` is an opportunistic packet on lib/lxmf's lxmf.delivery destination (its proof recorded in `proofs`), `receiveDistro` the encrypted blob to `_handleDistroBlob`; `network` pumps and proves as before. `lxm` (lib/lxmf `packMessage`) and `decoded` are async; `recordOf(packed, signer)` reads a packing as the recipient's app records it; `GROUP_FIELDS` are the old 0xA0-0xA8; `settle()` waits for lib/lxmf, the endpoints and every app method's work but the sends that wait for the network. Every environment is spread over `appImports()`, so it follows app.js's imports; the stores get `attachmentPreview` and `legacyNoticeActor`; `settle()` also waits for each client's message, Distro and held-decision chains. |
| `test_link_pair.mjs` | ported | The web client's endpoint and an RFed node's, two lib/reticulum endpoints joined in process on a `VirtualClock` (`lxmf-tests/helpers.js` `Medium`, imported): `rfedPair()` gives the node's rfed.link destination (links accepted, Resources taken, `handle(path, …)`), the client knowing its key, the links each end opened or took, the raw packets each side sent (`packets()` reads their headers), `drop` and `delay` per packet, `settle`, `advance`, `until` and `within`. |
| `test_photos.mjs` | ported | As is: imports no old code. Photos with their location in them, for photo_metadata, photo_metadata_decode and attachments_send. |
| `test_stage1_node.mjs` | ported | The scripted PHP node of the Stage 1 tests, for lib/post: the same state and answers (§3 to §8), its signature check and token encryption now lib/reticulum's `Identity.verify` and `encrypt`, so `serve()` is async; its `fetch` is the interface's. fakeTimers is the interface's `clock` (timers captured and fired by hand, the §1 watch's apart, time moved by `advance`); `useClock`, `useLog`, `captureLog`, `fakePage` (the interface's `page`); `signingInterface` and `upSigned` make the interface as app.js does (`{ url, identity, name }`) on those, and disconnect after the test without waiting. |
| `test_virtual_time.mjs` | drop | Its clock cannot count WebCrypto work, which every send and receive of the new code does (its own header says such work must not be in flight while it is installed). The new code takes a clock instead: lib/reticulum's `VirtualClock`. `virtual_time.test.mjs` goes with it. |
| `announce_app_data.test.mjs` | ported | The app's announces: lib/lxmf's client announces `[name or nil, nil, []]` from its `displayName`, which app.js sets from `OwnNames.announce` (when made, before each announce, at once on a change, never the message or channel name); a Distro only by 0xD0 in element 2 (`readDeliveryAppData`); the real `_publishDistroAnnounce` signs `[name or nil, nil, [0xD0]]` (`distroAppData`) over the Distro's key; an lxma:// link makes no contact a Distro (`updateFromAnnounce` reads the announce); the identity transfer's 0xFB/0xFC pair, read only from str or bin (`lib/message_fields.js` `distroTransferKeyFromFields`). 9 of 9. |
| `announce_emission_time.test.mjs` | drop | lib/rns's announce random hash. lib/reticulum's announces are stock RNS's byte for byte: Reticulum-post `js/test/vectors.test.js` (announce_without_ratchet, announces_with_ratchets). |
| `attachments_fields.test.mjs` | ported | What a received message carries besides its text: fields 05, 06 and 07, what counts as an image, what is skipped and counted, a hostile map costs nothing, the ticket is no attachment (`lib/message_fields.js`); through the wire, lib/lxmf's reading (`readMessage`: a field only under a msgpack integer key of any width, by its exact value, a 64-bit key past 2^53 a BigInt; never under a float key, integral or NaN, nor a str, bin, nil or boolean key, LXMF_BEHAVIOUR.md §9) into the app's record (`messageRecord`), the ticket's readings (`isDeliveryNotification`, `notificationTicketOf`, the client's `_rememberTicket`) and a channel post's (`channelLxmUnpack`); the modules load with no global Buffer. An ext field now reads as a value and keeps the message and its fields (msgpackr threw on it, which cost the old reader the fields). As LXMF_BEHAVIOUR.md §5.4 reads since 2026-11-29 (73bc69d): a content that is neither bin nor str reads as empty and the message is one; nil fields are no fields; a payload that is not msgpack (a 0xc1, or a value that ends early, as the payload or as its fields), or whose fields are neither a map nor nil, is no message, not refused whole (SWITCH_ANSWERS.md, decision 3). 18 of 18. |
| `attachments_receive.test.mjs` | ported | Every receive path keeps what a message carries, at its size, through `_keepAttachments`: lib/lxmf's client (`lxmf-tests/helpers.js`) by opportunistic packet, link packet, Resources of 200 KB and 900 KB, and /get from `addNode` through `_fetchPropagatedMessages`, each into `messageHandler` (`_recordOf`, `_takeLxmfMessage`); `_handleDistroBlob` (a fan-out or pulled blob, a sibling's sent copy); `_handleGroupMessage`; a captionless attachment with a ticket is a message; only the client's own ticket makes a delivery notification; `_handleDistroBlob` answers false when it kept nothing. A fields map the old msgpack could not read is read now (its 0x05 skipped and counted). An empty message carrying stock LXMF's [expires, ticket] is not filed, on either path (the decision in SWITCH_ANSWERS.md, as before the switch). Passes (17) on f699703; before it the Distro path still filed it (see "For the switch session"). |
| `attachments_send.test.mjs` | ported | The paperclip's files at their size on every DM path, app.js handing each message to a stand-in for lib/lxmf's client: direct as one Resource (the photo as 0x06, the rest as 0x05), its propagated copy byte for byte the same message (also read back from the store), to a Distro address propagated only; MIME types ours, from the name; no location in what leaves, what is held or what is queued (`withoutLocation`, before the limits and before anything is kept; `_packDM` the one writer of the fields); the limits before anything is stored, `_sendPacket`'s own check, the node's per-sync limit on the copy (`lib/attachment_limits.js`, lib/lxmf `DELIVERY_LIMIT_BYTES`); the node's limits read from its announce (`_parsePropagationNodeLimits` over lib/lxmf `readPropagationAppData`); queued sends with their bytes read back, oldest first, a session-only attachment failed after a reload; progress only up, a real Resource's steps reaching the bubble through `_followTransfer` (two lib/lxmf clients joined in process); the 30 s ceiling never failing a moving transfer, the Timer P fallback, the legs; a group takes none. 34 of 34. |
| `attachments_store.test.mjs` | ported | `lib/attachment_store.js` and its use in `app.js` (the record's `{key, name, mime, size, sha256, field, stored}`, a failed write shown, no IndexedDB means this session only); `_keepAttachments` and `attachmentsFor` now get `sha256` (`lib/hashes.js`) and `toHex`, and the expected digests are node:crypto's. 18 of 18. |
| `attachments_view.test.mjs` | ported | The bubble's attachments (`_buildMsgBubble`, `_buildAttachments`, `_loadAttachment`) over a small fake DOM; `isImageAttachment` from `lib/message_fields.js`. 10 of 10. |
| `bulk_transfer_rule.test.mjs` | drop | lib/rns's Resource progress watch: lib/reticulum's own, in Reticulum-post `js/test/behaviour.test.js` ("the progress watch: more than 5 s of silence is logged once per silence; exactly 5 s is within", split Resources §10.8). Its one app check goes to attachments_send. |
| `channel_info.test.mjs` | ported | As is (8 pass): the info sheet shares a channel's full name (`_renderChannelInfoModal`). |
| `channel_list_order.test.mjs` | ported | A channel goes to the top only when it is active: the shipped async `_handleChannelPacket` over real posts of `lib/rfed_channel.js` `channelLxmPack` (lib/reticulum identities; the "an hour ago" post passes its time as its timestamp), `_buildSidebarContent`, where `ChannelStore.touch` is called (4 pass). |
| `channel_load_more.test.mjs` | ported | Channel history paged by hand (`pullChannel`, `channelPullState`, `_pullListedChannel`, `_rfedRefusalClosesLink`, `_buildChannelLoadMore`, `_syncChannelLoadMore`, the UI's onMessage listener); /distro/pull still drains on its own (`_pullDistroMessages`); pages decoded with `lib/reticulum/msgpack.js`, the handlers' stubs async as the shipped ones are (7 pass). |
| `channel_name.test.mjs` | ported | As is (33 pass): `lib/channel_name.js`. |
| `channel_publish.test.mjs` | ported | As is (10 pass): `lib/channel_publish.js`. |
| `channel_send_status.test.mjs` | ported | A channel post's status reaches its bubble, decided by RFed's answer or echo, over a real rfed.link of `test_link_pair.mjs` on its VirtualClock (the app's Date and ChannelPublishes' timers on that clock), the link brought up by the shipped `_ensureRfedLink`, `_sayHello` and `_onRfedLinkEstablished`: `sendChannelMessage` (through `_requestKeptWhenLost`), `_setChannelPostStatus`, `_handleChannelPacket`, `_onRfedLinkPush`, `_onPacketsLost`, `_rfedPostCost`, `_askRfedAnnounce`, `_rfedRefusalClosesLink`, `disconnect`; a post whose packet was lost fails at once, and RFed's later answer makes it sent. From link_mdu and request_response_rule: the publish goes as the link's request whatever its size (a packet, or a Resource for 8 KB), with options exactly `{ watch: false, failOnLost: false }`. The old 14.5 s ceiling is lib/reticulum's own wait; the §1 check reads the library's lines and rests on the app's own round-trip report (13 pass). |
| `channel_send_status_page.test.mjs` | ported | The real page in Chromium: a post's bubble follows its status: rfed's answer, its echo before the answer, a refusal, and a lost publish (its request fails `lost`: failed at once, then rfed's echo makes it sent); a status changed with no event of its own catches up at the next. rfed.link is a stand-in for lib/reticulum's Link (`request()`, `response`, "delivered"), the publish going with `watch: false`; posts read with `lib/reticulum/msgpack.js`, the channel hash from `lib/rfed_channel.js`. 1 of 1. |
| `contact_rename_return.test.mjs` | ported | As is (passes, 3 of 3): Return in the contact sheet's name field saves. |
| `contacts_explicit.test.mjs` | ported | A contact is only what the user adds: a stranger's DM, a Distro message or sent copy, a channel poster and a group's members keep hidden rows; Add Contact, New Conversation, the contact sheet and addPeer list and allowlist; deleting a non-contact's conversation keeps the row and drops its allowlisting; an older build's rows stay contacts. Over `test_group_net.mjs` (lib/lxmf's client with the privacy filter, `_takeLxmfMessage`, `_handleGroupMessage`, `_handleDistroBlob`), `_handleChannelPacket` with `lib/rfed_channel.js` posts, `_acceptGroupInvite`, and the views over a fake DOM. Passes (14). |
| `content_security_policy.test.mjs` | ported | The page's policy against what it loads: script-src is this origin, esm.sh and the importmap's hash; no 'unsafe-eval', now because the map holds only `buffer` and no module app.js reaches by relative import evaluates a string (a walk of the graph; the msgpackr no-eval tests went with msgpackr); the debug pages map every module as index.html does; the walls; the exchange requested under its base URL (`lib/post/post_interface.js`); the boot gate reads the same line. 5 of 5. |
| `control_messages_no_chat.test.mjs` | ported | None of our control messages makes a chat row or a contact, on the direct path (lib/lxmf's client, `_takeLxmfMessage`) and the Distro path (`_handleDistroBlob`): group actions with the filter off and on, the Distro's syncs and fanout on two devices, notifications, reactions, channel and group syncs, unknown kinds, a Distro control message at the Device Address, announces; over `test_group_net.mjs`; fields from `lib/message_fields.js` and lib/lxmf `Field`. Passes (7). |
| `day_markers.test.mjs` | ported | As is (passes, 23 of 23): `lib/day_markers.js` and the app's wiring. |
| `deploy_gates.test.mjs` | ported | deploy.sh's gates over fixture trees, as before; fixture names `lib/rns/link.js` and the msgpackr comment renamed (`lib/reticulum/link.js`, the probe verify-deploy.sh reads the cache header of). The ratchet guard: the fixtures carry today's line (`OwnRatchets.store(ownDest).save(`) and the router's from before the switch, a ref from before the switch deploys from one after it unasked, and the guard's lines are pinned against app.js and lib/lxmf. The suite step runs with no node_modules. The npm scripts now name lxmf-tests/ and switch-tests/. 51 of 51 with Chromium. |
| `destination_registry.test.mjs` | drop | lib/rns's inbound dispatch table. lib/reticulum's endpoint keeps its own destinations (and ignores announces of them, API.md); nothing in the app depends on the old table. |
| `direct_delivery_representation.test.mjs` | drop | How a DM goes by its size: lib/lxmf's, in lxmf-tests/client.test.js ("a message goes opportunistically up to 295 bytes, as a link packet up to 319, then as a Resource; each is proved") and its vectors. |
| `display_names.test.mjs` | ported | `lib/display_name.js` and `lib/name_ledger.js` against display_name_vectors.json, now the root copy, checked byte for byte against `../LXMF-rust/tests/` when that tree holds it (§3 cleaning, the 0xD1 decode, §4.1, §4.2, §5.2 to §5.4); msgpack from lib/reticulum; the value sent is bin; the name modules (with our message fields, lib/lxmf and the channel posts) load with no global Buffer, no shim. 31 of 31. |
| `display_names_wiring.test.mjs` | ported | Display names as `app.js` applies them (§4.1 on DMs and group envelopes, decided once per record; §4.2 on channel posts; §5.1 to §5.4; §6; §2.3): messages through lib/lxmf's client, by packet and by /get from a node in process, into `_recordOf` and `_takeLxmfMessage`; the Distro path over `test_group_net.mjs`; what the DM path hands `_lxmf.send` recorded; real channel envelopes. The old identity store's test checks `lxmfKeysToRemember` and the endpoint's keys (`_rememberLxmfKey`, `_knownIdentity`). Passes (43). |
| `distro_channels.test.mjs` | ported | Channels and the Distro over RFed's seams, the shipped methods over the real stores: posts signed as the Distro, own posts stored once, the §4.2 Channel Display Name per identity, C (§17.12) owed, sealed, sent as Distro Sync, proved (late proofs included), lost, never-left, and applied by siblings in rule order; over an rfed.link stand-in shaped as lib/reticulum's, driven by the real `_ensureRfedLink`, `_sayHello`, `_servePushes` and `_requestKeptWhenLost`; identities, packing and msgpack from the new libraries. Changed inside: no answer on `/delivery` (the switch's decision 1); the `_pendingPacketHashes` checks read `_lossWatch`; the Resource's first-advertisement hash is lib/reticulum's (dropped); a send the interface refused starts no §1 watch (lib/reticulum never reports it handed on); the old reader's `isDeliveryNotification` became C's empty 0x0C and no content; the propagation link's methods are gone. 134 pass. |
| `distro_channels_page.test.mjs` | ported | The real page in Chromium holding a Distro and two channels: a sibling's post is the user's own bubble; a sibling's join and leave change the list and close the open chat; Leave goes to the Distro as one membership message (a Distro Sync proved by the node's `[true]`) and a post is signed as the Distro; the leave owed to a forgotten Distro is dropped, saying so, and its sent copy still goes to it. rfed.link is a stand-in for lib/reticulum's Link; posts, membership messages and Distro Syncs built and opened with lib/lxmf, lib/reticulum and `lib/rfed_channel.js`. 1 of 1. |
| `distro_first.test.mjs` | ported | The run after an RFed hello: the Distro's registration and announce by §5.2's rules, its queue before the channels, only the differences sent, pulls page by page up to `RFED_HELLO_PULL_PAGES`, LXMF's /get, one run at a time, a run whose link goes stops, a stop said as cancelled, `/forget` (27 pass). Dropped inside: "the propagation link is opened for the LXMF held" (`_redrivePropagationLink` is gone; lib/lxmf's fetch opens its own link: lxmf-tests/client.test.js "/get: …"). |
| `distro_outbox.test.mjs` | ported | As is (18 pass): `lib/distro_outbox.js`. |
| `distro_pull_errors.test.mjs` | ported | /distro/pull's refusals (no_identity and no_hello close the link and disarm its re-open, others close nothing), unreadable answers, empty pages, failures, one pull at a time, "more" followed (`_pullDistroMessages`, `_rfedRefusalClosesLink`, `_closeRefusedRfedLink`); answers decoded with `lib/reticulum/msgpack.js` (10 pass). |
| `distro_sent_sync.test.mjs` | ported | The sent copy (§17.11) end to end: the marker (str or bin, integer keys of any width, `lib/message_fields.js`), packed D to D by lib/lxmf, sealed, owed and sent as Distro Sync on rfed.link, said sent only on the node's `[true]`, and still sent after the link was down or STALE or a newer one came up (a real lib/reticulum pair); the run after the hello; the receive rules (`_handleDistroBlob`, `_handleDistroBlobNow`, `receivedRecord`); the call-graph pins on today's app.js, `_requestKeptWhenLost` and the loss watch among them (31 pass). Dropped inside: the pins on lib/rns's Link close sites and PostInterface's loss reports (Reticulum-post `behaviour.test.js`, `post.test.js`), on the old `_onPacketsLost` distro branch (gone: the request's own failure decides, pinned in `_uploadForDistro`), and on the propagation link's methods (gone, asserted so). |
| `distro_sync.test.mjs` | ported | `lib/distro_sync.js` `sealForSync` (async) against `distro_sync_vectors.json`; the page's Distro Sync over a stand-in lib/reticulum rfed.link: both kinds sealed when owed, the same bytes on every send, stamped at the RFed node's cost less its flexibility whatever node LXMF uses, terms asked for when not heard, refusals acted on, no stampless Distro Sync; the builder byte for byte, its stamp checked against a workblock worked out with lib/reticulum's hkdf and sha256. The request kept waiting when the exchange reports its packet lost (`_requestKeptWhenLost`, lib/reticulum's `failOnLost: false`), decided lost, still owed, and proved by the node's late `[true]`. The copy check against `../LXMF-rust/tests` is as it was (passes; not opened). 17 pass. |
| `distro_upload.test.mjs` | ported | As is (11 pass): `lib/distro_upload.js`; its comment names `lib/post/post_interface.js`'s `unsent`. |
| `events.test.mjs` | drop | lib/rns's event emitter. lib/reticulum's emitter is the library's own; the app hears it only through the events in API.md. |
| `exchange_stopped.test.mjs` | ported | The page says why the PHP node stopped the connection: app.js and debug-standalone.html each make one PostInterface with the identity in its options, and the one app.js makes signs as IdMgr.id; the stop's reason kept as `exchangeStopped`, said under the status dot across re-renders, never replaced by a later down, up or stop (`_followExchange`, `_setStatus`, `_exchangeIsStopped`, `App._applyStatusDot`) over lib/post and `test_stage1_node.mjs`; an old interface's stop changes nothing; the debug page writes it as text. 4 of 4. |
| `exchange_truth.test.mjs` | ported | lib/post's rules the other suites lack, over `test_stage1_node.mjs`: one down per run of failures and one up at its end, also across a 401 and a new session; a failed exchange loses its batch and the queue behind it (unsent), and a down interface refuses a packet at once; a failed exchange's acknowledgements go with the next; disconnect() lets the exchange in flight land and feeds nothing of it on, aborts a registration in flight and keeps none answered anyway, and a check while its last send waits ends the exchange in flight so the next carries the queue; block() during an exchange or a registration (either order) arms nothing, emits no down of its own, loses the queue unsent and refuses later sends; what was queued when a registration failed is reported unsent. The app's: reconnect() and a takeover wait for the last send; a DM whose packet is lost fails at once and is never sent again, and one sent while the exchange is down fails at once (over lib/lxmf's client on a real endpoint on lib/post); a DM queued behind a failed batch fails as ever (D3); group messages and channel posts while down fail at once; the dot, losses, the return and the Distro's never-left sends follow the interface, not a stopped one; a Distro Sync on a real rfed.link through the exchange (`_uploadForDistro`, `_requestKeptWhenLost`, `_onPacketsLost`): never left when the exchange is down or it was queued behind a failed batch, lost when its batch failed, proved by the node's late `[true]`. Dropped, held elsewhere: a failed first registration and a 401 whose re-registration fails recovering (post_interface_backoff), the legacy 401 (post_interface_signed), check() on a hung exchange or a registration (post.test.js, post_interface_signed), the page events and the last send before the goodbye (goodbye_beacon, post_interface_backoff), the last send's first failure (lib/post now reports what is left lost: post.test.js); what is owed to the Distro and when it goes again is distro_sent_sync's. 24 of 24. |
| `exchange_url_at_load.test.mjs` | ported | A saved exchange URL the page's policy blocks is said at load: `PagePolicy` (the read, its §1 failure at 5 s), `loadConfig`, today's connect() up to lib/lxmf's client over stand-ins for `Endpoint`, `PostInterface` and `LxmfClient` (the client built whatever the check finds, nothing waiting on the read, the refusal heard from before the first request), `_checkSavedExchange`, `_watchExchangeRefusal`, `_exchangeIsBlocked` (once, whichever finds it first), a down or up after it leaves "blocked" (lib/post emits at once, so the order is the refusal first), the line under the dot and Settings' focus; three runs of the real page in Chromium. 16 of 16 with Chromium. |
| `exchange_url_policy.test.mjs` | ported | Settings refuses an exchange the policy would block (`App._saveSettings`, `PagePolicy`, `lib/connect_policy.js`), and Chromium's own refusals; the requests checked are the ones `lib/post/post_interface.js` makes (its base URL without a trailing "/", then each `/v1/interfaces/` path). 12 of 12 with Chromium. |
| `goodbye_beacon.test.mjs` | ported | Now a run of lib/post, not a read of its source: the goodbye is a text/plain beacon with the credentials; nothing before registering; without a beacon a keepalive fetch, watched from its send until its answer or failure; pagehide sends it (not into the back/forward cache), hooked once across a re-registration; `disconnect()` sends it after its last exchange, then unhooks. 3 of 3. |
| `group_distro.test.mjs` | ported | As is (10 pass): `lib/group_distro.js`. |
| `group_distro_app.test.mjs` | ported | Groups for Distro holders, the design's rows for the web, over `test_group_net.mjs`: the Distro path, group syncs, held arrivals, siblings, the former-Distro rules, and `distro_group_sync_vectors.json`. A payload refused whole is checked on lib/lxmf's endpoint log on the direct path (the old router's console lines have no counterpart) and on the app's own line on the Distro path. Passes (57) since 35aa554; before it, "§11.2: an accept G that brings a member's key decides that member's accept held here" failed (see "For the switch session", held accepts and leaves). |
| `group_fallback.test.mjs` | ported | `GroupFallbackRegistry` and `GroupDeliveryEvidence`, imported from `lib/group_fallback.js` (5 pass). |
| `group_status.test.mjs` | ported | Member statuses and keys, the module half: key 10 of the Retichat field (`lib/retichat_field.js`), `extractGroupFields` (`lib/message_fields.js`), `boundSenderKey` (the bound public key now), and the app's record of a received accept or leave (lib/lxmf `readMessage` and `validityOf` under the held key, then `lib/retichat_message.js` `receivedRecord` under the carried key): validated, invalid when forged, unknown when the key does not bind; the verdicts; `packedMessage`, `packedHeld` (the signed payload is lib/lxmf's `hashedPayload`). Two old checks went with the old reader: its `unverifiedReason` (the record's `signatureState` says the same) and a message read with no destination (lib/lxmf always reads the whole packing). Passes (18). |
| `group_status_vectors.test.mjs` | ported | The root copy `group_status_vectors.json` is `tools/group_status_vectors.mjs`'s output, and byte for byte LXMF-rust's copy when `../LXMF-rust/tests/` has it (compared, never read; skipped otherwise). Every vector runs through the web code from the root copy: each message's verdict (lib/lxmf `readMessage`, `validityOf` under the held key, `receivedRecord`), each status's fields, a receiver of status_to_frank's elements before and from the switch, what a creator keeps and answers, alice's accept as the shipped sender writes it. Passes (9). |
| `group_statuses.test.mjs` | ported | Member statuses and keys, the web's half, over `test_group_net.mjs`: every accept and leave carries its sender's key (0xA8 before the switch, key 9 after), bound, remembered and checked (verified counts, forged dropped unproved, unverifiable counted before the switch and held from it); the creator's copies and `status`; a received `status` counted only from the creator in a joined group, each element on its own; mixed versions; the wiring. "Dropped before the parse" now counts the messages lib/lxmf read (its `accept` hook). Passes (40) since 35aa554; before it 4 failed (see "For the switch session", held accepts and leaves). Known gap: the Resource test's last assertion holds without the `status` reaching the ninth member (nothing pumps the creator after its accept, and `receive` is always one packet). |
| `group_sync.test.mjs` | ported | `lib/group_sync.js` against `distro_group_sync_vectors.json` (refused whole, key equality, nesting), the web's G packed by lib/lxmf as the vectors' bytes, at_ms a uint 64 and the int 64 variant still read (the switch's decision 2), the web's unwrap of each sealed blob (lib/lxmf `readMessage` and `validityOf`, `receivedRecord`: hash, packed copy, sender key, verdict), the distro path's refusal (`_handleDistroBlobNow`'s `refuseAsPython`), the record's `groupFields` and `groupInfo`, the group id rule of the direct path (`PrivacyFilter.lxmfAccept`, compiled from app.js), field numbers only from integer keys at every level, the privacy filter's first look reading them as the record does (LXMF_BEHAVIOUR.md §9). Dropped inside: the old decoder's `fieldsUnreadable` and msgpackr's refusal of an unknown ext (lib/reticulum keeps it; the decoded map now agrees on every vector). The copy check against `../LXMF-rust/tests` is as it was (passes; not opened). 28 pass. |
| `group_ui_rulings.test.mjs` | ported | What the page shows for a group: acts greyed until the client is built (`RnsClient._lxmf`), refusals said nowhere, the former-Distro text, a redraw when the Distro changes, an early post queued; over `test_group_net.mjs`. Passes (9) since 5962392; before it, "the start finishing is the client being built" failed (see "For the switch session"). |
| `link_establishment_timeout.test.mjs` | drop | lib/rns's establishment watchdog: lib/reticulum's (`behaviour.test.js` §8.1 to §8.3, §8.9; vectors link_establishment). |
| `link_identify_wire.test.mjs` | drop | lib/rns's identify packet: Reticulum-post vectors, identify (§8.6). |
| `link_keepalive.test.mjs` | drop | lib/rns's keepalive and stale link: `behaviour.test.js` §8.7 and vectors keepalive. |
| `link_mdu.test.mjs` | drop | The link MDU and its refusal: lib/reticulum's (`LINK_MDU` 431, vectors link_data). The interface refusing packets over the node's size: `post.test.js`. Its check that a channel post goes as the link's request, which the link sizes, goes to channel_send_status. |
| `link_request_lost.test.mjs` | ported | The app's part (2 pass), on the real PostInterface against `test_stage1_node.mjs` with a real endpoint: a failed exchange that loses an rfed.link attempt's link request fails it at once (closed `lost`, parked), and the exchange's return re-drives rfed.link exactly once (`_followExchange`, `_redriveRfedLink`); `/channel/subscribe` through `_rfedRequest` fails at the 503 that lost its packet, its wait never reached. The 9 others were the library's: Reticulum-post `behaviour.test.js` §8.9 and §9.3 (keepWhenLost is `failOnLost: false`), `post.test.js` §14; the propagation link's is lxmf-tests'. |
| `link_request_resource.test.mjs` | drop | Requests and responses as Resources, split responses, pending requests: `behaviour.test.js` §9 and §10, vectors request_and_response_as_resources and resource_split. Its three app tests went with the old request code: the wait is now the library's (`timeout`: for the response to begin). |
| `link_signing_key.test.mjs` | drop | lib/rns's link request signing key: vectors link_establishment and link_data. |
| `lxmf_dedupe.test.mjs` | ported | The app's part, from app.js: the direct message's timestamp, ticket and hash kept on its record (`_sendPacket`), the hash the one the recipient computes; the propagated copy byte for byte the direct message after a reload and across a Distro import (`_propagateMessage`, `_packDM`, `_signerFor`), a record never sent direct a message of its own; a delivery notification for the copy proves the record (`_onDeliveryNotification`); a group envelope's fallback sends the same message (`_sendGroupEnvelope`, `_deliverGroupEnvelope`). Receiving, over lib/lxmf's clients and a node joined in process: direct then fetched, or fetched then direct, handed on once; two messages of the same words both; the seen hashes kept by app.js's `lxmfStore` in "lxmf_seen" across a reload, the newest 2,000. Packing one message twice the same way and a message with no hash went with lib/rns (lib/lxmf's vectors). 11 of 11. |
| `lxmf_delivery_limit.test.mjs` | drop | lxmf-tests/client.test.js "a message Resource over 1,000,000 bytes is refused at its advertisement"; a request Resource on a link with no handlers: `behaviour.test.js` §10.9. |
| `lxmf_signature.test.mjs` | drop | The three outcomes of a signature check: lib/lxmf `validityOf` (lxmf-tests/vectors.test.js: validated, invalid, source unknown). A channel post's key binding and signature: switch-tests/rfed_channel.test.js. A name taken only from a checked message: display_names_wiring. |
| `lxmf_tickets.test.mjs` | ported | Over lib/lxmf's clients joined in process (`lxmf-tests/helpers.js`): a ticketed message, opportunistic, on a link or as a Resource, gets its proof and nothing else back (no data packet: the web sends no reply, §9); only LXMF's `[expires, 16 bytes]` from a validated message is remembered (not the web's own str, an expired, short or long one, one that is no bytes, a list of one). The app's part: app.js's `lxmfStore` keeps what the client remembers in "outbound_tickets" as `[expires, ticket hex]`, leaves out what has expired when read back, a reloaded client reads it, and connect() gives the client that store. The filter-first rule and the newest-per-source rule are lxmf-tests/client.test.js §7.4 and §8.2. 3 of 3. |
| `message_newlines.test.mjs` | ported | A message's line breaks on every link: `lib/message_text.js`, the bubble, the composers, `sendMessage` to the three send paths, the codecs (lib/lxmf packing into the app's record, lib/reticulum msgpack's UTF-8 rule, `lib/rfed_channel.js`), the receive handlers over lib/lxmf's client (a DM opportunistic and on a link), `_handleGroupMessage` and its relay, `_handleChannelPacket`, `_handleDistroBlob` (a Distro message, a sibling's sent copy), stored byte for byte across a reload and drawn line by line; the stylesheet. A content written as a msgpack str is read as its text, its line breaks kept (§5.4 as of 73bc69d); that check, dropped at the port, is back. Passes (17). |
| `message_newlines_page.test.mjs` | ported | The real page in Chromium: a DM and a group message arriving over the stand-in exchange as opportunistic LXMF packets (built with lib/lxmf `packMessage`, encrypted to the page's identity, lib/reticulum's packet) are stored byte for byte and drawn line by line; stored and typed (Shift+Enter) messages of three lines in a DM, a group and a channel; a long word wraps; previews are one line; a copy keeps the line breaks; on a phone return breaks the line. 3 of 3. |
| `message_order.test.mjs` | ported | Conversation order: `lib/message_order.js` `addInOrder`, MsgStore, GroupMsgStore and ChannelMsgStore, a DM pulled late (lib/lxmf's `message` event through connect()'s handler) stored at its sent time, `_syncOpenChatMessages` and `_holdView` over a fake DOM. Passes (10). |
| `module_graph.test.mjs` | ported | As is (passes, 5 of 5): no cache-busting tags, every relative import resolves, `.htaccess` revalidates modules and forces HTTPS. |
| `msgpack_utf8.test.mjs` | ported | A str that is not UTF-8 reads as '' and the rest of the payload parses right (a cut-short sequence, a lone 0xFF, an overlong C0 AF, a surrogate, a stray continuation byte), as a map key and deep in the fields too; valid UTF-8 of every length and what the client packs round-trip; malformed msgpack is refused (`MsgpackError`), never misread: `lib/reticulum/msgpack.js` (§2.5). msgpackr's checks went with it. 10 of 10. |
| `page_resume.test.mjs` | ported | The page coming back re-drives the persistent links: online, visible and a return from the back/forward cache each resume once, unhooked by disconnect() (`_hookPageLifecycle`); `_onPageResume` arms the re-opens, says the hello again on rfed.link when it is up (`LinkState.ACTIVE`) or re-drives it, links home again while the backup is in use, and turns to the propagation node (`_initPropagation`: what was parked is sent and /get fetched, nothing while the exchange is down, without the node's key or the lock); no channel or distro pull of its own; nothing without the lock or a connection; the exchange's return is the same event (`_followExchange`); nothing scheduled. lib/lxmf opens its own link to the node, so the propagation link's re-drive went. 12 of 12. |
| `pending_group_page.test.mjs` | ported | The real page in Chromium on a stand-in exchange: opening a pending group's chat asks nothing of, and sends nothing to, its members; a joined group's chat still asks for its member; the accept asks for the pending group's members; a decline sends the leave to every listed member but the one who left, and closes the group. The page's packets are read for the members' hashes; identities and addresses from lib/reticulum and `lib/hashes.js`. 2 of 2. |
| `photo_metadata.test.mjs` | ported | As is (passes, 25 of 25): `lib/photo_metadata.js` `withoutLocation`. |
| `photo_metadata_decode.test.mjs` | ported | As is (passes in Chromium). |
| `post_interface_answer_rule.test.mjs` | ported | §1 for every request to the PHP node, on lib/reticulum's `VirtualClock` (time moved only once the interface waits on the node or a timer and the node answers nothing at the moment: their WebCrypto runs for real, so under npm test's load a registration still being answered let its watch fire first): an answer at exactly 5 s says nothing; none at 5 s is said once at 5.001 s and the late answer with its time; a failure or abort before 5 s says nothing, after it nothing more; a stop ends a goodbye's watch. 17 of 17. |
| `post_interface_backoff.test.mjs` | ported | The backoff against lib/post (`BACKOFF_FIRST_SECONDS` 2, `BACKOFF_CAP_SECONDS` 300): 2 s doubling to 5 min, one run for the challenge and the registration, an exchange's unlisted 4xx a failure, reset by a registration or an exchange, online, visible and pageshow at once without moving it, a 401 at once, stops waiting for nothing. 9 of 9. |
| `post_interface_signed.test.mjs` | ported | Stage 1 against lib/post: the challenge by public key, the registration signed over §4.2's bytes, the token decrypted, nothing secret logged; 409 stale_challenge's one more round (and when it is given back); Superseded (what it held lost, then a send refused at once, `no-interface`); each terminal code a stop with the node's message, once, down first; the legacy registration only after a challenge 404; 401s; tokens that do not decrypt; §6's late answers and the keepalive goodbye, and the source's marked §1 lines; hex cut from a non-JSON excerpt; no storage written (what a build before 2026-10-14 kept is taken away by app.js's connect(), tab_lock); the beacon. The constructor's guards replace the old third-argument test; the hash-only page tests ("out of date", the captive portal before a 404) went with the old constructor. 23 of 23. |
| `privacy_filter.test.mjs` | ported | Which received messages the web keeps and what a dropped one costs, on every path (opportunistic, link packet, link Resource, /get from a node in process), over lib/lxmf's client given `PrivacyFilter.lxmfFilter` and `lxmfAccept`: the group trust rule and model, held accepts and leaves, a decline sent and received, the migration, the Distro identity hint, the direct path's custom fields; the Retichat-field vectors from the root copy (byte for byte LXMF-rust's when there). Gone with the old code: counting msgpackr's decodes, the old link's prove-everything default, the old /get pre-parse, a decline with no client. Passes (53) since 35aa554; before it 4 failed (see "For the switch session": held accepts and leaves, the first look). Since §5.4 (73bc69d) reads every payload stock LXMF takes, the stranger's unparseable group message is a payload refused whole (§2: a map in element 0 that repeats a key): the look still reads its fields, and §7.4 step 1 proves it only for a source the filter keeps, as it did a payload that was no message; the test also checks the filter's two answers. |
| `proof_dispatch.test.mjs` | drop | lib/rns's routing of proofs: lib/reticulum's (vectors single_packet_proof, link_data, resource_small; `behaviour.test.js` §8.7). |
| `propagated_purge.test.mjs` | drop | /get purges everything it was given: lxmf-tests/client.test.js ("/get: the list, one message at a time, held ones skipped, everything purged at the end"). |
| `propagated_push.test.mjs` | ported | The app's part over lib/lxmf's clients and a propagation node joined in process (`lxmf-tests/helpers.js`): app.js's `_onRfedLinkPush` sends a `/lxmf/delivery` push by its address (the device's to lib/lxmf `answerPush`, the Distro's to `_handleDistroBlob`, neither: not kept), answers `[true]` once the message is held, and it is handed on once beside /get, which purges it without downloading it, also after a reload (app.js's `lxmfStore`, "propagated_held"), also when the push lands during that download or between the listing and it; a message /get took first is answered true and not handed on again; the privacy filter meets a push as it meets /get; an unreadable push is refused and left to /get; data not in the standard's form is answered invalid; a path no push has is not served on a real rfed.link (`_servePushes`): the node's request gets no answer (SWITCH_ANSWERS.md, decision 1; it was answered invalid); nothing binds rfed.link; a payload refused whole (a repeated key: lib/lxmf) or a bad Group id (app.js `lxmfAccept`, its Group entries read with `groupEntriesOf`) is said once, taken, purged unread. 12 of 12. |
| `propagation_link_lifecycle.test.mjs` | drop | The app's own propagation link is gone: lib/lxmf opens its link to the node when something needs it (LXMF_BEHAVIOUR.md §6.3, §7.5; lxmf-tests/client.test.js uploads and /get). The app's events for it (`_initPropagation`) are page_resume's and send_queue's. |
| `propagation_stamp_cost.test.mjs` | drop | The stamp cost from the node's announce: lib/lxmf `readPropagationAppData`, `stampCostFor` (lxmf-tests vectors propagation_announce_data; client.test.js uploads). `_propagationStampTarget` is gone. |
| `propagation_upload_mdu.test.mjs` | drop | One packet within the MDU, else a Resource: lib/lxmf's uploads (lxmf-tests/client.test.js "uploads: …"). The Distro Sync hand-off (`_uploadOwed`, `_uploadForDistro`) is distro_sync's and distro_sent_sync's. |
| `ratchet_vectors.test.mjs` | drop | lib/rns's ratchets against RNS 1.5.2: lib/reticulum's vectors (announces_with_ratchets, encrypt_to_ratchet), `behaviour.test.js` §4.3, and the stock ratchet file in switch-tests/ratchet_store.test.js. |
| `ratchets.test.mjs` | drop | lib/rns's ratchets (its app side is ratchets_app): the same coverage as ratchet_vectors, and lxmf-tests' vectors for LXMF's paths. The web has no paper messages. |
| `ratchets_app.test.mjs` | ported | Ratchets in the page, over real announces on endpoints joined in process: PeerRatchets keeps a contact's announced ratchet (through the real `_onDeliveryAnnounce`), not a stranger's, which the endpoint still uses while the page runs; written only on a change; a rotated one replaces it; after a reload a kept one reaches the endpoint with its key (`_rememberLxmfKey`), and one 30 days old is dropped at load; a row made after the announce keeps it (`rowAdded`, through ContactStore's `keep` and `allowHeldGroupMembers`); the top-level PeerRatchets block. OwnRatchets through `lxmfStore` and lib/lxmf's client: RNS's file byte for byte, read back, a bad value refused, said and left in place even after an announce. IdMgr forgetting or replacing removes both. The Distro announce has no ratchet, and a page's endpoint reads it as one without. A destination encrypted to keeps its ratchet across loads only through its row (SWITCH_ANSWERS.md, decision 4). The propagated encrypt and decrypt, and the tests of app.js over a lib older than ratchets, went with lib/rns (lib/lxmf's now). 9 of 9. |
| `reactions.test.mjs` | ported | Reactions: field 0x40 (`lib/message_fields.js`) and keys 11 and 12 of the Retichat field against `reactions_vectors.json`, `lib/reactions.js`, every receive path (lib/lxmf's client into `_takeLxmfMessage`; Groups direct, relayed and via the Distro; the Distro path's fanout and the Distro Sync of a send), the sends (`sendReaction`, group reactions, `_sendDistroSentCopy`), the react op, the pins on today's code. Passes (23) since 35aa554; before it the ticketed direct reaction failed (see "For the switch session"). A title still says the web writes at_ms as an int 64; it writes uint 64 now, as the vectors do. |
| `received_time.test.mjs` | ported | A received message carries its sender's time on every path (lib/lxmf's event through `messageHandler`, `_handleGroupMessage`, `_handleChannelPacket` with a `channelLxmPack` post stamped two days ago, `_handleDistroBlob` fanout and sent copy), and the chat list's order and time follow (`sentTimeMs`, `lastMessageTime`, `_buildSidebarContent`). Passes (7). |
| `sent_tickets.test.mjs` | new (group C) | Which messages the web sends carry its delivery-notification ticket (0x0C), through the app's real methods over `test_group_net.mjs`'s clients, each read back from the bytes handed to lib/lxmf or owed to the Distro: a direct message carries it on its three paths (`_sendPacket`, `_propagateMessage`, the packing `_sentHashFor` names, all through `_packDM`, the one place app.js writes 0x0C); a reaction (`sendReaction`) carries 0x40 alone, and none of the other field-only messages carries one: its Distro sent copy, a direct message's sent copy, the Group envelopes (invite, accept, the creator's status, a post, `sendGroupReaction`'s reaction, a leave), the identity transfer (`App._sendDistroViaLxmf`). The Channel and Group syncs carry RFed SPEC §17.12 and §17.14's empty 0x0C, no ticket (see "For the switch session"). Passes (5). |
| `registration_vectors.test.mjs` | drop | The signed registration and the token against the vectors: Reticulum-post `js/test/post.test.js` runs the same file (`php/tests/vectors/registration_vectors.json`) against `lib/post/registration.js`. |
| `repeated_keys.test.mjs` | ported | The walk that refuses a payload whole, `lib/msgpack_keys.js` (integers past 2^53, -0, float 32, timestamps, container keys, depth, cut-short bytes, deep nesting, the refusal's one line), and the channel path (`lib/rfed_channel.js` `channelLxmUnpack`, async, over posts signed and sealed with lib/reticulum) (12 pass). |
| `request_response_rule.test.mjs` | drop | §1 on a request's response: `behaviour.test.js` ("the response watch logs a response not begun 5 s after delivery, once; exactly 5 s is within"). A request without the watch is `watch: false`, which the channel publish and Distro Sync pass (channel_send_status). |
| `request_wire_format.test.mjs` | drop | lib/rns's request packing: vectors request_response. That /distro/pull and /forget send nil is `lib/rfed.js`'s forms (rfed.test.mjs). |
| `resource.test.mjs` | drop | lib/rns's Resources: `behaviour.test.js` §10 and vectors resource_small, resource_hashmap_update, resource_cancels, resource_compressed. |
| `resource_split.test.mjs` | drop | `behaviour.test.js` "a split Resource is put together in order and taken as one" and vectors resource_split. |
| `retichat_field.test.mjs` | ported | The 0xD1 field against retichat_field_vectors.json, now the root copy, checked byte for byte against `../LXMF-rust/tests/` when that tree holds it: `lib/retichat_field.js` reading and writing both forms, and the app's two readers, a received message's record (from the payload's bytes: `groupFieldsOfPayload`, `extractGroupFields`) and the filter's (`groupInfoOf`); msgpack from lib/reticulum. The old reader's own constants (`LXMF.FIELD_RETICHAT`, `GROUP_FIELDS`) went with it. 13 of 13. |
| `rfed.test.mjs` | ported | `lib/rfed.js` (23 pass): announces by version, the requests and answers in the standard's forms, the hello, pages, pushes, posts and their stamp (its worth recomputed with node:crypto's HKDF), the addresses (worked out from the standard's definition and checked against lib/reticulum's), the Distro's announce laid out and signed (and byte for byte lib/reticulum's own `buildAnnounce`, with and without a ratchet), the registration signature, Distro Sync's mark and stamp, no state and no network. |
| `rfed_backup.test.mjs` | ported | As is (13 pass): `lib/rfed_backup.js`; the load test's title no longer names lib/rns. |
| `rfed_backup_app.test.mjs` | ported | The backup node in the app over scripted RFed nodes whose links act as lib/reticulum's: `/backup` at the first hello (only a version-3 node that takes backups and is not home; `no_backup` gives it up), in step one run at a time, over (an active hello with `since`), back (a silent hello, the pull, then home's run), giving a node up (hello, pull, `/forget`), `/forget` everywhere when the identity goes, Settings, the start up to the endpoint (25 pass). |
| `rfed_delivery_proof.test.mjs` | ported | `app.js` adds no destination of its own (lib/lxmf's client adds lxmf.delivery), gives the endpoint only rfed.link's keys (`_knowRfedNodes`) and looks up only rfed.link (`_rfedDestOf`, home's and a backup's, a wrong or missing key refused), announces only through the client (`_announce`), hears only rfed.link of RFed's names (`_onAnnounce`), proves no packet (3 pass). |
| `rfed_link_only.test.mjs` | ported | Every request to RFed goes on the one rfed.link, after the node's announce (another node's leaves it waiting) and an accepted hello, the identify first (`_rfedRequest`, `_rfedLinkFor`, `_ensureRfedLink`, `_sayHello`), over a real link of `test_link_pair.mjs` (2 pass). |
| `rfed_link_push_contract.test.mjs` | ported | The node's pushes over a real link (`test_link_pair.mjs`, `_servePushes`, `_onRfedLinkPush(link, path, data)`): `/channel/delivery` and `/lxmf/delivery` by address (the Distro's, lib/lxmf `answerPush` for the device's own) answered with what was kept, a push over the MDU as a Resource, `[false, "invalid"]` for data not in the standard's form, no answer on any path that is no push (the node's request times out: the switch's decision 1), no_identity and no_hello closing the link by this end, the close handler, identify then hello (9 pass). |
| `rfed_link_recovery.test.mjs` | ported | All 34 tests over a real lib/reticulum link to the node's rfed.link (`test_link_pair.mjs`, each link request held at the node until the test establishes it; a close by the node or by virtual time): rfed.link held, re-opened once, never looping, the hello first, an exchange outage, registrations across reconnects, the daily hello, the page coming back, the re-open line naming the close, the link's round trip reported to the endpoint once it is up (34 pass). `disconnect()` now closes an attempt still coming up, so "fails on its own timeout" became "disconnect() closed it". Dropped inside: the old library's default request limit on other links (those are lib/lxmf's). |
| `send_queue.test.mjs` | ported | A DM or a group message sent while the page initializes is stored queued, not lost, survives a reload, goes once at the first registration of this connection's interface (`sendMessage`, `_dispatchQueued`, `_onExchangeRegistered`, `sendGroupMessage`; `_followExchange` hears only the current interface), stays queued without a key, and is refused when storage cannot keep it. A propagated copy the node cannot take yet (lib/lxmf's send failing before its upload, over a stand-in client) is parked and sent once on `_initPropagation`'s events (`_flushPropagation`, `_propagateMessage`): the flush never touches a record in its direct window, two flushes upload each once, a flush the node cannot take ends with all still parked; the 30 s ceiling never fails a parked copy; a direct failure sends the copy at once and shows no failure; a send that throws is failed; a propagation proof never downgrades a direct one; a direct proof cancels a copy lib/lxmf is still making ready (`_propagationCopies`, lib/lxmf `cancel`, the real `_dispatchMessage`); disconnect() resets initialization and the hooks, closes the endpoint's links and settles after the interface's last send; the queued hourglass. The tests of the propagation link's own methods went: lib/lxmf opens that link. 20 of 21: a direct proof that lands in the app's own last wait before the hand-over (`_rememberLxmfKey`) leaves the upload going (see "For the switch session"). |
| `status_marks_page.test.mjs` | ported | As is (passes in Chromium). |
| `tab_lock.test.mjs` | ported | One active tab per identity (`lib/tab_lock.js`, `ActiveTab`); "no tab registers with the exchange before it holds the lock" runs today's connect() up to lib/lxmf's client, over stand-ins for `Endpoint`, `PostInterface` and `LxmfClient`: with the lock it gets as far as the endpoint and its interface, without it nothing is made, taken over while the config loads it stops quietly; connect() takes away the session a build before 2026-10-14 kept (`rns_exchange_creds_<hash16>`), and nothing else. 17 of 17. |
| `virtual_time.test.mjs` | drop | The test of `test_virtual_time.mjs`, dropped with it. |
| `distro_group_sync_vectors.json` | kept | group_sync and group_distro_app. |
| `distro_sync_vectors.json` | kept | distro_sync. |
| `reactions_vectors.json` | kept | reactions. |
| `ratchet_vectors.json` | dropped | Its one user, ratchet_vectors.test.mjs, is dropped. |
| `registration_vectors.json` | dropped | Its one user, registration_vectors.test.mjs, is dropped; Reticulum-post keeps the original. |

## `.htaccess` and `package.json`

- `.htaccess`: the Content-Security-Policy's script hash is the new import
  map's, `sha256-Q1V/U1pbqB3yAXDMWmJF+96Zg+ED2gANG75QBsnH7nk=` (checked against
  index.html); the comment no longer explains msgpackr's no-eval build, and
  says the map holds only `buffer`, from esm.sh. Nothing else in the policy
  changed: script-src and connect-src still name esm.sh, which `buffer` comes
  from, and nothing of the old map was named there. deploy.sh's boot gate
  (`./deploy.sh boot-check .`, which answers config.json itself, so no real
  exchange is asked) booted the page in headless Chromium under it: rendered
  at 0.4 s, no page error, no failed import, no policy violation.
  `content_security_policy.test.mjs` now passes 4 of 6; the 2 left are its
  msgpackr tests, which need the port.
- `package.json`: the four devDependencies (`@noble/curves`, `@noble/hashes`,
  `aes-js`, `msgpackr`) are gone, since no test kept needs them; the scripts
  are as they were; the comment says the suite needs no packages.

## The tests that import none of the old code, run today

The 14 that `grep -L` finds (no `lib/rns`, `lib/shims`, `msgpackr`, `@noble`,
`aes-js`), run one file at a time: 11 pass (photo_metadata_decode and
status_marks_page with `RETICHAT_BOOT_TESTS=1`, in Chromium). Three fail:

- `group_ui_rulings.test.mjs`: fails at load; `test_group_net.mjs` imports
  `lib/rns/identity.js`, which needs `@noble/curves` (no package installed
  here). Group C.
- `tab_lock.test.mjs`: 1 of 16, "no tab registers with the exchange before it
  holds the lock": `ReferenceError: Endpoint is not defined`, connect() run in
  a sandbox that lacks the new names. Group A.
- `virtual_time.test.mjs`: fails at load; `test_link_pair.mjs` imports
  `@noble/curves`. Dropped with `test_virtual_time.mjs`.

Four of the 11 (contact_rename_return, day_markers, distro_outbox,
group_distro) reach lib/rns through `test_app_source.mjs`, whose
`lib/rns/cryptography.js` loads without packages; so do rfed_backup and
attachments_store, which pass (or nearly) for the same reason. All of them
fail when lib/rns is deleted unless that import goes first (group C).

After the deletions the 13 left give the same results, and `npm test` over
the 74 files gives 327 tests: 247 pass, 64 fail (most of them files that
cannot load the old code), 16 skipped (the Chromium tests).

## Groups

Three groups, each owning its test files and the helpers they use, so no two
ever change the same file. Line counts are the old files', a rough measure of
the work; files marked "as is" above are nearly free.

**Shared rules.**
- `test_app_source.mjs` is group C's. Its generic cutters (`app`,
  `methodBody`, `objectLiteral`, `compile`, `methodName`, `install`, `build`,
  `fn`, `constValue`, `memoryStorage`, `withoutBackup`) stay exactly as they
  are: groups A and B use only those. C reworks the rest (`messageHandler`,
  `installPropagated`, `propagatedHeld`, `installGroupSelf`, the `GROUP_*`
  lists, `groupStatusEnv`, `groupSelfEnv`, `groupSyncEnv`) and drops its
  lib/rns import; A and B never use those parts (to run `_takeLxmfMessage`,
  `install` it). A group that needs anything more writes it in its own test
  file or in a new helper of its own.
- `test_link_pair.mjs` is group B's. A and C do not use it: for LXMF between
  clients they import `lxmf-tests/helpers.js` (`Medium`, `addClient`,
  `introduce`, `addNode`), which no group changes.
- `.htaccess` is group A's (its CSP test). No group changes `app.js`,
  `lib/`, `lxmf-tests/`, the other files of `switch-tests/` or
  `package.json`. In this file each group edits only its own rows and its
  own part of "For the switch session", with small edits, never a rewrite.

**Group A: the connection, the exchange, the page, attachments and what
lib/lxmf keeps** (35 test files, about 15,800 old lines with its helpers,
about 3,900 of them nearly free; owns `test_stage1_node.mjs`,
`test_photos.mjs`). *Part 2: all 35 ported, none dropped, both helpers
ported; tests the old ones held only for lib/rns are dropped inside them,
each row saying what holds them now; the failures left are written under
"For the switch session". Part 3, after SWITCH_ANSWERS.md: the sandboxes
hold the new members, the expectations follow decisions 1, 3 and 4, and
one failure is left (send_queue), written under "For the switch session".*
content_security_policy, deploy_gates, module_graph, tab_lock,
exchange_stopped, exchange_truth, exchange_url_at_load, exchange_url_policy,
goodbye_beacon, post_interface_answer_rule, post_interface_backoff,
post_interface_signed, page_resume, send_queue, status_marks_page,
photo_metadata, photo_metadata_decode, msgpack_utf8, message_newlines_page,
pending_group_page, channel_send_status_page, distro_channels_page,
attachments_fields, attachments_send, attachments_store, attachments_view,
day_markers, contact_rename_return, display_names, retichat_field,
announce_app_data, lxmf_tickets, lxmf_dedupe, propagated_push, ratchets_app.
- `app.js`: RnsClient's connect() and disconnect(), the exchange
  (`_followExchange`, `_setStatus`, `_exchangeIsDown`, `_exchangeIsStopped`,
  `_checkSavedExchange`, `_watchExchangeRefusal`, `_exchangeIsBlocked`,
  `_onPacketsLost`), the page lifecycle (`_hookPageLifecycle`,
  `_onPageResume`, `_initPropagation`, `_flushPropagation`,
  `_fetchPropagatedMessages`), the DM send path (`sendMessage`,
  `_dispatchMessage`, `_dispatchQueued`, `_sendPacket`, `_propagateMessage`,
  `_armSendCeiling`, attachments), the `/lxmf/delivery` branch of
  `_onRfedLinkPush`, `lxmfStore`, `IdMgr`, `OwnNames`, `OwnRatchets`,
  `PeerRatchets`, `PagePolicy`, `ActiveTab`, `loadConfig`,
  `_publishDistroAnnounce`; App's status dot, Settings, bubbles, attachments,
  composer, contact sheet and day markers. Also `.htaccess`, `index.html`,
  `style.css`, `deploy.sh`, `verify-deploy.sh` and the debug pages (read).
- Libraries: lib/post (`PostInterface`, `registration.js`); lib/reticulum
  (`Endpoint`, `Identity`, `VirtualClock`, msgpack); lib/lxmf (the client's
  `send`, `answerPush`, `fetch`, packing, the announce data); `lib/`
  `connect_policy`, `tab_lock`, `photo_metadata`, `attachment_limits`,
  `attachment_store`, `object_urls`, `send_progress`, `message_text`,
  `day_markers`, `display_name`, `name_ledger`, `retichat_field`,
  `retichat_message`, `ratchet_store`, `hashes`, `rfed_channel` (for the page
  tests' posts).

**Group B: RFed, Channels and Distros** (25 test files, about 14,700 old
lines with its helper, about 1,900 of them nearly free; owns
`test_link_pair.mjs`).
channel_info, channel_list_order, channel_load_more, channel_name,
channel_publish, channel_send_status, distro_channels, distro_first,
distro_outbox, distro_pull_errors, distro_sent_sync, distro_sync,
distro_upload, group_distro, group_fallback, group_sync, link_request_lost,
repeated_keys, rfed, rfed_backup, rfed_backup_app, rfed_delivery_proof,
rfed_link_only, rfed_link_push_contract, rfed_link_recovery.
- `app.js`: the RFed link and its run (`_ensureRfedLink`, `_rfedRequest`,
  `_rfedLinkFor`, `_redriveRfedLink`, the hello, `_runAfterHello`,
  `_rfedHelloAgain`, `_onRfedLinkPush`, `_rfedRefusalClosesLink`,
  `_askRfedAnnounce`, the backup); Channels (`sendChannelMessage`,
  `_setChannelPostStatus`, `_handleChannelPacket`, `_rfedPostCost`,
  `pullChannel`, `_pullListedChannel`, ChannelStore, ChannelMsgStore, App's
  channel views, `_buildSidebarContent`); the Distro (`_pullDistroMessages`,
  `_handleDistroBlob`, `_handleDistroChannelSync`, Distro Sync's
  `_uploadOwed`, `_buildDistroSync`, `_uploadForDistro`,
  `_sealForDistroSync`, `_computePropagationStamp`, DistroSeen,
  DistroManager, the outbox).
- Libraries: lib/reticulum (`Endpoint`, `Link`, requests, `remember`,
  `VirtualClock`); lib/lxmf (stamps, `readMessage`); `lib/` `rfed`,
  `rfed_backup`, `rfed_channel`, `channel_name`, `channel_publish`,
  `channel_sync`, `distro`, `distro_outbox`, `distro_sync`, `distro_upload`,
  `group_sync`, `group_fallback`, `group_distro`, `msgpack_keys`,
  `msgpack_raw`, `name_ledger`.

**Group C: messages and Groups** (14 test files, about 12,300 old lines
with its helpers, all of it work; owns `test_app_source.mjs`,
`test_group_net.mjs`). It changes
`test_app_source.mjs` first, so that its lib/rns import is gone before
lib/rns is.
attachments_receive, contacts_explicit, control_messages_no_chat,
display_names_wiring, group_distro_app, group_status, group_status_vectors,
group_statuses, group_ui_rulings, message_newlines, message_order,
privacy_filter, reactions, received_time.
- `app.js`: receiving (`_recordOf`, `_takeLxmfMessage`, `_keepAttachments`,
  `_onDeliveryNotification`), PrivacyFilter (`lxmfFilter`, `lxmfAccept`),
  ContactStore, MsgStore, GroupStore, GroupMsgStore, the group handler and
  every group method (`_handleGroupMessage`, the `GROUP_*` lists, the group
  sends, `_fanoutGroupEnvelope`, `_sendGroupEnvelope`,
  `_deliverGroupEnvelope`, `_markGroupPeerReady`, `_acceptGroupInvite`,
  `_handleDistroGroupMessage`, the group sync), `sendReaction`, names; App's
  chat list, group views and composers.
- Libraries: lib/lxmf (the client on `lxmf-tests/helpers.js`,
  `packMessage`, `readMessage`, `validityOf`, `Field`, `reactionField`);
  lib/reticulum (`Identity`, msgpack); `lib/` `retichat_message`,
  `retichat_field`, `group_status`, `group_sync`, `group_distro`,
  `group_fallback`, `reactions`, `display_name`, `name_ledger`,
  `message_order`, `day_markers`, `message_text`, `rfed_channel`, `hashes`.

## For the switch session

- *Done by group A (part 2): deploy.sh's ratchet guard looks for
  `OwnRatchets.store(ownDest).save(` (lxmfStore's "lxmf.ratchets" case) or
  the router's line from before the switch; the node_modules check is gone;
  the debug pages carry index.html's map and debug-standalone.html runs on
  lib/reticulum, lib/post and lib/lxmf; verify-deploy.sh probes
  `lib/reticulum/link.js`. display_names and retichat_field read the root
  copies of their vectors, compared byte for byte with `../LXMF-rust/tests/`
  when it is there; deploy.sh's LXMF-rust check is as it was. Group A's
  tests take our message helpers from `lib/message_fields.js` (S1). The
  three notes below are kept as they were.*
- **deploy.sh's ratchet guard no longer finds ratchets.** It looks for
  `ratchets: OwnRatchets.store(` in `app.js` (`ratchets_on`), a line the
  switch removed: ratchets now reach lib/lxmf through `lxmfStore`. So HEAD
  reads as "no ratchets" and the guard can never refuse a ref without them.
  `deploy_gates.test.mjs` pins the line and fails ("the line deploy.sh's
  ratchet guard looks for is the one app.js turns ratchets on with"). deploy.sh
  needs a line of today's `app.js` (for example
  `OwnRatchets.store(ownDest).load()` in `lxmfStore`), and the test's
  `RATCHETS_ON` fixture with it.
- **deploy.sh refuses a suite without node_modules.** Its suite step dies
  "node_modules missing — run 'npm install' first". With no devDependencies
  left, `npm install` makes none, so that check has to go (the suite needs no
  packages now).
- **The debug pages still map the old modules.** `debug.html` and
  `debug-standalone.html` carry the old import map (the crypto, net and ws
  shims, `@noble/*`, `msgpackr`, `aes-js`). content_security_policy's check
  that they map every module as `index.html` does fails until they are
  brought to the new map (or dropped); this work may not edit them.
- **Vectors read from LXMF-rust.** display_names, retichat_field and
  privacy_filter read their vectors straight from `../LXMF-rust/tests/`;
  distro_sync and group_sync check their copies against the originals there;
  group_status_vectors reads `../LXMF-rust/tests/` and
  `tools/group_status_vectors.mjs`; deploy.sh refuses while
  `../LXMF-rust/tests/` has uncommitted changes. The read rules forbid
  opening LXMF-rust, and `tools/` is not on the read list. Decide whether
  those vectors are copied into this repository (as distro_sync_vectors.json
  and distro_group_sync_vectors.json were) or the ports keep reading them
  unopened.
- **tools/.** `tools/ratchet_vectors.py` made ratchet_vectors.json, now
  dropped, and has no other user; `tools/group_status_vectors.mjs` is
  imported by group_status_vectors. Whether either still imports lib/rns could
  not be checked under the read rules.
- **What covers the dropped tests is not in `npm test`.** `npm test` runs
  only the root `*.test.mjs`. `lxmf-tests/*.test.js` and
  `switch-tests/*.test.js` (part of what covers the dropped tests) are in
  neither `npm test` nor deploy.sh's suite step, and lib/reticulum's and
  lib/post's own tests run only in Reticulum-post. Consider adding the two
  folders to the scripts.
- **Tests of lib/post and lib/reticulum here.** The ports of the
  post_interface tests, goodbye_beacon, exchange_truth's interface rules and
  msgpack_utf8 test lib/post and lib/reticulum where their own suites do not.
  Whatever those copies do differently is a finding for Reticulum-post (to
  write here), never a change to the library.
- **S1.** attachments_fields, attachments_send and the Distro and group ports
  test the stand-ins in `lib/retichat_message.js`; when lxmf-description lands
  they follow the helpers to their new file.
- **(group B) A request on rfed.link on a path that is no push gets no answer.** `rfed_link_push_contract.test.mjs`, "today's pushes (/delivery, /notify) and any path no push has are answered [false, "invalid"]" (and `distro_channels.test.mjs`, "a /channel/delivery push is answered by what became of it: … [false, "invalid"] for data not the standard's", for `/delivery`): expected `[false, "invalid"]` for `/delivery`, `/notify`, `/lxmf/deliver` and `/channel/publish` sent by the node on the device's link; got no answer at all (the node's request waits for its timeout). `_servePushes` hands lib/reticulum handlers for the two push paths only, and a link answers no path without a handler, so `_onRfedLinkPush` (whose comment still says such a path is answered invalid) and `lib/rfed.js` `answerPush` never see it. The node reads both as not delivered (RFed.md §3.4); either the app serves the other paths with `Rfed.PUSH_INVALID` (a link handler cannot catch every path) or the comment and the test change. *Decided (SWITCH_ANSWERS.md, decision 1): no answer is right; rfed_link_push_contract now expects the node's request to time out (passes).*
- **(group C) The group acts are offered before lib/lxmf's client has started.** `group_ui_rulings.test.mjs`, "the start finishing is the client being built, not the exchange answering": expected nothing awaited in connect() after the client is set (`_groupActionsReady()` is `RnsClient._lxmf != null`, so once it is set the page may offer Accept, Decline, Leave and Create); got `this._lxmf = lxmf;` followed by `await lxmf.start()` and `await lxmf.setPropagationNode(...)`. A render in that window offers the acts while the client has no lxmf.delivery destination (`addressHex` null) and no `message` listener. Setting `this._lxmf` after those awaits (or `_groupActionsReady` asking for the started client) keeps the old rule. The rest of that test (the `_wire()` listener, the accept with the exchange down) passes. Fixed in the working tree since (5962392 sets `this._lxmf` after the awaits): the test passes.
- **Group A: an earlier build's stored session is no longer removed.**
  *Fixed (SWITCH_ANSWERS.md): connect() removes every
  `rns_exchange_creds_*` key; tab_lock checks it.* post_interface_signed expected "an entry an earlier build wrote goes at
  connect()": builds before 2026-10-14 wrote the session, its decrypted
  token in plain text, to localStorage as `rns_exchange_creds_<hash16>`,
  and lib/rns's interface removed it at connect(). lib/post never touches
  storage and app.js does not remove it, so a browser that last ran such a
  build keeps it. The token is long dead (the node's stale sweep), so the
  ported test asserts only that nothing is written; whether app.js should
  still remove the old key is the switch session's call.
- **Group A: `!this._iface === iface` in `_exchangeIsStopped` and
  `_exchangeIsBlocked`.** *Fixed (SWITCH_ANSWERS.md): both test
  `this._iface !== iface`; exchange_url_at_load passes, 16 of 16.* It reads `(!this._iface) === iface`, always false,
  so neither method's "only while `iface` is this connection's" guard holds.
  `_exchangeIsStopped` is reached only through `_followExchange`, which
  checks first; `_exchangeIsBlocked` is also reached from
  `_checkSavedExchange`, whose policy read can answer after a disconnect,
  and from `_watchExchangeRefusal`'s listener. exchange_url_at_load shows
  it: a policy read that answers after the connection was replaced, and a
  refusal heard for a connection that has ended, each block the interface,
  set "blocked" and keep the reason on today's connection (expected:
  nothing). Two of its tests fail on it. The intended test reads
  `this._iface !== iface`.
- **Group A: a message whose fields are not msgpack is now refused whole.**
  *Decided (SWITCH_ANSWERS.md, decision 3): refused whole; attachments_fields
  checks it.* attachments_fields pinned "a fields map msgpack cannot decode at all costs
  the fields, never the message" (Android dcc3e46, 702e5fb), over an ext
  type msgpackr had no reader for. lib/reticulum reads that ext as a value,
  so that message now keeps its text and its fields (the ported test pins
  it). But fields that are not msgpack at all (a 0xc1, cut short) make
  lib/lxmf's `readMessage` refuse the payload whole (`PayloadRefused`), so
  the text is lost too, where the old reader kept it with no fields.
  LXMF_BEHAVIOUR.md §5.4 says such a payload is no message (stock LXMF
  drops it as well); whether the web should keep the phones' rule here is
  the switch session's call.
- **Group A: `PeerRatchets.encryptedTo` is never called.** *Decided
  (SWITCH_ANSWERS.md, decision 4): a ratchet is kept across loads for a
  peer with a row only, and `encryptedTo` is gone; ratchets_app checks
  that already.* ratchets_app
  expected "a destination this page encrypted to with its ratchet" to keep
  that ratchet across loads, as app.js's PeerRatchets comment still says.
  lib/rns called it on each encrypt; lib/lxmf encrypts on its own and nothing
  calls it now, so only ContactStore rows (made before the announce or
  after it, `remembered` and `rowAdded`) keep a ratchet. Nearly every
  destination the page sends to has a row, so the gap is small; the ported
  test does not assert the encrypt rule. Either app.js drops the rule (and
  the comment and the function), or it needs a hook from lib/lxmf's sends.
- **Group A: a message whose Group id is a bin is kept as a direct
  message.** *Fixed in the working tree while group A worked: `lxmfAccept`
  now reads the Group entries with `groupEntriesOf`, and propagated_push
  passes, 11 of 11.* propagated_push expected a pushed message whose 0xA0 is a bin
  of 32 bytes to be refused (said once, handed on nowhere, answered as
  taken), as LXMF_BEHAVIOUR.md §7.4 step 2 says ("a message whose Group id
  is not a str of 32 hex characters is always refused", RFed SPEC §17.14),
  and as the old client did. `PrivacyFilter.lxmfAccept` refuses only a
  Group id that `extractGroupFields` read, and that reads only a str
  (lib/message_fields.js, "bin is not a str"), so a bin, or an int, Group
  id makes no Group message at all, and the message is handed on as a
  plain one and shown. The same holds for every receive path that
  `lxmfAccept` guards.
- **Group A: a direct proof no longer stops a propagated upload getting
  ready.** *Fixed for the waits after the hand-over (SWITCH_ANSWERS.md):
  the copy is kept in `_propagationCopies` while lib/lxmf makes it ready,
  and the direct proof cancels it (send_queue, "a direct proof that lands
  while lib/lxmf makes the copy ready cancels it before it goes", passes).
  Still open, the app's own last wait: `_propagateMessage` checks the
  record, then awaits `_rememberLxmfKey` (lib/reticulum's `remember`), then
  hands the copy over and keeps it. A proof that lands in that await finds
  no copy to cancel, and nothing checks the record after it, so the copy is
  uploaded. send_queue's "a direct proof that lands while the copy is made
  stops the upload" fails: expected no upload, got one. The recipient keeps
  one message (the same hash); the cost is a stamp and an upload. A check
  of the record after that await closes it.* (Until the switch the record
  was checked again once the propagation link was up; at first after it,
  a proof landing in lib/lxmf's own waits, its link and the stamp, left
  the upload going too.)
- **(group B) A late answer after a loss report is ignored: Distro Sync and channel posts.** lib/reticulum fails a request at once when the interface reports its packet lost (its default `failOnLost: true`) and then forgets it, so an answer that still comes is dropped. `_uploadForDistro` and `sendChannelMessage` (`{ watch: false }` only) take that default. Tests: `distro_sync.test.mjs` "a Distro Sync's request keeps waiting for the node's answer when the exchange reports its packet lost" (expected `failOnLost: false`, the old `keepWhenLost: true`; not set); `distro_channels.test.mjs` "a proof that comes after C was reported lost is the truth: C is owed no more and does not go again", "a C proved while it is built again … is not sent again" and the two "… reported lost before and answered late after …" (expected the node's late `[true]` to settle C, "proved after all" said, nothing sent again; happened: `upload.onLateProof` in `_uploadOwed` is never reached, the entry is recorded not proved and C goes again at the next coming-up, which the node knows by its id); `channel_send_status.test.mjs` "an exchange that lost the request packet fails the post at once; rfed's answer, should rfed have taken it, makes it sent" (the post fails at once as it should, but RFed's later `[true]` leaves it failed; only RFed's echo makes it sent). `_onPacketsLost`'s comment still describes the old design (keepWhenLost). Keeping both behaviours takes `failOnLost: false` plus deciding the loss from the interface's "lost" report (a packet request's `idHex` is the first 16 bytes of its packet hash); or accept the echo and the resend and change the comment and the tests. *Fixed (SWITCH_ANSWERS.md): `_requestKeptWhenLost` and `_lossWatch`, through which `_uploadForDistro` and `sendChannelMessage` now send.*
- **(group B) `_distroSealed` does not await lib/reticulum.** It calls `Identity.fromPublicKey` (async now) and then `encrypt` (async) on the Promise, so it throws "distro.encrypt is not a function": an entry owed with no sealed bytes (or broken ones) never goes. Tests: `distro_sync.test.mjs` "an entry owed before entries were sealed is encrypted to its distro at each send", "a message that cannot be sealed … encrypted to the distro when it goes", "a sealed message kept broken … goes encrypted to the distro again"; `distro_channels.test.mjs` "a sent-copy kept before entries carried the distro's key, owed to a distro given up, is never encrypted to the one held: … it goes once that distro is held again" (expected `[[keyOf(d1)], 1]`, got `[[keyOf(d1)], 0]`, Harness error distro-sent-copy). Expected: a Distro Sync carrying the message, encrypted to the distro at the send; happened: nothing sent, a Harness error recorded. Fix (checked on a scratch copy only, both files then pass): `async _distroSealed` awaiting both, and `const sealed = await this._distroSealed(...)` in `_buildDistroSync`. *Fixed (SWITCH_ANSWERS.md): `_buildDistroSync` awaits what `_distroSealed` gives.*
- **(group B) `_rfedOpening` reads a lib/rns field.** `rfed_backup_app.test.mjs`, "an attempt this device's own exchange lost says nothing of home: no switch over": expected no switch to the backup when the exchange reports home's link request lost (the exchange not down); happened: the held link opened to the backup. The `failed` handler passes `lostByExchange: !!link.requestLostReason`, which lib/reticulum's Link never sets; it ends such an attempt with `closeReason.code === "lost"`. Hidden today only because PostInterface marks itself down before it reports the loss. *Fixed (SWITCH_ANSWERS.md): `lostByExchange: link.closeReason?.code === "lost"`.*
- **(group B) The Distro identity's async calls are not awaited (no test of group B covers them; seen in app.js).** `lib/distro.js` `generate`, `importHex` and `importUri` are async, but app.js calls them without `await` in the import of a Distro identity someone sent (`const hash = DistroManager.importHex(privateKeyHex)`), in `_generateDistro` (`DistroManager.generate()`) and in `_showDistroImport` (`importHex`/`importUri`): the log and the success screen get a Promise for the hash, `_registerDistro()` runs before the identity exists, and a bad key's rejection escapes the try/catch, so the user is told nothing. (The two calls near the end of app.js do await.) *Fixed (SWITCH_ANSWERS.md): the three are async and await DistroManager.*
- **(group B) `_oweDistroMessage` reads the Distro after its awaits.** No failing test (a probe in distro_channels, removed): it reads `DistroManager.identity` and `DistroManager.pubKey` after packing and sealing; if the user changes Distro meanwhile, the message signed by D1 is sealed with D2 and refused ("the packed message is not addressed to the distro"), and is then owed to D1's address with D2's key. Read the identity, address and key once, before the first await. *Fixed (SWITCH_ANSWERS.md): read once, before the first await.*
- **(group B) Nothing reports the RFed link's round trip.** Nothing in app.js or lib/ calls `Endpoint.setConnectionRoundTrip()`, so the connection always counts as slow and none of lib/reticulum's §1 watches (link up, path answered, proof, response beginning, transfer moving) ever logs in the app; API.md §2.7 has the application report it each time its RFed link comes up. `channel_send_status.test.mjs` reports it itself, as the app should, so its §1 check is real. *Fixed (SWITCH_ANSWERS.md): the RFed link's `up` handler calls `setConnectionRoundTrip`.*
- **(group B) The web's G writes at_ms as a uint 64 now.** `group_sync.test.mjs`, "the web writes at_ms as an int 64 (0xd3), in the fields and in the packed G: each op" and "the web's form is the vectors' accept_web_form_int64_at_ms byte for byte": expected 0xd3, got 0xcf. lib/reticulum's msgpack writes the BigInt at_ms in its smallest form (a uint 64 for any time in ms), where msgpackr wrote an int 64; so the web's G is now the reference's own bytes (rmpv and umsgpack), and the variant accept_web_form_int64_at_ms is only a form the web reads. Receivers read at_ms by value, so nothing breaks; `lib/group_sync.js` `groupSyncFields`'s comment still says int 64. Decide: keep the uint 64 (the two tests and the comment change) or write the int 64. *Decided (SWITCH_ANSWERS.md, decision 2): uint 64; group_sync now expects 0xcf for what the web writes, its bytes being the vectors', and still reads the int 64 variant (passes).*
- **(group B) A GROUP_ID that is no str is taken as a DM on the direct path.** `group_sync.test.mjs`, "the direct path reads a group id as the distro path does … any other GROUP_ID refuses the message (PrivacyFilter.lxmfAccept)": expected refused for the vectors group_id_int, group_id_nil, retichat_field_int_id_only and group_id_bin_in_both_forms (a group message with no id, which the distro path and the phones drop, and which the old reader's `groupIdRefusal` refused); they are kept: the record's `groupInfo` is null for them (`extractGroupFields` reads a group only from a str id), so `lxmfAccept`'s rule (`record.groupInfo && …`) never fires, and `_takeLxmfMessage` takes the message as a DM from its source. A rule that reads `groupEntriesOf(record.groupFields).has_group_id` would refuse them as the others do. *Fixed (SWITCH_ANSWERS.md): `lxmfAccept` refuses on `groupEntriesOf(record.groupFields)` (group_sync passes).*
- **(group B) The privacy filter's first look reads float keys as field numbers.** `group_sync.test.mjs`, "the direct path takes a field number only from a msgpack integer key …": expected the first look (lib/lxmf's `peekFields`, read by `groupInfoOf`) to read no group for a float 160.0 key, or a float 1.0 key inside 0xD1 (six cases), as every client and the record read none; it reads the group id, since a decoded Map holds the number 160. Step 2 reads the record (bytes, integer keys only), so such a message from a stranger passes step 1 as a group message and is decided at step 2, read by lib/lxmf but never kept; `lib/retichat_message.js` `groupInfoOf`'s comment says the two differ only inside the Retichat field, which is not so. *Fixed: lib/lxmf's `peekFields` keys the fields as `readMessage` does at every level (LXMF_BEHAVIOUR.md §9, 5594950); group_sync expects no field under a float key, at the top level or inside 0xD1 (passes).*
- **(group B) Smaller things.** `_onRfedLinkClosed` logs "closed under us (reason [object Object])": `link.closeReason` is now `{ code, reason, byThisEnd }`. A failure's text is now lib/reticulum's ("the request packet was reported lost", "the link closed: closed by this end"): the exchange's reason (HTTP 502, 503) is only in `_onPacketsLost`'s line, no longer in a post's failure or in `_rfedRequest`'s error (rfed_link_recovery, link_request_lost and distro_channels match the new words). `test_app_source.mjs` `compile()` (group C's) cannot take a destructured parameter list such as `_onPacketsLost({ hashes = [], reason, unsent = [] })`, nor bind an env name a method also declares as a local (`const identityHash` in `_onRfedLinkAnnounce`, `_markRfedServiceReady`): distro_channels and rfed_backup_app compile those in their own small helpers; and it replaces `this.` only in a method's body, not in its default parameters, so a compiled `_rememberLxmfKey(publicKey, endpoint = this._endpoint)` reads `globalThis._endpoint`. For Reticulum-post: no `behaviour.test.js` test checks that a link whose request the interface refuses closes at once (`link.js` `_sendRequest`'s catch), which link_request_lost's dropped "an attempt started while the exchange is down fails at once" covered; the app starts no attempt while the exchange is down. *Answered: `_onRfedLinkClosed`'s line prints the close's code and reason; the rest is for group C and Reticulum-post.*
- **Group A: a propagation node's negative limit is read as a limit.**
  *Fixed (SWITCH_ANSWERS.md): null for a limit that is not a number of KB
  from 0 up; attachments_send passes, 34 of 34.* attachments_send expected `_parsePropagationNodeLimits` to give null for
  an announce whose per-sync limit is -1, as the old reader did. It now
  takes lib/lxmf's `readPropagationAppData` (any number is valid, as stock
  LXMF takes it, LXMF_BEHAVIOUR.md §4.2) and gives `{ perSyncKb: -1 }`,
  which `_onPropagationAnnounce` stores over the limits heard before;
  `_propagationLimits()` then refuses it and reads none, so the composer no
  longer holds attachments to the node's last good limit. Small; the
  parse could refuse what `_propagationLimits()` refuses.
- **Group A: a Distro Sync request Resource that never left is taken as
  lost.** *Fixed (SWITCH_ANSWERS.md): `_uploadForDistro` reads the request
  Resource's own cause; exchange_truth passes, 24 of 24.* exchange_truth expected a Distro Sync over the link MDU (a
  request Resource) sent while the exchange is down to be "never left" (no
  failure, sent again at the exchange's return: James, 2026-10-10,
  DISTRO-SYNC-PROOF-DESIGN.md §5.3(a)). lib/reticulum fails a request sent
  as a Resource with the code `failed` whatever stopped its Resource
  (link.js, `upload.on('failed', ...)`), here the interface refusing its
  first advertisement (`no-interface`), and `_uploadForDistro` reads
  "never left" only from `no-interface` or a lost `unsent`. So it is
  recorded lost and waits for rfed.link's next coming-up. The same holds
  for a channel post over the MDU (`_requestKeptWhenLost` watches packets
  only). Either the app reads the Resource (`request.upload`, its parts
  sent) or lib/reticulum keeps the cause.
- **(group C) Held accepts and leaves: decided before their key reaches the endpoint, and after the message that follows them.** Expected a held accept to count once an invite chunk or an accept sync brings its sender's key; got it still held, the member still invited: `group_statuses.test.mjs` "a key that does not bind is no key…", "a keyless accept or leave (a client from before this change)…", "an element that is unverifiable…"; `group_distro_app.test.mjs` "§11.2: an accept G that brings a member's key…"; `privacy_filter.test.mjs` "group model, signatures: an accept or leave from a member whose key is not here yet is held…". `_rememberGroupMemberKeys` starts `_rememberLxmfKey` without waiting (`endpoint.remember` is async), and the invite branch of `_handleGroupMessage` and `_joinedFromSync` call `_decideHeldGroupChanges()` at once; `_checkSigned` reads the endpoint's keys (`_knownIdentity`) before the key is there, says "unknown", and the entry waits for the member's announce or a signed message (a second decision after settling counts it). Also expected "joined the group" then "left the group" when a member's validated leave follows its held accept; got the leave counted first and the accept never: `group_statuses.test.mjs` "a keyed message decides a member's older held accept first…", `privacy_filter.test.mjs` "a validated message from a member decides its held accept or leave first…". `_decideHeldGroupChanges()` is async now (WebCrypto) while `_takeGroupStatusChange` counts the message in hand at once, so its comment's "decided now, before this message" no longer holds. Both want the decision to wait for the keys' remembering, and the message in hand counted after the held decisions. Fixed in 35aa554 (`_identityFor`; a held change of the same member decided first): all five tests pass.
- **(group C) A ticketed reaction is taken as a delivery notification on the direct path.** `reactions.test.mjs`, "a ticketed direct reaction is no delivery notification…": expected a reaction (0x40, a ticket in 0x0C, no content) applied to the DM it names and the open chat told "reaction"; got nothing applied: lib/lxmf's `_receive` runs `isDeliveryNotification` (LXMF_BEHAVIOUR.md §9: a ticket, no content, no attachment) before the app sees the message, and `_onDeliveryNotification` logs "not one we are waiting on — not stored". The old handler read a reaction before its notification test, as the Distro path still does (`_takeLxmfMessage`'s comment still says so). Either §9 gets a fourth mark (no 0x40) or the app takes a reaction out of a notification it is not waiting on. Fixed in 35aa554 (`_onDeliveryNotification` takes a reaction as a message): the test passes.
- **(group C) The privacy filter's first look reads GROUP_SENDER.** `privacy_filter.test.mjs`, "group trust rule, a group the user has not accepted…" and "group trust rule: once the user accepts…": expected B's accept naming X and its leave naming C let through the look and dropped after the parse ("message"); got both dropped at the look ("source"). `lxmfFilter` gives `groupAccepts` the whole `groupInfoOf(fields)`, GROUP_SENDER included, where app.js's comments say step 1's look carries only the group id and action. The outcome is the same (dropped, unproved, nothing stored) and cheaper: either the look passes the id and action only, or the comments and the test change. Fixed in 35aa554 (the look hands on the id and action only): both tests pass.
- **(group C) Noticed while porting, no failing test.** `_handleChannelPacket` writes a poster's verified key onto its row but never hands it to lib/lxmf (`_rememberLxmfKey`, as `_rememberGroupMemberKeys` and `_addContact` do): until the next connect() that poster's messages, and an accept held for its key, stay "source unknown". `_deleteContact` removes the row but the endpoint keeps the key until the next load, so within the session a deleted conversation's member still verifies (privacy_filter's test removes the key from the endpoint, as a reload would). A drop by the privacy filter on the direct path logs nothing now (a Harness "privacy-drop" event only), where the old router said "dropped by the privacy filter: no proof, nothing stored". A content or title written as a msgpack str is no message for lib/lxmf ("two byte strings"), so every path drops it where the old reader kept its text (our clients and the phones write bin): settled by §5.4 (73bc69d), which reads a str as its text. An empty message carrying stock LXMF's [expires, ticket] in 0x0C is a message now (lib/lxmf's §9 notification is the web's own ticket): an empty bubble on the direct path, iOS's placeholder on the Distro path. Nothing sets a record's `fieldsUnreadable` any more, so "Part of this message could not be read." no longer shows on a received message. Since 35aa554 the poster's key reaches the endpoint, a filter drop logs a line, and the ticket-only message is not filed on the direct path (decided); the other three stand.
- **(group C) For the other groups: the generic `methodBody` (so `compile`, `install`) reads a default `= {}` in a signature as the body** (`_markGroupPeerReady(memberHash, { fresh = true } = {})` compiles empty), since it looks for the brace a few characters into the signature; left as it is, as the brief asks. `test_app_source.mjs` `compileMethod` and `installMethods` cut such a method whole.
- **(group C) The Distro path still files an empty message with stock LXMF's [expires, ticket].** `attachments_receive.test.mjs`, "distro: a notification for a ticket we are not waiting on keeps nothing, so it answers false; one with LXMF's own [expires, ticket] is not filed either, as before the switch": expected such a message (no content, no attachment, 0x0C holding [expires, ticket]) on the Distro path not filed, as the decision has it on the direct path and as the web did before the switch (it answered false and kept nothing); got it kept with the placeholder "[Attachment not available via the distro address]", answering true. `_takeLxmfMessage` refuses it (no content, no attachment, any ticket), but `_handleDistroBlobNow` asks only lib/lxmf's `isDeliveryNotification`, which knows the web's own ticket. The decision in SWITCH_ANSWERS.md names `_takeLxmfMessage` only; if the Distro path is meant to keep it, this test goes back to expecting it kept. On f699703 the test passes: all of group C passes, 329 of 329 with sent_tickets.test.mjs.
- **(group C) The Channel and Group syncs carry a 0x0C, as their spec has it.** `sent_tickets.test.mjs` (passes): no message the web sends carries its ticket but a direct message, on its three paths; but the Distro's Channel and Group syncs (RFed SPEC §17.12, §17.14; `lib/channel_sync.js` `channelSyncFields`, `lib/group_sync.js` `groupSyncFields`) carry 0x0C as an empty bin, on purpose: "no ticket, but it makes older clients take C for a delivery notification and drop it". So a phone that reads any 0x0C with no content and no attachment as a notification drops a sync it does not read first, the react op's included (its reaction rides in 0xFC, never as 0x40). The test pins that form; if no sync may carry 0x0C at all, the spec and both libraries change, and the test with them.
