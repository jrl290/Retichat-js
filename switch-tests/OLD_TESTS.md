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
| `test_app_source.mjs` | port | Cuts methods, objects and functions out of `app.js` for most ports. The generic cutters (`app`, `methodBody`, `objectLiteral`, `compile`, `methodName`, `install`, `build`, `fn`, `constValue`, `memoryStorage`, `withoutBackup`) work on today's `app.js` unchanged. To change: the `lib/rns/cryptography.js` import goes; `messageHandler` (its marker `this._lxmfRouter.on("message"` is gone) compiles `_takeLxmfMessage(lxmfMsg)`; `installPropagated` and `propagatedHeld` go (lib/lxmf's work now); `installGroupSelf`: `me.getPublicKey()` becomes `me.publicKey`; `GROUP_STATUS_METHODS` and `GROUP_DISTRO_METHODS` take the new signatures above. |
| `test_group_net.mjs` | port | Web clients talking in one process for the group tests: the real PrivacyFilter, message handler, `_handleGroupMessage` and group send path over the real stores. The router becomes lib/lxmf's client on endpoints joined in process (`lxmf-tests/helpers.js`), LXMessage lib/lxmf's, identities lib/reticulum's; `lib/rns/group_fallback.js` is `lib/group_fallback.js`; `test_link_pair.mjs` is no longer needed. |
| `test_link_pair.mjs` | port | Two real links joined in process. Becomes two lib/reticulum endpoints joined by an in-process interface (`attach({ connect(sink), send(raw) })`, as in Reticulum-post's `js/test/helpers.js`), with drop and delay at the interface; mostly the client's rfed.link and RFed's end of it, answering with `handle(path, …)`. |
| `test_photos.mjs` | port | As is: imports no old code. Photos with their location in them, for photo_metadata, photo_metadata_decode and attachments_send. |
| `test_stage1_node.mjs` | port | The scripted PHP node of the Stage 1 tests. Its own checks used lib/rns's `Identity.validate` and `encrypt`, which become lib/reticulum's `verify` and `encrypt`; the interface it serves is lib/post's. |
| `test_virtual_time.mjs` | drop | Its clock cannot count WebCrypto work, which every send and receive of the new code does (its own header says such work must not be in flight while it is installed). The new code takes a clock instead: lib/reticulum's `VirtualClock`. `virtual_time.test.mjs` goes with it. |
| `announce_app_data.test.mjs` | port | The app's announces: the Announce Display Name only once the user sets one (`OwnNames.announce` given to `lxmf.displayName`), the Distro's `[name or nil, nil, [0xD0]]` (`_publishDistroAnnounce`, lib/lxmf `distroAppData`), an lxma:// link makes no contact a Distro, and the identity transfer's own field pair, read only from str or bin (`lib/retichat_message.js` `distroTransferKey`). The client's own app data is lxmf-tests/client.test.js §4.1. |
| `announce_emission_time.test.mjs` | drop | lib/rns's announce random hash. lib/reticulum's announces are stock RNS's byte for byte: Reticulum-post `js/test/vectors.test.js` (announce_without_ratchet, announces_with_ratchets). |
| `attachments_fields.test.mjs` | port | What a received message carries besides its text: fields 05, 06 and 07, what counts as an image, what is skipped and counted, fields that cannot be read cost the fields and not the message, the ticket is no attachment. Becomes `lib/retichat_message.js` `attachmentsOf`, `carriesAttachment`, `isImageAttachment`, `mimeForName`, `outgoingImage`, `setAttachmentFields` (the S1 stand-ins) over lib/lxmf `readMessage`; its check that the modules load with no global Buffer stays. |
| `attachments_receive.test.mjs` | port | Every receive path keeps what a message carries, at its size: lib/lxmf's message event (opportunistic, link packet, Resource, /get) through `_recordOf` and `_takeLxmfMessage` to `_keepAttachments`; `_handleDistroBlob` (a push, /distro/pull, a sent copy from a sibling); `_handleGroupMessage`; a captionless attachment with a ticket is a message; `_handleDistroBlob` answers false when it kept nothing. |
| `attachments_send.test.mjs` | port | The paperclip's files go as field 05 at their size on every DM path (direct, its propagated copy, to a Distro address propagated only); the limits before anything is stored (`lib/attachment_limits.js`); a group takes none; progress only up (`SendTransfers`); no location (`withoutLocation`); a moving transfer never failed by the 30 s ceiling. `_sendWithProgress` and the link path of `_sendPacket` become `lxmf.send(message, { method })` and its events; the propagated copy is lib/lxmf's (`addNode`). From bulk_transfer_rule: `SendTransfers` keeps no §1 watch of its own. |
| `attachments_store.test.mjs` | port | `lib/attachment_store.js` and its use in `app.js` (the record's `{key, name, mime, size, sha256, field, stored}`, a failed write shown, no IndexedDB means this session only). 14 of 18 pass; the 4 others lack `toHex` (and `sha256` from `lib/hashes.js`) in their environment, where they bound Cryptography. |
| `attachments_view.test.mjs` | port | The bubble's attachments (`_buildMsgBubble`, `_buildAttachments`, `_loadAttachment`) over a small fake DOM; the `FIELD_*` constants come from `lib/retichat_message.js` and lib/lxmf `Field`. |
| `bulk_transfer_rule.test.mjs` | drop | lib/rns's Resource progress watch: lib/reticulum's own, in Reticulum-post `js/test/behaviour.test.js` ("the progress watch: more than 5 s of silence is logged once per silence; exactly 5 s is within", split Resources §10.8). Its one app check goes to attachments_send. |
| `channel_info.test.mjs` | port | As is (passes): the info sheet shares a channel's full name (`_renderChannelInfoModal`). |
| `channel_list_order.test.mjs` | port | A channel goes to the top only when active (`ChannelStore.touch`, `_handleChannelPacket`, `_buildSidebarContent`), over a real post from `lib/rfed_channel.js` `channelLxmPack`. |
| `channel_load_more.test.mjs` | port | Channel history paged by hand (`pullChannel`, `channelPullState`, `_pullListedChannel`, `_buildChannelLoadMore`, `_syncChannelLoadMore`, `_pullDistroMessages`); pages decoded with `lib/reticulum/msgpack.js`. |
| `channel_name.test.mjs` | port | As is (passes): `lib/channel_name.js`. |
| `channel_publish.test.mjs` | port | As is (passes): `lib/channel_publish.js`. |
| `channel_send_status.test.mjs` | port | A channel post's status reaches its bubble, decided by RFed's answer or echo: `sendChannelMessage`, `_setChannelPostStatus`, `_handleChannelPacket`, `_onRfedLinkPush`, `_onPacketsLost`, `_rfedLinkFor`, `_rfedPostCost`, `_askRfedAnnounce`, `_rfedRefusalClosesLink`, `disconnect`, over the client's rfed.link and RFed's end (`test_link_pair.mjs`), on `VirtualClock`. From link_mdu and request_response_rule: a post goes as the `/channel/publish` request whatever its size (the link sizes it), with `watch: false` (lib/channel_publish.js watches it). |
| `channel_send_status_page.test.mjs` | port | The real page in Chromium: a post's bubble follows its status (answer, echo, refusal, lost). Posts and answers built with `lib/rfed_channel.js` and `lib/reticulum/msgpack.js`. |
| `contact_rename_return.test.mjs` | port | As is (passes): Return in the contact sheet's name field saves. |
| `contacts_explicit.test.mjs` | port | A contact is only what the user adds; strangers, Distro messages, channel posters and group members keep hidden rows (ContactStore, MsgStore, GroupStore, GroupMsgStore, ChannelMsgStore, PrivacyFilter; `_takeLxmfMessage`, `_handleGroupMessage`, `_handleDistroBlob`, `_handleChannelPacket`, `_acceptGroupInvite`; the chat list, New Conversation, the group picker, Add Contact, the contact sheet over a fake DOM). |
| `content_security_policy.test.mjs` | port | The page's policy against what it loads. With the new `.htaccess` the hash test passes (4 of 6). The two msgpackr tests check the no-eval build of a module the map no longer has: they go, keeping "no 'unsafe-eval'" and "the debug pages map every module as index.html does"; the walls test reads `lib/rns/interfaces/post_interface.js`, which becomes `lib/post/post_interface.js`. |
| `control_messages_no_chat.test.mjs` | port | None of our control messages makes a chat row or a contact, on the direct path (`_takeLxmfMessage`) and the Distro path (`_handleDistroBlob`): group actions, Distro Syncs, notifications, reactions, unknown kinds; over `test_group_net.mjs`. |
| `day_markers.test.mjs` | port | As is (passes): `lib/day_markers.js` and the app's wiring. |
| `deploy_gates.test.mjs` | port | deploy.sh's gates over fixture trees (strays, clean-strays, the suite step, the boot gate in Chromium, verify-deploy.sh). It imports no old code: its `lib/rns/link.js` and msgpackr are fixture names and a comment, to rename. 49 of 50 pass with Chromium; the ratchet-guard test fails (see "For the switch session"). |
| `destination_registry.test.mjs` | drop | lib/rns's inbound dispatch table. lib/reticulum's endpoint keeps its own destinations (and ignores announces of them, API.md); nothing in the app depends on the old table. |
| `direct_delivery_representation.test.mjs` | drop | How a DM goes by its size: lib/lxmf's, in lxmf-tests/client.test.js ("a message goes opportunistically up to 295 bytes, as a link packet up to 319, then as a Resource; each is proved") and its vectors. |
| `display_names.test.mjs` | port | `lib/display_name.js` and `lib/name_ledger.js` against LXMF-rust's display_name_vectors.json (§3 cleaning, the 0xD1 decode, §4.1, §4.2, §5.2 to §5.4); msgpack from lib/reticulum; its load-order check keeps "the name modules load with no global Buffer", without the crypto shim. |
| `display_names_wiring.test.mjs` | port | Display names as `app.js` applies them (§4.1 on DMs and group envelopes, decided once per record; §4.2 on channel posts; §5.1 to §5.4; §6's settings; §2.3), with real identities, lib/lxmf packing and real channel envelopes. |
| `distro_channels.test.mjs` | port | Channels and the Distro: posts signed as the Distro, own posts stored once, the membership message to the Distro's other devices, the Channel Display Name per identity, over RFed's seams (`/channel/publish`, `/channel/delivery`, `/distro/sync`, `/lxmf/delivery`, `/distro/pull`). 21 of the signatures it cuts changed or went (above); the propagation link's methods went to lib/lxmf. |
| `distro_channels_page.test.mjs` | port | The real page in Chromium holding a Distro and two channels: posts from another device, joins and leaves, what is owed when the Distro is forgotten. Identities, posts and blobs built with lib/reticulum, `lib/rfed_channel.js` and lib/lxmf. |
| `distro_first.test.mjs` | port | The run after an RFed hello: registrations, subscriptions, pulls, /forget, one run at a time, a stop. `_redrivePropagationLink` is gone. |
| `distro_outbox.test.mjs` | port | As is (passes): `lib/distro_outbox.js`. |
| `distro_pull_errors.test.mjs` | port | /distro/pull's refusals, answers and pages (`_pullDistroMessages`); answers decoded with `lib/reticulum/msgpack.js`. |
| `distro_sent_sync.test.mjs` | port | The sent copy as Distro Sync on rfed.link: owed, sent when rfed.link comes up, settled by the node's `[true]`, across a disconnect and a reload. 14 of its signatures changed or went (above). |
| `distro_sync.test.mjs` | port | `lib/distro_sync.js` `sealForSync` (async) against distro_sync_vectors.json, and the app's Distro Sync builder and stamp (`_computePropagationStamp(material, target)`); hkdf and sha256 from lib/reticulum. |
| `distro_upload.test.mjs` | port | As is (passes; only a comment names lib/rns): `lib/distro_upload.js`. |
| `events.test.mjs` | drop | lib/rns's event emitter. lib/reticulum's emitter is the library's own; the app hears it only through the events in API.md. |
| `exchange_stopped.test.mjs` | port | The page says why the PHP node stopped the connection and ignores the interface after it (`exchangeStopped`, `_setStatus`, `_exchangeIsStopped`, `App._applyStatusDot`), over lib/post's `stopped` sentence and `test_stage1_node.mjs`. |
| `exchange_truth.test.mjs` | port | A DM whose packet was lost fails at once and is never sent again; anything sent while the exchange is down fails at once; an upload owed to the Distro that never left the device is no failure; the status dot follows up and down (`_followExchange`, `_setStatus`, `_onPacketsLost`). PostInterface's own rules here (lost batches, up and down, recovery after a failed first registration, a hung fetch aborted) stay only where Reticulum-post's `js/test/post.test.js` lacks them. |
| `exchange_url_at_load.test.mjs` | port | A saved exchange URL the page's policy blocks is said at load (`loadConfig`, `PagePolicy`, connect() up to its client, `_checkSavedExchange`, `_watchExchangeRefusal`, `_exchangeIsBlocked`, `App._applyStatusDot`, `PostInterface.block`); the sandbox gets `Endpoint`, `PostInterface`, `LxmfClient`. Three tests in Chromium. |
| `exchange_url_policy.test.mjs` | port | Settings refuses an exchange the policy would block (`App._saveSettings`, `PagePolicy`, `lib/connect_policy.js`), and Chromium's own refusals. Passes today but reads `lib/rns/interfaces/post_interface.js`: becomes `lib/post/post_interface.js`. |
| `goodbye_beacon.test.mjs` | port | The goodbye: a text/plain beacon with the credentials, nothing before registering, a keepalive fetch where there is no beacon, sent at pagehide and by `disconnect()`, against lib/post's `beacon`, `page`, `goodbye()` and `disconnect()`. `js/test/post.test.js` covers none of it. Today it reads lib/rns's source. |
| `group_distro.test.mjs` | port | As is (passes): `lib/group_distro.js`. |
| `group_distro_app.test.mjs` | port | Groups for Distro holders, the design's rows for the web, over `test_group_net.mjs`; msgpack and LXMF from the new code. |
| `group_fallback.test.mjs` | port | `GroupFallbackRegistry` and `GroupDeliveryEvidence`, now `lib/group_fallback.js` (ours, moved out of lib/rns). Passes today by reading lib/rns's copy: import `lib/group_fallback.js` instead. |
| `group_status.test.mjs` | port | Member statuses and keys, the module half: `lib/group_status.js` (`boundSenderKey` gives the bound public key now), key 10 of the Retichat field, the verdicts; `LXMessage.fromBytes` becomes lib/lxmf `readMessage` and `validityOf`. |
| `group_status_vectors.test.mjs` | port | The shared member-status vectors run through the shipped web code. Reads `../LXMF-rust/tests/` and `tools/group_status_vectors.mjs` (see "For the switch session"). |
| `group_statuses.test.mjs` | port | Member statuses and keys, the web's half (each accept and leave carries its sender's key; bound, remembered, checked; the creator's copies and `status`), over `test_group_net.mjs`. |
| `group_sync.test.mjs` | port | `lib/group_sync.js` against distro_group_sync_vectors.json (refused whole, key equality, nesting), and the web's unwrap of each sealed blob (hash, packed copy, sender key, verdict) with lib/lxmf, `lib/msgpack_keys.js` and `lib/msgpack_raw.js`. |
| `group_ui_rulings.test.mjs` | port | What the page shows for a group: acts greyed until the client is built, refusals said nowhere, the former-Distro text, a redraw when the Distro changes; over `test_group_net.mjs`. Fails today at load, through `test_group_net.mjs`. |
| `link_establishment_timeout.test.mjs` | drop | lib/rns's establishment watchdog: lib/reticulum's (`behaviour.test.js` §8.1 to §8.3, §8.9; vectors link_establishment). |
| `link_identify_wire.test.mjs` | drop | lib/rns's identify packet: Reticulum-post vectors, identify (§8.6). |
| `link_keepalive.test.mjs` | drop | lib/rns's keepalive and stale link: `behaviour.test.js` §8.7 and vectors keepalive. |
| `link_mdu.test.mjs` | drop | The link MDU and its refusal: lib/reticulum's (`LINK_MDU` 431, vectors link_data). The interface refusing packets over the node's size: `post.test.js`. Its check that a channel post goes as the link's request, which the link sizes, goes to channel_send_status. |
| `link_request_lost.test.mjs` | port | The app's part only: when the exchange loses the attempt's link request, its return re-drives rfed.link (`_redriveRfedLink`), and `/channel/subscribe` fails at the 503 that lost its packet, not at its timeout (`_rfedRequest`). The library's rules (a lost link request or request fails at once; an abandoned exchange fails nothing) are `behaviour.test.js` §8.9 and §9.3; the propagation-link test goes with that link. |
| `link_request_resource.test.mjs` | drop | Requests and responses as Resources, split responses, pending requests: `behaviour.test.js` §9 and §10, vectors request_and_response_as_resources and resource_split. Its three app tests went with the old request code: the wait is now the library's (`timeout`: for the response to begin). |
| `link_signing_key.test.mjs` | drop | lib/rns's link request signing key: vectors link_establishment and link_data. |
| `lxmf_dedupe.test.mjs` | port | The app's part: one message, one hash, for its propagated copy, a copy parked across a Distro import, the group fallback (`_deliverGroupEnvelope` sends one message direct, then propagated) and a delivery notification for the copy; received twice, stored once; the seen hashes kept by `lxmfStore` across a reload. Packing and the receive-side dedupe are lib/lxmf's (vectors; client.test.js §7.4). |
| `lxmf_delivery_limit.test.mjs` | drop | lxmf-tests/client.test.js "a message Resource over 1,000,000 bytes is refused at its advertisement"; a request Resource on a link with no handlers: `behaviour.test.js` §10.9. |
| `lxmf_signature.test.mjs` | drop | The three outcomes of a signature check: lib/lxmf `validityOf` (lxmf-tests/vectors.test.js: validated, invalid, source unknown). A channel post's key binding and signature: switch-tests/rfed_channel.test.js. A name taken only from a checked message: display_names_wiring. |
| `lxmf_tickets.test.mjs` | port | The app's part: what OutboundTickets did is `lxmfStore`'s now, keeping the tickets lib/lxmf remembers in "outbound_tickets" as `[expires, ticket]`, expired ones left out at load. The client's ticket rules (no reply, only from a checked message, after the filter) are lxmf-tests/client.test.js §8.2 and §7.4. |
| `message_newlines.test.mjs` | port | A message's line breaks on every link of the chain: `lib/message_text.js`, the bubble, the composers, the send paths, the codecs (lib/lxmf, `lib/rfed_channel.js`), the receive handlers (`_takeLxmfMessage`, `_handleGroupMessage`, `_handleChannelPacket`, `_handleDistroBlob`), the stylesheet. |
| `message_newlines_page.test.mjs` | port | The real page in Chromium: a DM and a group message arriving over the stand-in exchange as LXMF packets, drawn line by line. The packets are built with lib/reticulum and lib/lxmf in place of `lib/rns/reticulum.js` and `transport.js`. |
| `message_order.test.mjs` | port | Conversation order: `lib/message_order.js` `addInOrder`, the three stores, a DM pulled late through `_takeLxmfMessage`, `_syncOpenChatMessages`, `_holdView`. |
| `module_graph.test.mjs` | port | As is (passes): no cache-busting tags, every relative import resolves, `.htaccess` revalidates modules and forces HTTPS. |
| `msgpack_utf8.test.mjs` | port | A str that is not UTF-8 reads as '' and the rest of the value parses right (a cut-short sequence, a lone 0xFF, an overlong C0 AF), against `lib/reticulum/msgpack.js` `decode` (§2.5); msgpackr and its native-decoder switch go. Reticulum-post's js/test has no test of §2.5. |
| `page_resume.test.mjs` | port | The page coming back re-drives the persistent links (`_onPageResume`, `_hookPageLifecycle`, `_rfedHelloAgain`, `_initPropagation`, `_fetchPropagatedMessages`, `_followExchange`, `_exchangeIsDown`); lib/rns link states become lib/reticulum `LinkState`. |
| `pending_group_page.test.mjs` | port | The real page in Chromium: opening a pending group's chat asks nothing of, and sends nothing to, its members. The page's packets read with lib/reticulum in place of `lib/rns/reticulum.js`. |
| `photo_metadata.test.mjs` | port | As is (passes): `lib/photo_metadata.js` `withoutLocation`. |
| `photo_metadata_decode.test.mjs` | port | As is (passes in Chromium). |
| `post_interface_answer_rule.test.mjs` | port | §1 for every request to the PHP node: no answer 5 s after its send said once, a late answer said with its time, a failure or abort before 5 s leaves no line, a stop ends every watch. Against lib/post with `VirtualClock` and `test_stage1_node.mjs`; `post.test.js` has none of it. |
| `post_interface_backoff.test.mjs` | port | The backoff: 2 s doubling to 5 min, one backoff for the challenge and the registration, reset by any success; online, visible and pageshow try at once and leave it; a 401 at once; the stops wait for nothing. Against lib/post; `post.test.js` covers only 2 s then 4 s and the reset by an exchange. |
| `post_interface_signed.test.mjs` | port | Stage 1: the challenge, the signed registration, the token, the 409, 401 and 404 answers, each stop with its sentence and once, §1 on each request, nothing secret in the log or in storage. Against lib/post; the tests of the old third argument (an identity hash, a page older than Stage 1) go with the old constructor. `post.test.js` covers the signing, 409, 401 and the legacy 404. |
| `privacy_filter.test.mjs` | port | Which received messages the web keeps and what a dropped one costs, the group model, held accepts and leaves, the migration, the Distro identity hint. The filter is now lib/lxmf's `filter` and `accept` hooks (`PrivacyFilter.lxmfFilter`, `lxmfAccept`): the order of lib/lxmf's checks is lxmf-tests/client.test.js §7.4; the decisions are the app's. Reads LXMF-rust's retichat_field_vectors.json. |
| `proof_dispatch.test.mjs` | drop | lib/rns's routing of proofs: lib/reticulum's (vectors single_packet_proof, link_data, resource_small; `behaviour.test.js` §8.7). |
| `propagated_purge.test.mjs` | drop | /get purges everything it was given: lxmf-tests/client.test.js ("/get: the list, one message at a time, held ones skipped, everything purged at the end"). |
| `propagated_push.test.mjs` | port | The app's part: a `/lxmf/delivery` push on rfed.link goes by its address (the device's to lib/lxmf `answerPush`, the Distro's to `_handleDistroBlob`; `_onRfedLinkPush(link, path, data)`), is stored once beside /get, is still held after a reload (`lxmfStore`, "propagated_held"), meets the privacy filter as /get does, and is refused whole when its payload is. The answers themselves are lxmf-tests/client.test.js's push test. |
| `propagation_link_lifecycle.test.mjs` | drop | The app's own propagation link is gone: lib/lxmf opens its link to the node when something needs it (LXMF_BEHAVIOUR.md §6.3, §7.5; lxmf-tests/client.test.js uploads and /get). The app's events for it (`_initPropagation`) are page_resume's and send_queue's. |
| `propagation_stamp_cost.test.mjs` | drop | The stamp cost from the node's announce: lib/lxmf `readPropagationAppData`, `stampCostFor` (lxmf-tests vectors propagation_announce_data; client.test.js uploads). `_propagationStampTarget` is gone. |
| `propagation_upload_mdu.test.mjs` | drop | One packet within the MDU, else a Resource: lib/lxmf's uploads (lxmf-tests/client.test.js "uploads: …"). The Distro Sync hand-off (`_uploadOwed`, `_uploadForDistro`) is distro_sync's and distro_sent_sync's. |
| `ratchet_vectors.test.mjs` | drop | lib/rns's ratchets against RNS 1.5.2: lib/reticulum's vectors (announces_with_ratchets, encrypt_to_ratchet), `behaviour.test.js` §4.3, and the stock ratchet file in switch-tests/ratchet_store.test.js. |
| `ratchets.test.mjs` | drop | lib/rns's ratchets (its app side is ratchets_app): the same coverage as ratchet_vectors, and lxmf-tests' vectors for LXMF's paths. The web has no paper messages. |
| `ratchets_app.test.mjs` | port | Ratchets in the page: OwnRatchets (stock RNS's file, base64, one per destination; a bad value refused and left), PeerRatchets (which peers' ratchets outlive the page), IdMgr forgetting both, `lxmfStore` handing them to lib/lxmf (`lib/ratchet_store.js`), the Distro announce without a ratchet. The propagated encrypt and decrypt are lib/lxmf's now. |
| `reactions.test.mjs` | port | Reactions: `lib/reactions.js`, field 0x40 (lib/lxmf `reactionField`, `lib/retichat_message.js` `reactionOf`, `outgoingReaction`), every receive path, the Group post id through relays, the Distro Sync's message hash and 0x40, the react op; reactions_vectors.json stays. |
| `received_time.test.mjs` | port | A received message carries its sender's time on every path (`_takeLxmfMessage`, `_handleGroupMessage`, `_handleChannelPacket`, `_handleDistroBlob`), and the chat list follows (`lastMessageTime`). |
| `registration_vectors.test.mjs` | drop | The signed registration and the token against the vectors: Reticulum-post `js/test/post.test.js` runs the same file (`php/tests/vectors/registration_vectors.json`) against `lib/post/registration.js`. |
| `repeated_keys.test.mjs` | port | The walk that refuses a payload whole (integers past 2^53, -0, float 32, timestamps, container keys, depth, cut-short bytes, deep nesting), now `lib/msgpack_keys.js`, and the channel path (`lib/rfed_channel.js` `channelLxmUnpack`). |
| `request_response_rule.test.mjs` | drop | §1 on a request's response: `behaviour.test.js` ("the response watch logs a response not begun 5 s after delivery, once; exactly 5 s is within"). A request without the watch is `watch: false`, which the channel publish and Distro Sync pass (channel_send_status). |
| `request_wire_format.test.mjs` | drop | lib/rns's request packing: vectors request_response. That /distro/pull and /forget send nil is `lib/rfed.js`'s forms (rfed.test.mjs). |
| `resource.test.mjs` | drop | lib/rns's Resources: `behaviour.test.js` §10 and vectors resource_small, resource_hashmap_update, resource_cancels, resource_compressed. |
| `resource_split.test.mjs` | drop | `behaviour.test.js` "a split Resource is put together in order and taken as one" and vectors resource_split. |
| `retichat_field.test.mjs` | port | The 0xD1 field against LXMF-rust's retichat_field_vectors.json: `lib/retichat_field.js` reading and writing both forms, and the app's reader (`LXMessage.extractGroupFields` becomes `lib/retichat_message.js` `groupInfoOf`). |
| `rfed.test.mjs` | port | `lib/rfed.js`: announces by version, the requests and answers in the standard's forms, the hello, pages, pushes, posts, the Distro registration signature (async now), Distro Sync's mark and stamp, no state and no network. |
| `rfed_backup.test.mjs` | port | As is (passes; a title says lib/rns): `lib/rfed_backup.js`. |
| `rfed_backup_app.test.mjs` | port | The backup node in the app: `/backup` at the first hello, in step, over, back, giving up, Settings, the start. |
| `rfed_delivery_proof.test.mjs` | port | `app.js` registers no rfed.delivery and proves no RFed packet, its one RFed destination is the node's rfed.link, it announces only lxmf.delivery: against today's registrations (`endpoint.addDestination`, lib/lxmf's client); all three fail today. |
| `rfed_link_only.test.mjs` | port | Every request to RFed goes on the one rfed.link, after the node's announce and an accepted hello (`_rfedRequest`, `_ensureRfedLink`), over `test_link_pair.mjs`. |
| `rfed_link_push_contract.test.mjs` | port | The node's pushes and the device's answers: `/channel/delivery`, `/lxmf/delivery` by address, `[false, "invalid"]` for anything else, no_identity and no_hello closing the link; over `test_link_pair.mjs`. |
| `rfed_link_recovery.test.mjs` | port | rfed.link held, re-opened once, never looping, the hello first, an exchange outage, registrations across reconnects, the daily hello, the page coming back. |
| `send_queue.test.mjs` | port | A DM sent while the page initializes is queued, not lost (`_dispatchQueued`, waitFor "init"), and a propagated copy is parked and sent on `_initPropagation`'s events (`_flushPropagation`, `_propagateMessage`). The tests of the propagation link's own methods go: lib/lxmf opens that link. |
| `status_marks_page.test.mjs` | port | As is (passes in Chromium). |
| `tab_lock.test.mjs` | port | One active tab per identity (`lib/tab_lock.js`, `ActiveTab`). 15 of 16 pass; "no tab registers with the exchange before it holds the lock" runs connect() in a sandbox without `Endpoint`, `PostInterface`, `LxmfClient`. |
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
`test_photos.mjs`).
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
