/**
 * Retichat Web — Standalone (zero-tooling) version.
 *
 * Drop the `standalone/` folder onto any static web server.
 * No npm, no build step, no Node.js required on the server.
 *
 * Dependencies: the browser's own WebCrypto, the libraries in lib/
 * (lib/reticulum, lib/post, lib/lxmf), and `buffer` from the import map in
 * index.html (esm.sh), which the app's own modules still use.
 *
 * Matches Retichat UX:
 *   - Add Contact by entering a destination hash (no public peer directory)
 *   - Privacy filter (Settings; off unless the user turns it on): only
 *     accept messages from contacts you've added
 *   - Share your identity (destination hash) so others can add you
 */

// ---- First: Buffer, for every module after it ----
// buffer@6.0.3 by its full URL (lib/buffer_global.js), so that it also loads
// in the session's shared worker, which has no import map; every module that
// uses Buffer imports it from there.
import { Buffer } from "./lib/buffer_global.js";

// ---- Before anything else runs: can this browser run it? ----
// (lib/browser_check.js; index.html loads it on its own too.) Where the
// browser's WebCrypto lacks Ed25519 or X25519, the check has loaded the small
// library for them (lib/reticulum/vendor/). In a browser that cannot run the
// app, or where that library could not be loaded, it has put a plain page in
// place of the app, and nothing below runs: nothing reads or writes storage.
// RetichatAppRan tells lib/too_old.js that this code could be read.
import { browserReady, showNotOpened } from "./lib/browser_check.js";
globalThis.RetichatAppRan = true;
if (!(await browserReady)) await new Promise(() => {});

// ---- The network: lib/reticulum, lib/post and lib/lxmf ----
// The browser's Reticulum library (Reticulum-post js/, copied in; see
// lib/reticulum/SOURCE.txt), its PostInterface to the PHP node, and the
// web client's LXMF code, all written from their descriptions.
import { Endpoint, Identity, Link, LinkState, LINK_MDU, ReticulumError, systemRandom, searchAnnounceStamp, announceStampMaterial, stampExtension, isWorth, ANNOUNCE_STAMP_COST } from "./lib/reticulum/index.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { concat, equal, fromHex, toHex, utf8 } from "./lib/reticulum/bytes.js";
import { PostInterface } from "./lib/post/post_interface.js";
import {
    LxmfClient, Field, Validity, packMessage, readMessage, validityOf, withStamp, StampMaker, PayloadRefused, readDeliveryAppData, deliveryAppData, distroAppData,
    DISTRO_MARK, isDeliveryNotification, notificationTicketOf, newNotificationTicket, transientIdOf, openLxmfData,
    readPropagationAppData, DELIVERY_LIMIT_BYTES, PROPAGATION_STAMP_ROUNDS,
} from "./lib/lxmf/index.js";
import { addressHexOf, addressOf, destinationHash, identityHash, nameHash, sha256, truncatedHash } from "./lib/hashes.js";
import { messageRecord, receivedRecord, groupInfoOf } from "./lib/retichat_message.js";
import {
    attachmentsFromFields, carriesAttachment, setAttachmentFields, outgoingImage, mimeForName, isImageAttachment,
    distroSentCopyFromFields, distroControlType, distroTransferKeyFromFields, sentHashFromFields, reactionField,
    DISTRO_TRANSFER_TYPE, DISTRO_SENT_TYPE, FIELD_FILE_ATTACHMENTS, FIELD_IMAGE,
} from "./lib/message_fields.js";
import { channelHash, channelLxmPack, channelLxmUnpack, CHANNEL_POST_REFUSED } from "./lib/rfed_channel.js";
import { GroupDeliveryEvidence, GroupFallbackRegistry } from "./lib/group_fallback.js";
import { isRefusal, refuseAsPython } from "./lib/msgpack_keys.js";
import { asLibraryRatchetStore, asStockRatchetFile } from "./lib/ratchet_store.js";
import DistroManager from "./lib/distro.js";
import { TabLock } from "./lib/tab_lock.js";
import {
    clean as cleanDisplayName,
    cleanAnnounce as cleanAnnounceName,
    applyToFields as applyDisplayName,
    acceptMessageNameAt,
    contactName,
    channelPosterName,
    shortHash,
    migrateContact,
    migrateOwnDisplayName,
} from "./lib/display_name.js";
import { NameLedger, ChannelPostNames, ChannelSenderNames } from "./lib/name_ledger.js";
import { ChannelMembership, channelSyncDisposition, channelSyncFields, readChannelSync } from "./lib/channel_sync.js";
import { applyGroupFields, GROUP_ENTRIES_IN_RETICHAT_FIELD, setSentHash } from "./lib/retichat_field.js";
import { senderKeyEntry, statusChangeVerdict, packedMessage, packedHeld } from "./lib/group_status.js";
import { AttachmentStore, attachmentKey, keysOf } from "./lib/attachment_store.js";
import { SendTransfers, propagationFailure } from "./lib/send_progress.js";
import { ChannelPublishes, CHANNEL_PUBLISH_PATH } from "./lib/channel_publish.js";
import * as Rfed from "./lib/rfed.js";
import { BackupState, NodesHeard, OneRunAtATime, backupFieldRefusal, homeIsDown, nodeHash } from "./lib/rfed_backup.js";
import { DistroUploads } from "./lib/distro_upload.js";
import { DistroOutbox, UnprovedUploads, channelSyncEntryId, sentCopyEntryId, groupSyncEntryId } from "./lib/distro_outbox.js";
import { groupSyncFields, groupSyncDisposition, inviteMembers, readGroupSync, groupEntriesOf, groupEntriesOfPayload } from "./lib/group_sync.js";
import { sealForSync } from "./lib/distro_sync.js";
import { HeldGroupArrivals, FilteredInvites, DistroLeftGroups, KnownSiblings } from "./lib/group_distro.js";
import { MAX_ATTACHMENTS, attachmentRefusal, estimatePackedSize, formatSize } from "./lib/attachment_limits.js";
import { withoutLocation } from "./lib/photo_metadata.js";
import { ObjectUrls } from "./lib/object_urls.js";
import { dayMarkers, dayStamp, deviceDayContext, lastMessageTime, sentTimeMs } from "./lib/day_markers.js";
import { addInOrder } from "./lib/message_order.js";
import { bubbleText, enterSends, TOUCH_FIRST } from "./lib/message_text.js";
import { QUICK_REACTIONS, applyReaction, reactionChips, reactionOf } from "./lib/reactions.js";
import { exchangeUrlRefusal, exchangeRefusalFromViolation } from "./lib/connect_policy.js";
import { openStoredKey } from "./lib/stored_keys.js";
import { UNCONFIRMED, channelPostAtOpen, directMessageAtOpen, groupPostAtOpen, groupPostStatus, unconfirmedMembers, unconfirmedText } from "./lib/unconfirmed.js";
import { IN_SESSION_WORKER, openWorkerStorage, sessionLock, startTabSession } from "./lib/session_boot.js";
import { SessionHost } from "./lib/session_link.js";
import { takePorts } from "./lib/session_ports.js";
import { SESSION_VERSION } from "./lib/session_version.js";
import {
    applyVisibility, filterChannelChars, initialChannelValue, pasteChannelName,
    regenerateRoot, typeChannelName, validateChannelName, visibilityHint,
    channelShareText, channelShareHint,
} from "./lib/channel_name.js";

// =========================================================================
//  THE SESSION: WHERE IT RUNS, AND ITS STORAGE (LXMF_BEHAVIOUR.md §11)
// =========================================================================
// One shared worker for the site runs the session (lib/session_worker.js, which
// runs this same file); each open tab is a window onto it. A tab checks the
// stored keys first, where they are kept now, and nothing is written when
// one does not open (§11.2); then makes the move from localStorage, once;
// then joins the worker and holds a copy of its storage. Without shared
// workers the tab runs the session itself (lib/session_boot.js). The worker
// takes the session's lock before it reads its storage, so that a worker of
// another version that still runs has stopped, and written all it had,
// first.
const SESSION_VERSION_URL = new URL("lib/session_version.js", import.meta.url);
// The site's config.json, beside app.js, wherever this runs: in the session's
// shared worker (lib/session_worker.js) a bare "./config.json" would be
// lib/config.json, which is not there, and loadConfig would use the defaults
// (retichat.com).
const CONFIG_URL = new URL("config.json", import.meta.url);
// The worker: how its session stops for another version (set below, with
// the session).
let sessionStepDown = null;
// A worker is named for the version of the tab that made it (§11.1), and
// tabs of that version join it by that name. One whose own code is another
// version (the site changed between the tab's load and the worker's) runs
// no session: every tab that joins it reloads, and gets the site's current
// version, whose worker is named for it. So no tab keeps joining a worker it
// cannot use.
if (IN_SESSION_WORKER && globalThis.name !== `retichat-session ${SESSION_VERSION}`) {
    console.warn(`[session] This worker, named "${globalThis.name}", runs version ${SESSION_VERSION}: it runs no session, and every tab that joins it reloads`);
    takePorts((port) => {
        port.start?.();
        port.postMessage({ reload: { reason: "version", version: SESSION_VERSION } });
    });
    await new Promise(() => {});
}
const Session = IN_SESSION_WORKER
    ? await (async () => {
        const lock = sessionLock({ version: SESSION_VERSION, versionUrl: SESSION_VERSION_URL, onStepDown: (served) => sessionStepDown?.(served) });
        await lock.acquired;
        return { mode: "worker", lock, storage: await openWorkerStorage() };
    })()
    : await startTabSession({
        version: SESSION_VERSION,
        workerUrl: new URL("lib/session_worker.js", import.meta.url),
        gate: storedKeysGate,
    });
if (Session.mode === "not-opened") {
    console.error(`[retichat] ${Session.failed.title}: ${Session.failed.why}. Nothing was changed.`);
    showNotOpened(Session.failed);
    await new Promise(() => {});
}
// The session's storage, in place of the page's localStorage, which a shared
// worker has none of: every read and write in this file goes to it (in a tab
// that is a window onto the worker, to its copy, which the worker keeps
// current). The page's own localStorage is left as the move found it.
const localStorage = Session.storage;
// Whether the session runs here: in the worker, or in a tab without one. A
// tab that is a window onto the worker's session does none of its work:
// what it does goes to the worker (SessionViewBridge, below).
const SESSION_HERE = Session.mode !== "view";
// In such a tab, what the stores write as they load stays in its copy: the
// worker loads them too, and writes it there itself. Released once they are
// loaded (SessionViewBridge.install).
const releaseLoadWrites = Session.mode === "view" ? localStorage.quiet() : () => {};

DistroManager.storage = localStorage;
await DistroManager.init();

/** §11.2: the stored identity and Distro keys, opened where they are kept
 *  now (`storage`): `{ title, why }` for one that does not open, else null.
 *  Writes nothing; nothing is written when one does not open. */
// The identity's private key as stored, when it is one (the 128 hex
// characters Settings shows), for the "Show my private key" of the page that
// says a stored key did not open; else null. Only read.
function storedIdentityKey(storage) {
    try {
        const raw = storage?.getItem("retichat_identity_private_key") ?? null;
        if (raw === null) return null;
        let value = raw;
        try { value = JSON.parse(raw); } catch { /* stored as it is */ }
        return typeof value === "string" && /^[0-9a-f]{128}$/i.test(value) ? value : null;
    } catch {
        return null;
    }
}

async function storedKeysGate(storage) {
    let identityWhy = null;
    try {
        const raw = storage?.getItem("retichat_identity_private_key") ?? null;
        identityWhy = (await openStoredKey(raw === null ? null : JSON.parse(raw))).why ?? null;
    } catch (e) {
        identityWhy = `what is stored here cannot be read (${e?.message || e})`;
    }
    if (identityWhy) return { title: "Your identity couldn't be opened", why: identityWhy, key: storedIdentityKey(storage) };
    let distroWhy = null;
    try {
        distroWhy = (await openStoredKey(storage?.getItem("retichat_distro_identity") ?? null)).why ?? null;
    } catch (e) {
        distroWhy = `what is stored here cannot be read (${e?.message || e})`;
    }
    return distroWhy ? { title: "Your Distro identity couldn't be opened", why: distroWhy, key: storedIdentityKey(storage) } : null;
}

// =========================================================================
//  CONFIG
// =========================================================================
const DEFAULT_CONFIG = {
    // HTTP Exchange (Reticulum-php native) — primary transport.
    exchangeUrl: "https://retichat.com/reticulum",

    // RFed node identity hash. Used as the root for deriving propagation
    // and other capability destination hashes. Hidden default matches iOS.
    // A node of RFed version 3 (RFed-spec-next RFed.md §2, §11): the
    // version-3 node beside today's on the NAS, running since 2026-11-27
    // (the plan's answer 1), as for the apps. Until then the private test
    // network's node (555b6730...) stood in, and the test rigs still give
    // their node that identity. Today's NAS node (7e5ff856...) is of
    // version 2, and is not used.
    rfedNodeHash: "832d63a2f55608637f96c934497417fb",

    // Explicit LXMF propagation override. Empty = derive from RFed node hash.
    lxmfPropagationOverride: "",

    // Resolved propagation node (derived from RFed, or explicit override).
    // Filled at startup by resolvePropagationHash().
    propagationNodeHash: "",
    propagationNodePubKey: "",

    // RFed node public key — learned via announce. Used for DestinationType::Single
    // encryption when sending to rfed.node destinations per the spec.
    rfedNodePubKey: "",

    interfaceName: "Retichat Web",
    // How often the page looks whether an announce is due (LXMF_BEHAVIOUR.md
    // §4.1; RnsClient._tick). An idle page announces once in 65 to 70 minutes.
    announceIntervalMs: 300000,
};
// RFed-over-PostInterface can require multiple one-second exchange cycles.
// Explicit implementation exception approved 2026-07-25.
// Waits follow the network's own rules rather than a flat number.
//
// There used to be a single RFED_OPERATION_LIMIT_MS = 10_000 covering link
// establishment, request/response and publish proofs alike. It did not just
// bound the wait — it was applied *after* the fact, so a link that established
// in 12s was closed and a response that arrived in 11s was discarded. Work that
// had already succeeded was thrown away because it was slow, which on a polled
// multi-hop relay (one round trip ≈ 4.5s) meant the channel flow could not
// complete even when every hop was healthy.
//
// Link establishment and request waits are lib/reticulum's own
// (RETICULUM_BEHAVIOUR.md §8.9: the wait for a link's proof grows with its
// hops; §9: a request waits 6 round trips of its link plus 11.25 seconds).
// Nothing here may shorten them: the link's own close, or the request's own
// failure, is the failure.

// ── RFed link recovery ──────────────────────────────────────────────────────
//
// Establishment over this transport fails sometimes: it is lossy enough that
// rfed's own §1 assert fires on link.establish taking 7-37s, and a single
// dropped link request or link proof ends the attempt. Until 2026-08-17 a
// failed RFed link was terminal for the whole session — _ensureRfedLink
// rejected, the cached entry was dropped, and nothing ever drove the
// operation again. One lost packet silently cost distro registration and
// pull until a page reload, which is exactly the "sometimes it just doesn't
// work" report.
//
// It is not solved with a retry loop (DESIGN_PRINCIPLES §3 forbids one).
// Three pieces do it, as LXMF's own propagation client does it:
//
//   1. A state per link, not a silent boolean (RFED_LINK_* below: being
//      established, established, failed, no path), so a failure is an
//      inspectable state rather than a swallowed rejection.
//
//   2. A closed link is cleared, so the next attempt starts clean, and what
//      needed it is marked failed. The link close handler does this.
//
//   3. Re-entry driven by an EVENT, never a timer: what was wanted is
//      recorded, and done again once the destination is shown to be
//      reachable. Here that event is the service announce: _rfedPending
//      records the wanted operation, and _markRfedServiceReady re-drives it.
//      The node announces every 65 minutes, so an intent is re-driven only
//      by one that comes early (the node restarting) or by the answer to a
//      path request, and otherwise expires (RFED_PENDING_TIMEOUT_MS). The
//      persistent links do not rely on it:
//      the exchange coming back and the page events re-drive them
//      (_onPageResume).
//
// So nothing re-attempts on a schedule. A failed operation waits for
// evidence that the service is back.
// ── rfed.link: one link for all of RFed (RFed version 3) ─────────────────
//
// RFed-spec-next RFed.md, version 3, "the standard" (§ numbers are its):
// everything this device asks of its node, and everything the node sends a
// device that is connected, travels on one link to the node's `rfed.link`,
// the node's one RFed address (§2, §3). The node's `rfed.link` announce
// says its version and the cost of a post, `[name, cost, version, backup]`
// (lib/rfed.js readNodeAnnounce); only a node that announces 3 is used
// (§11.1), and a chosen node of an old version gives way to the default
// (_rfedOldVersion, James 2026-11-24: "Use the default"). On each new link
// the device identifies with Reticulum's identify and says `/hello
// [active, since]`, and the link counts as up only once the node answers
// `[true, ...]` (§3.1, _ensureRfedLink); a refused hello closes it. The
// hello's answer lists what the node holds for the device, and what
// follows it is _runAfterHello's: the differences, then the pulls, in
// James's order (the Distro, LXMF, then the channels). Every request is a
// path on that link (lib/rfed.js PATH) with one msgpack value, and every
// answer `[true, ...]` or `[false, reason]` (§3.3), read by lib/rfed.js.
// The node's two pushes come on the same link as requests,
// `/channel/delivery [channel, post]` and `/lxmf/delivery bin`, and the
// device's answer is the proof of delivery: `[true]`, `[false, "failed"]`
// or `[false, "invalid"]` (§3.4, _onRfedLinkPush).
//
// Today's protocol is gone from this client: the per-aspect destinations
// (rfed.channel, rfed.channel.stream, rfed.channel.pull, rfed.distro.*,
// rfed.node) and the map of their paths onto rfed.link, the device's
// rfed.delivery inbox, the stream opens (/channel/stream/open,
// /propagation/stream/open), /distro/list, the signed payloads
// `[value, public key, signature]`, the pushes /delivery and /notify, the
// bare true/false and byte-code answers, and the Distro Sync proof inside
// an LXMF upload (Distro Sync goes by /distro/sync, §5.5).
//
// ── Backup (RFed.md §7; app-links APPS-NEW-PROTOCOL-PLAN.md §7, stage 7) ──
//
// Besides its home node (Settings' RFed node) the device registers at a
// backup node: with "Automatic backup node" on (the default), the node the
// home node names when asked (/backup, RFed.md §7.2, item 25), at the first
// hello it accepts on a connection (_askHomeForBackup); with it off, the
// user's choice. It is kept in step there with a silent hello, which queues and sends the
// device nothing (_backupInStep). When the link to home cannot be made the
// held link goes to the backup with an active hello and `since`, and the
// backup is the node in use (_rfedNodeInUse: posts, Distro Sync,
// registrations, LXMF) until home answers a hello again: home is linked
// again at each start, page resume, exchange return and announce of home
// (_probeHome), and then the backup is made silent and what waits there is
// pulled (_backupBack). A node given up is told to forget the device, after
// a pull of what waits there (_giveUpNode). What is kept across restarts is
// lib/rfed_backup.js BackupState's. A browser is never woken (§6: no bridge,
// no wake address), so no wake names either node: a start, the page coming
// back and the exchange's return are the web's events. No timer drives any
// of it, and nothing is tried again on its own failure (DESIGN_PRINCIPLES
// §3): each step follows an event.

// How old the held link's last accepted hello may grow before the next
// request on it goes after a new hello (§10: a hello renews everything the
// device has at the node, and a device that holds one link for weeks says
// hello on it again before 30 days are over; the phones say it again when
// the last one is a day old, the plan's §10). No timer: the next request is
// the event.
const RFED_HELLO_RENEW_MS = 24 * 3600 * 1000;

// A Distro's announce is handed in again at a hello a day or more after
// this device last handed one in at that node (§5.2, the third rule).
const RFED_DISTRO_ANNOUNCE_AGAIN_MS = 24 * 3600 * 1000;

// At a hello, the pages of /channel/pull a channel the hello lists as
// waiting is pulled for at most, page after page while the node says more,
// as the phones pull (iOS RfedChannelClient.pushPullPages, Android
// ACTIVE_EDGE_PULL_PAGES). What is left after them comes with the channel's
// "Load earlier messages".
const RFED_HELLO_PULL_PAGES = 8;

// What the user is told when the node chosen in Settings announces an old
// version and the default node is used instead (James, 2026-11-24: "Use
// the default"; the apps' own words).
const RFED_OLD_VERSION_NOTICE = "Your RFed node runs an older version, so Retichat now uses its default node";
// LXMF_BEHAVIOUR.md §8.5: what a message whose stamp the user cancelled says
// ("Not sent: …"), and how a cancel by the user is told from the others.
const STAMP_CANCELLED = "its stamp was cancelled";

// The largest request rfed.link takes from the node: the destination's
// largest request (lib/reticulum's maxRequestSize, RETICULUM_BEHAVIOUR.md
// §9), checked against a request Resource's advertised data size d.
// A push is the only request the node sends here (§3.3, node to device),
// and the largest one a device must take is an /lxmf/delivery carrying a
// message at LXMF's delivery limit, as a msgpack bin: the message as LXMF
// stores it (dest(16) | the encrypted part, the stamp taken off), inside
// the request Reticulum builds (RETICULUM_BEHAVIOUR.md §9.1):
//
//   packed LXMF at LXMF's delivery limit (DELIVERY_LIMIT_BYTES)          1,000,000 B
//   propagation form: dest(16) | Identity.encrypt(packed[16:]), so        +     96 B
//     ephemeral X25519 key 32 + Token IV 16 + HMAC 32
//     + PKCS7 padding, at most 16
//   request envelope: msgpack [f64 timestamp, bin path hash, bin data]   +     33 B
//     fixarray 1 + f64 (0xcb) 9 + bin8 header 2 + path hash 16
//     + bin32 header 5
//   ----------------------------------------------------------------------------
//   RFED_LINK_MAX_REQUEST_SIZE                                           1,000,129 B
//
// Anything larger is refused at its advertisement (RCL) before a part is
// fetched, so a misbehaving node cannot make the tab hold a multi-MiB split
// push. The node's request then fails, which counts as not delivered
// (§3.4), and the item waits in its queue for the device's next pull, where
// it comes as a response, which this limit does not bound.
const LXMF_PROPAGATION_FORM_OVERHEAD = 32 + 16 + 32 + 16;
const RFED_PUSH_REQUEST_ENVELOPE = 1 + 9 + 2 + 16 + 5;
const RFED_LINK_MAX_REQUEST_SIZE = DELIVERY_LIMIT_BYTES
    + LXMF_PROPAGATION_FORM_OVERHEAD + RFED_PUSH_REQUEST_ENVELOPE;

const RFED_LINK_IDLE = "idle";
const RFED_LINK_ESTABLISHING = "establishing";
const RFED_LINK_ESTABLISHED = "established";
const RFED_LINK_FAILED = "link_failed";

// ── Persistent links: the app-links model (app-links/src/lib.rs 414-497) ────
//
// rfed.link and the propagation link are held open while something is
// bound to them, like
// AppLinks::open_persistent on iOS and Android. When one that had been
// ESTABLISHED closes under us, it is re-opened once, straight away: a
// one-shot "reopen armed" flag is consumed on the close
// (handle_tracked_outbound_closed / consume_reconnect_arm) and armed again
// by the next successful establishment and by explicit events — the node's
// rfed.link announce, the page coming back online, becoming visible, or returning
// from the back/forward cache (Android ON_RESUME, iOS scenePhase .active),
// and the exchange coming back after it went down (PostInterface "up" after
// "down": app-links interface_online, lib.rs:1040). Those events also
// re-drive a link that is down (_onPageResume). A re-open that does not
// establish is parked for the service's next announce
// (_rfedDeferUntilAnnounce). No timers, no backoff (DESIGN_PRINCIPLES §3):
// each attempt follows an event.
//
// While the exchange is down no attempt starts at all (_exchangeIsDown): its
// LINKREQUEST would be lost at once (PostInterface.sendData). An attempt
// whose LINKREQUEST is lost all the same — it was in the batch of an
// exchange that then failed — fails on the interface's report at once
// (Link.requestLost) instead of waiting out its establishment timeout, so it
// cannot swallow the exchange's return, the one event that can bring the
// link back. This is app-links' "no usable interface" failure, which
// interface_online re-attempts. An exchange that check() abandoned is not
// such a failure: its batch may have reached the node and no return
// follows, so that attempt waits for its LRPROOF or its timeout, as in RNS.
//
// Only a close we did not ask for re-opens: TIMEOUT (the keepalive watchdog,
// or no answer at all) or DESTINATION_CLOSED (the node's LINKCLOSE). Every
// close this client makes is INITIATOR_CLOSED — disconnect() when another
// tab takes over, a hello the node did not accept (§3.1), and the teardown
// after a request refused `no_identity` or `no_hello` — and never re-opens:
// a taken-over tab would take the device's one link at the node back from
// the active tab (a hello makes its link the device's link there, §3.2),
// and a refusal would become an establish, refuse, close loop.
const RFED_PERSISTENT_KEYS = ["link"];

// How long a pending operation stays eligible for re-driving, as long as
// LXMF's own propagation client waits for a path, then it gives up rather than firing against a
// node that has genuinely gone away. Shorter than the 65 minutes between the
// node's announces: only an early one (the node restarting) or the answer to
// a path request re-drives an intent before it expires.
const RFED_PENDING_TIMEOUT_MS = 45 * 60 * 1000;

/** How long the answer to a path request may take before something that still
 *  waits for that announce asks again (_requestPathAgain). */
const PATH_ANSWER_MS = 5000;

/** Reference request timeout for a link, in ms. `rtt` is measured at
 *  establishment; before that is known, fall back to the grace term alone. */
/** A link's measured round trip, in ms (lib/reticulum keeps it in seconds). */
function rttMs(link) {
    return Math.round((Number(link?.rtt) || 0) * 1000);
}
async function loadConfig() {
    const cfg = { ...DEFAULT_CONFIG };
    let configDisplayName = null;
    try {
        const resp = await fetch(CONFIG_URL);
        if (resp.ok) {
            const json = await resp.json();
            if (json.exchangeUrl) cfg.exchangeUrl = json.exchangeUrl;
            // A node's config.json displayName was a default name for every
            // user of that node. There are no placeholder names any more
            // (DISPLAY_NAMES.md §1); it is read only to tell a pre-filled
            // legacy name from one the user typed (OwnNames.finishMigration).
            configDisplayName = typeof json.displayName === "string" ? json.displayName : null;
            if (typeof json.announceIntervalMs === "number") cfg.announceIntervalMs = json.announceIntervalMs;
        }
    } catch(e) {}
    // An exchange URL saved in this browser (Settings, or storage) other than
    // the node's own: RnsClient checks it against the page's policy while it
    // connects (_checkSavedExchange). The node's own URL (config.json, or
    // the default) is served beside that policy, and deploy.sh's boot gate
    // fails on any violation of it.
    const savedExchangeUrl = sGet("exchangeUrl");
    cfg.exchangeUrlSaved = !!savedExchangeUrl && savedExchangeUrl !== cfg.exchangeUrl;
    if (savedExchangeUrl) cfg.exchangeUrl = savedExchangeUrl;
    OwnNames.finishMigration(configDisplayName);
    const savedInterfaceName = sGet("interfaceName");
    if (savedInterfaceName) cfg.interfaceName = savedInterfaceName;
    cfg.rfedNodeHash = sGet("rfedNodeHash") || DEFAULT_CONFIG.rfedNodeHash;
    cfg.lxmfPropagationOverride = sGet("lxmfPropagationOverride") || "";
    cfg.propagationNodePubKey = sGet("propagationNodePubKey") || "";
    cfg.rfedNodePubKey = sGet("rfedNodePubKey") || "";
    return cfg;
}

/**
 * What this page's Content-Security-Policy lets it connect to, for Settings
 * (App._saveSettings) and for the page as it loads
 * (RnsClient._checkSavedExchange): an exchange URL it does not allow is
 * refused when entered, with the reason, and one saved before that check
 * (a71c32a) or edited in storage is found as the page connects to it, and
 * its interface stopped, since the page would otherwise sit offline with
 * nothing to say why (the browser refuses each request before it is
 * sent). The policy is the header the page is served with, read by
 * fetching the page's own URL again (same origin, which every policy here
 * allows), so it is the nodes' .htaccess line as served and cannot drift
 * from it; the rules are lib/connect_policy.js. A page served with none (a
 * local server) refuses nothing. Read once per page load, when it is first
 * needed. A read that fails (no answer, or not a 2xx: Apache sets the
 * header on successful responses only) decides nothing and is not kept: in
 * Settings the change is refused with that reason, and the next Save reads
 * again; at load the saved URL stays connected, unchecked, as before the
 * check, and the console says so. Nothing waits on the read at load (the
 * page connects at once), so a read its server never answers holds nothing
 * back; it decides nothing either, and is a §1 failure said at 5 s. A
 * blocked exchange is said all the same: the browser refuses its first
 * request and says so in a securitypolicyviolation event, which the page
 * hears (RnsClient._watchExchangeRefusal).
 */
const PagePolicy = {
    _header: undefined,   // the policy header; null when the page is served with none

    /** The Content-Security-Policy header the page is served with, or
     *  null. Rejects when its own server does not answer with a 2xx. */
    async header() {
        if (this._header !== undefined) return this._header;
        const started = Date.now();
        // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
        // No answer within 5 s is a §1 failure, said when the 5 s are up: a
        // fetch has no deadline, so a read its server never answers would
        // otherwise never be heard of. It decides nothing.
        const silence = setTimeout(() => console.error("[retichat] Too slow: this page's own server has not answered the read of its Content-Security-Policy in 5 s; nothing it decides is known until it does"), 5000);
        let resp;
        try {
            resp = await fetch(location.href, { cache: "no-store" });
        } finally {
            clearTimeout(silence);
        }
        resp.body?.cancel().catch(() => {});
        // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
        if (Date.now() - started > 5000) console.error(`[settings] Too slow: reading this page's Content-Security-Policy took ${Date.now() - started} ms (a late success is a failure)`);
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        this._header = resp.headers.get("content-security-policy");
        return this._header;
    },

    /** Settings: why the exchange at `exchangeUrl` cannot be saved, or null
     *  when it can (exchangeUrlRefusal, or a policy that cannot be read). */
    async exchangeRefusal(exchangeUrl) {
        let header;
        try {
            header = await this.header();
        } catch (e) {
            return `Could not check the exchange URL against this page's Content-Security-Policy: the page's own server did not answer (${e?.message || e}). Not saved.`;
        }
        const refusal = exchangeUrlRefusal(exchangeUrl, header, location.href);
        return refusal && `${refusal} Not saved.`;
    },

    /** At load (RnsClient._checkSavedExchange): why this page's policy
     *  blocks the saved exchange at `exchangeUrl` (exchangeUrlRefusal), or
     *  null when it does not. A policy that cannot be read decides nothing:
     *  null, and the console says the URL is used unchecked. */
    async blockedReason(exchangeUrl) {
        let header;
        try {
            header = await this.header();
        } catch (e) {
            console.warn(`[retichat] Could not read this page's Content-Security-Policy (${e?.message || e}): the saved exchange URL ${exchangeUrl} is used unchecked`);
            return null;
        }
        return exchangeUrlRefusal(exchangeUrl, header, location.href);
    },
};

/** What the page says where it shows the connection status while the saved
 *  exchange URL is blocked by its own policy (RnsClient status "blocked",
 *  App._applyStatusDot). */
const EXCHANGE_BLOCKED_NOTICE = "This exchange is blocked by the page's security policy; change it in Settings.";

// How long the status dot keeps pulsing after the session's last background
// work ends (App._applyBusy), so that the step from one kind to the next (a
// link's hello, then the run after it) does not stop the pulse and start it
// again.
const BUSY_LINGER_MS = 800;

/** Whether this device's announces carry its network stamp, which nodes of
 *  Reticulum 1.6.2 require of every announce (Reticulum-post
 *  RETICULUM_BEHAVIOUR.md §13.2). The stamp is made once in the background
 *  and kept with the identity (RnsClient._stampOwnDestination). Announces go
 *  without one until it is made, and it is announced as soon as it is. */
const SEND_ANNOUNCE_STAMP = true;

/** The network stamps kept here (sGet), each `{ destination, stamp }` in hex:
 *  this device's own, and its Distro Address's (RnsClient._keptStamp). */
const OWN_STAMP = "announce_stamp";
const DISTRO_STAMP = "distro_announce_stamp";

// =========================================================================
//  STORE — localStorage helpers
// =========================================================================
const PFX = "retichat_";
function sGet(k) { try { const r = localStorage.getItem(PFX+k); return r ? JSON.parse(r) : null; } catch(e) { return null; } }
// How long a stamp takes, said plainly (the max stamp setting, James,
// 2026-11-29): "under a second", "about 5 seconds", "about 3 minutes".
function stampTime(seconds) {
    if (!(seconds >= 1)) return "under a second";
    const whole = (n, unit) => `about ${n} ${unit}${n === 1 ? "" : "s"}`;
    if (seconds < 90) return whole(Math.round(seconds), "second");
    if (seconds < 5400) return whole(Math.round(seconds / 60), "minute");
    if (seconds < 172800) return whole(Math.round(seconds / 3600), "hour");
    return whole(Math.round(seconds / 86400), "day");
}
// How long a stamp's work has run, said plainly (LXMF_BEHAVIOUR.md §8.5):
// "4 seconds", "3 minutes", "2 hours". Never a countdown: however long it has
// run, the work still to come is on average the whole average again.
function stampElapsed(seconds) {
    const s = Math.max(0, Math.floor(seconds));
    const unit = (n, name) => `${n} ${name}${n === 1 ? "" : "s"}`;
    if (s < 120) return unit(s, "second");
    if (s < 7200) return unit(Math.floor(s / 60), "minute");
    return unit(Math.floor(s / 3600), "hour");
}
function sSet(k, v) { try { localStorage.setItem(PFX+k, JSON.stringify(v)); } catch(e) {} }
// sSet that answers whether storage kept the write (false: refused, a full
// localStorage), for stores that must say a refusal (lib/group_distro.js).
function sSetKept(k, v) { try { localStorage.setItem(PFX+k, JSON.stringify(v)); return true; } catch(e) { return false; } }

// =========================================================================
//  THE NETWORK'S LOG, NAMES AND STORE
// =========================================================================
/** lib/reticulum's and lib/lxmf's log lines, on the console as the app's
 *  own: debug lines only while the debug page asks for them. */
function rnsLog(level, message, details) {
    if (level === "debug" && !globalThis.RETICHAT_DEBUG) return;
    const say = level === "error" ? console.error : level === "warn" ? console.warn : console.log;
    if (details && Object.keys(details).length) say(`[rns] ${message}`, details);
    else say(`[rns] ${message}`);
}

/** The name hashes the endpoint's announces are told apart by. */
/** A reaction is at most this many bytes of UTF-8 (lib/reactions.js). */
const REACTION_CONTENT_MAX = 64;

const NAME_HASH = Object.freeze({
    delivery: toHex(nameHash("lxmf.delivery")),
    propagation: toHex(nameHash("lxmf.propagation")),
    rfedLink: toHex(nameHash("rfed.link")),
});

/**
 * Where lib/lxmf's client keeps what it remembers ({ get(key), set(key,
 * value) }): under the keys and in the forms the web client kept them in
 * before the switch, so a page reloaded across it keeps them. Its seen
 * hashes in "lxmf_seen" and the propagated messages it holds in
 * "propagated_held" (lists of hex, newest last, 2,000 each, as before); the
 * tickets senders gave in "outbound_tickets" ({source: [expires, ticket
 * hex]}); the delivery address's ratchets in "ratchets_<address>", RNS's
 * ratchet file as base64 (OwnRatchets); its propagation node in
 * "lxmf_node"; the record of its last announce (LXMF_BEHAVIOUR.md §4.1) in
 * "announce_record", beside the network stamp's "announce_stamp".
 */
function lxmfStore(ownDest) {
    return {
        async get(key) {
            switch (key) {
                case "lxmf.seen": return sGet("lxmf_seen");
                case "lxmf.held": return sGet("propagated_held");
                case "lxmf.tickets": {
                    const stored = sGet("outbound_tickets");
                    if (!stored || typeof stored !== "object") return null;
                    const now = Date.now() / 1000;
                    const out = {};
                    for (const [source, entry] of Object.entries(stored)) {
                        if (Array.isArray(entry) && entry[0] > now && typeof entry[1] === "string") out[source] = { expires: entry[0], ticket: entry[1] };
                    }
                    return out;
                }
                case "lxmf.ratchets": {
                    const blob = OwnRatchets.store(ownDest).load();
                    return blob ? toHex(asLibraryRatchetStore(blob)) : null;
                }
                case "lxmf.node": return sGet("lxmf_node");
                case "lxmf.announce_record": return sGet("announce_record");
                default: return sGet(`lxmf_${key}`);
            }
        },
        async set(key, value) {
            switch (key) {
                case "lxmf.seen": sSet("lxmf_seen", value); return;
                case "lxmf.held": sSet("propagated_held", value); return;
                case "lxmf.tickets": {
                    const out = {};
                    for (const [source, t] of Object.entries(value ?? {})) out[source] = [t.expires, t.ticket];
                    sSet("outbound_tickets", out);
                    return;
                }
                case "lxmf.ratchets": {
                    if (!OwnRatchets.store(ownDest).save(asStockRatchetFile(fromHex(value)))) throw new Error("the ratchets could not be stored (storage full?)");
                    return;
                }
                case "lxmf.node": sSet("lxmf_node", value); return;
                case "lxmf.announce_record": sSet("announce_record", value); return;
                default: sSet(`lxmf_${key}`, value);
            }
        },
    };
}

// Attachment bytes: IndexedDB, or this tab's memory when IndexedDB cannot be
// opened (lib/attachment_store.js). Never localStorage, which sSet above
// would fail silently on. A message record keeps only each attachment's
// {key, name, mime, size, sha256, field, stored}.
const Attachments = AttachmentStore.open();
// The object URLs the chat shows attachments through, revoked once their
// element has left the page (lib/object_urls.js; swept after each render).
const AttachmentUrls = new ObjectUrls();
/** Groups carry text only: every client's group relay (_performGroupRelay
 *  here, iOS GroupChatManager relay) forwards a message's content alone, so
 *  an attachment would never reach a member served through a relay. */
const GROUP_ATTACHMENT_REFUSAL = "Attachments can't be sent to a group: group messages that are relayed carry "
    + "text only, in every Retichat client, so some members would never get them. Send it in a direct chat.";

/** Delete the attachment bytes of message records that are going away (a
 *  conversation deleted, the oldest messages trimmed). A failed delete is
 *  reported, never swallowed. */
function discardAttachments(records) {
    const keys = keysOf(records);
    if (!keys.length) return;
    Attachments.remove(keys).then((failed) => {
        if (failed.length) console.error(`[attachments] ${failed.length} of ${keys.length} attachment(s) could not be deleted`);
    }, (e) => console.error("[attachments] deleting attachments failed:", e?.message || e));
}

// =========================================================================
//  OWN NAMES — LXMF-rust/DISPLAY_NAMES.md §1 and §6
//
//  Three independent names, all empty by default, none falling back to
//  another, and no placeholder ("Retichat Web"): unset means unset.
//    announce — Announce Display Name: public, in the lxmf.delivery announce
//               (device and distro).
//    message  — Message Display Name: field 0xD1 of messages, sent under the
//               name ledger (§4.1).
//    channel  — Channel Display Name: 0xD1 of channel posts (§4.2).
//  Each is cleaned (§3) when saved, so Settings shows exactly what goes out,
//  and a change takes effect at once, with no reconnect (§6).
// =========================================================================
const OwnNames = {
    announce: null,
    message: null,
    channel: null,
    _legacy: null,

    init() {
        // §3: the announce name is cleaned with the announce rules, so
        // "Anonymous Peer" (MeshChatX's and Columba's placeholder) is never
        // broadcast as a name: it is no name, as in LXMF-rust.
        this.announce = cleanAnnounceName(sGet("announceDisplayName"));
        this.channel = cleanDisplayName(sGet("channelDisplayName"));
        const message = sGet("messageDisplayName");
        const legacy = sGet("displayName");
        if (message === null && typeof legacy === "string") {
            // §5.4: the old display name becomes the Message Display Name.
            // Provisional until the node's config.json default is known
            // (finishMigration), which is dropped like "Retichat Web".
            this._legacy = legacy;
            this.message = migrateOwnDisplayName(legacy, null);
        } else {
            this.message = cleanDisplayName(message);
        }
    },

    /** §5.4: settle the legacy name once config.json has been read. The
     *  Settings field used to be pre-filled with "Retichat Web" or the
     *  node's default, so either one saved means nothing was typed. */
    finishMigration(configDefault) {
        if (this._legacy === null) return;
        this.message = migrateOwnDisplayName(this._legacy, configDefault);
        this._legacy = null;
        sSet("messageDisplayName", this.message ?? "");
        sSet("displayName", null);
    },

    setAnnounce(raw) {
        this.announce = cleanAnnounceName(raw ?? "");
        sSet("announceDisplayName", this.announce ?? "");
        RnsClient.applyAnnounceName();
        return this.announce;
    },

    setMessage(raw) {
        this.message = cleanDisplayName(raw ?? "");
        this._legacy = null;
        sSet("messageDisplayName", this.message ?? "");
        sSet("displayName", null);
        return this.message;
    },

    setChannel(raw) {
        this.channel = cleanDisplayName(raw ?? "");
        sSet("channelDisplayName", this.channel ?? "");
        return this.channel;
    },
};
OwnNames.init();

// The persistent name state of DISPLAY_NAMES.md §4.1, §4.2 and §5.1.
const nameStorage = { get: sGet, set: sSet };
const NameLedgerStore = new NameLedger(nameStorage);
const ChannelPostNamesStore = new ChannelPostNames(nameStorage);
const ChannelSenderNamesStore = new ChannelSenderNames(nameStorage);
// RFed SPEC §17.12 rule 5: per channel hash, the last membership action this
// device made or applied (lib/channel_sync.js), kept after a leave.
const ChannelMembershipStore = new ChannelMembership(nameStorage);
// What this device still owes its distro through the propagation node, each
// kept until the node proves it: the §17.12 membership message (the newest
// action per channel) and the §17.11 sent-copy (lib/distro_outbox.js).
const DistroOutboxStore = new DistroOutbox(nameStorage);
// Groups reached through the distro D (GROUPS-DISTRO-DESIGN.md;
// lib/group_distro.js): the known siblings of each D (§9.1), learned from the
// 0xFD of every D-signed sync this device accepts; the group messages held
// for a group not joined here yet (§6.5); the ids of invites the privacy
// filter dropped on the distro path (§6.3); and per D the groups the user
// left or declined there, carried in every group sync's `left` (§10.2).
// Each writes through storage that says when it refused a write, and a
// refusal is said and recorded (groupDistroRefused): what it did not keep
// lives in this page only. Until the review of 96fffd9 they wrote through
// sSet, which drops a refused write without a word.
const groupDistroStorage = { get: sGet, set: sSetKept };
const KnownSiblingsStore = new KnownSiblings(groupDistroStorage, { onRefused: groupDistroRefused });
const HeldGroupArrivalsStore = new HeldGroupArrivals(groupDistroStorage, { onRefused: groupDistroRefused });
const FilteredInvitesStore = new FilteredInvites(groupDistroStorage, { onRefused: groupDistroRefused });
const DistroLeftStore = new DistroLeftGroups(groupDistroStorage, { onRefused: groupDistroRefused });
/** A write of `key` (one of the four stores above) that storage refused:
 *  said, and recorded as a "group-distro-storage" Harness error. */
function groupDistroRefused(key, what) {
    console.warn(`[distro] ⚠️ Storage refused a write of ${key}: ${what} is kept by this page only, and is lost when it closes`);
    Harness.error("group-distro-storage", new Error(`storage refused a write of ${key}: ${what}`));
}

// =========================================================================
//  IDENTITY MANAGER
// =========================================================================
const ID_KEY = "identity_private_key";
// The identity is lib/reticulum's: making or loading one is asynchronous
// (WebCrypto). Its 64-byte private key is stored as before, as hex.
const IdMgr = {
    _id: null,
    get has() { return this._id !== null; },
    get id() { return this._id; },
    get hash() { return this._id ? this._id.hashHex : null; },
    get shortHash() { const h = this.hash; return h ? h.slice(0,12) : null; },
    get pubKey() { return this._id ? toHex(this._id.publicKey) : null; },
    get privKey() { return this._id ? toHex(this._id.privateKey) : null; },

    // Why the identity stored here could not be opened (load()), or null.
    loadError: null,

    /** Loads the identity stored here: true once it is loaded, false when
     *  none is stored. One stored that does not open, for any reason, is
     *  left exactly as it is (James, 2026-11-30: a load failure never
     *  erases or replaces a stored key): `loadError` says why, and App.start
     *  shows that in place of the welcome screen, whose Create and Import
     *  would write over it. */
    async load() {
        this.loadError = null;
        let stored;
        try {
            const raw = localStorage.getItem(PFX + ID_KEY);
            stored = raw === null ? null : JSON.parse(raw);
        } catch (e) {
            this.loadError = `what is stored here cannot be read (${e?.message || e})`;
            return false;
        }
        const opened = await openStoredKey(stored);
        if (opened.identity) { this._id = opened.identity; return true; }
        if (opened.why) this.loadError = opened.why;
        return false;
    },
    async create() {
        const previous = this._id;
        this._id = await Identity.create();
        sSet(ID_KEY, toHex(this._id.privateKey));
        this._dropRatchets(previous);
        return this._id;
    },
    async importHex(hex) {
        const previous = this._id;
        this._id = await Identity.fromPrivateKey(fromHex(hex));
        sSet(ID_KEY, hex);
        this._dropRatchets(previous);
        return this._id;
    },
    forget() {
        const previous = this._id;
        this._id = null;
        sSet(ID_KEY, null);
        this._dropRatchets(previous);
    },
    /** The stored ratchets go with the identity they were kept for
     *  (OwnRatchets, PeerRatchets): when it is forgotten or replaced by
     *  another, not when the same one is imported again. */
    _dropRatchets(previous) {
        if (!previous || (this._id && equal(this._id.hash, previous.hash))) return;
        OwnRatchets.forget(addressHexOf(previous.publicKey, "lxmf.delivery"));
        PeerRatchets.forget();
    },
};

function ownLxmfDestinationHash() {
    return IdMgr.has ? addressHexOf(IdMgr.id.publicKey, "lxmf.delivery") : null;
}

/**
 * Which group messages this client processes: iOS groupMessagePolicy
 * (ChatRepository.swift:3066-3070) and Android DeliveryPolicy.groupMessage,
 * under James's group model (2026-10-01, verbatim): "There are no
 * membership changes for a group. One person starts the group with the
 * membership list. Each person can accept or reject. And each person can
 * leave at any time. Once the group is rejected/left, that person cannot
 * rejoin." Only an invite asks the privacy filter; everything else here
 * holds with the filter on or off (on the web it is off unless the user
 * turns it on, PrivacyFilter.init).
 *   - An invite: when its source passes the privacy filter (`sourceAllowed`:
 *     PrivacyFilter.allows: an allowlisted contact while the filter is on;
 *     anyone while it is off, and the user then accepts or declines), and
 *     never for a group the user declined or left (`groupClosed`:
 *     GroupStore.isClosed), from anyone. An invite for a group held here
 *     changes nobody's membership (_handleGroupMessage): the member list is
 *     the one the creator's first invite brought, fixed.
 *   - A plain group message (no action): when the group is held here,
 *     whoever sent it (James, 2026-09-30, as iOS keeps it).
 *   - accept and leave: about the member that sends it, and nobody else.
 *     Counted when the group is held here (pending or active), the packet's
 *     own source is on its member list and has not left (`sourceStatus`
 *     "invited" or "accepted"), and the message names nobody else
 *     (`namesOther` false: no GROUP_SENDER, or the source's own). No client
 *     relays an accept or a leave (iOS GroupChatManager.sendAccept /
 *     sendLeave, Android GroupChatManager.sendAccept, this page's
 *     sendGroupAccept / sendGroupLeave each send the member's own, with
 *     GROUP_SENDER the member), so one about anyone else is never genuine.
 *     A hash that is not on the list is no member and never becomes one;
 *     a member that left has left for good, and its later accept is
 *     dropped. A member's decline is its leave (the same message: James,
 *     2026-10-02, App._quitGroup), from a member still "invited": it
 *     counts as any leave does, and is as final. A member listed in a
 *     group the user has not accepted yet is
 *     allowed nothing by its accept (the user's accept allows the members,
 *     _acceptGroupInvite), but it is recorded: the group's messages fan out
 *     to accepted members only (_dispatchGroupMessage), and nobody sends it
 *     again once the user accepts.
 *   - relay_req (GROUP_ACTIONS_THAT_RELAY), the one action that makes this
 *     client transmit for someone: only for a group the user has joined
 *     (active), and only from a member that accepted it (`sourceStatus`
 *     "accepted").
 *   - status (RFed-spec Group.md, "Member statuses and keys", James
 *     2026-10-06): the creator's answer to the user's accept, carrying the
 *     other members' own accepts and leaves. Only from the group's creator
 *     (`sourceIsCreator`: the invite's authenticated source, which
 *     GroupStore keeps with the group), only for a group the user has
 *     joined (active), and only when its signature shows the creator sent
 *     it (`proven`; the creator's key is held, as every member's is when the
 *     user accepts). Whether the creator has left decides nothing: it is a
 *     carrier, every element is checked on its own (_takeGroupStatuses).
 *   - Any other action (relay_done, an action this client does not know):
 *     only from a source the group trusts (groupTrustsSource: a current
 *     member of a group the user has joined).
 * Every rule above that turns on who the source is needs the source to be
 * the one that signed the message (`signature`, the LXMF signature check,
 * the record's signatureState). The source field is not authenticated by
 * itself: anyone who knows a group id and a member's hash can put that hash
 * there, and the LXMF client keeps a message whose signature fails, as the
 * reference and the phones keep it. So:
 *   - "invalid" (the source's key is held here and does not verify the
 *     message): it is not the source's, and no group action is taken from
 *     it, an invite included. A plain message is still kept, as a DM with
 *     an invalid signature is, and speaks only for its source
 *     (PrivacyFilter.groupMember).
 *   - "unknown" (no key for the source here yet, and none carried that
 *     binds: an accept or leave carries its sender's own key, and
 *     RnsClient._recordOf checks it under that key when none is held, so a
 *     message that carries one is "validated" or "invalid", never
 *     "unknown"): an invite is taken (the inviter's key travels in one of
 *     the invite's own messages, and the filter decides by source, as on
 *     the phones). An accept or a leave passes this rule and is counted
 *     until the switch (GROUP_ENTRIES_IN_RETICHAT_FIELD, around 2026-10-26),
 *     as the phones count it (statusChangeVerdict; James, 2026-10-06); from
 *     the switch the handler holds it until the source's key is held,
 *     checks the signature then, and counts it only if it verifies
 *     (_holdGroupStatusChange). A pending group's
 *     members' keys arrive one per invite message (each client sends one
 *     per member, sendGroupInvites, iOS GroupChatManager.sendInvites), and
 *     a member's accept can come first, both fetched from the propagation
 *     node in one batch. A relay request, and any other action, is not
 *     taken: it comes only from a member of a joined group, and the user's
 *     accept (or the creation) waited for every member's key.
 *   - null: not checked yet. The router's first look (acceptsSource) reads
 *     only the source and the group id and action; its second look and the
 *     handler pass the signature.
 * Until 2026-10-01 a source the privacy filter passed (with the filter off,
 * anyone) could accept or leave in any member's name and have this client
 * relay, and its accept naming a hash not on the list made that hash a
 * member, allowlisted; a later invite for a held group merged its list in.
 * Until later that day a forged source (an invalid signature) could still
 * accept, leave for good, or have this client relay in a member's name.
 * @param {string|null} groupAction  GROUP_ACTION; null for a plain message
 * @param {boolean} sourceAllowed  the packet's source passes the privacy
 *   filter (PrivacyFilter.allows); asked of an invite only
 * @param {"active"|"pending"|null} groupStatus  the group as held here;
 *   null when it is not held
 * @param {string|undefined} sourceStatus  the source's status in that
 *   group's member list: "invited", "accepted" or "left"; undefined when it
 *   is not on the list (or the group is not held)
 * @param {boolean} namesOther  the message names a member other than its
 *   source (GROUP_SENDER)
 * @param {boolean} groupClosed  the user declined or left this group
 *   (GroupStore.isClosed)
 * @param {"validated"|"unknown"|"invalid"|null} signature  the message's
 *   signature check (the record's signatureState); null when not checked yet
 * @param {boolean} sourceIsCreator  the packet's source is the group's
 *   creator, the invite's source (GroupStore: `creator`); asked of a
 *   `status` only. False for a group whose creator is not recorded (one held
 *   before 2026-10-06).
 * The source is the LXMF source of the packet, never GROUP_SENDER.
 */
function shouldProcessGroupMessage(groupAction, sourceAllowed, groupStatus, sourceStatus, namesOther, groupClosed, signature = null, sourceIsCreator = false) {
    const forged = signature === "invalid";
    const proven = signature === "validated" || signature === null;
    if (groupAction === "invite") return sourceAllowed && !groupClosed && !forged;
    if (!groupStatus) return false;
    // A plain post for a held group: any source's (James, 2026-09-30), but
    // never a forged one (GROUPS-DISTRO-DESIGN.md §6.3, on both paths and
    // in every group). Until 2026-10-10 a forged post was kept and shown as
    // the member it claimed, and through a distro anyone can reach every
    // device of the user with one.
    if (!groupAction) return !forged;
    if (GROUP_ACTIONS_THAT_RELAY.has(groupAction)) return groupStatus === "active" && sourceStatus === "accepted" && proven;
    if (groupAction === "accept" || groupAction === "leave") {
        return (sourceStatus === "invited" || sourceStatus === "accepted") && !namesOther && !forged;
    }
    if (groupAction === "status") return groupStatus === "active" && sourceIsCreator === true && proven;
    return groupTrustsSource(groupStatus, sourceStatus) && proven;
}

/**
 * Whose word a group message's GROUP_SENDER is taken on: a current member
 * (invited or accepted, not left) of a group the user has joined (active).
 * Such a member relays a member's post with GROUP_SENDER its author
 * (_performGroupRelay, and the phones' performRelay), so its GROUP_SENDER
 * names the author of a plain message, or of the message a relay request
 * asks this client to relay, when that author is on the member list
 * (PrivacyFilter.groupMember), and only when the message's signature shows
 * the member sent it (validated). Anyone else's message is its own, whatever
 * GROUP_SENDER it carries: a stranger's, a member's of a group the user
 * has not accepted, an allowlisted contact's that is no member, and one
 * whose signature does not show its source sent it. It
 * also takes the group actions this client has no rule of its own for
 * (shouldProcessGroupMessage). The privacy filter is not asked: until
 * 2026-10-01 any source it passed was trusted, so with the filter off a
 * stranger's post naming a member was shown as that member's.
 */
function groupTrustsSource(groupStatus, sourceStatus) {
    return groupStatus === "active" && (sourceStatus === "invited" || sourceStatus === "accepted");
}

/**
 * The group actions that make this client transmit on someone's behalf:
 * relay_req, whose handler (_performGroupRelay) sends the requester's
 * message to every accepted member and a relay_done back. No other action
 * sends anything for anyone (an invite, accept, leave or relay_done only
 * records, and a plain message is only stored). Taken only from a member
 * that accepted a group the user has joined (shouldProcessGroupMessage),
 * and _performGroupRelay refuses a group that is not joined again itself.
 */
const GROUP_ACTIONS_THAT_RELAY = new Set(["relay_req"]);

// =========================================================================
//  CONTACT STORE — the peers this client holds a row for
//
//  A row is either a contact (listed) or a hidden row (`hidden: true`).
//  A contact exists only because the user added it (James, 2026-10-02:
//  "prevent adding contacts that aren't explicitly added"): Add Contact,
//  New Conversation (a typed or pasted hash, lxmf:// or lxma:// link), or
//  "Add contact" on a conversation's contact-info sheet, all through
//  App._addContact, the one caller of add() (and RetichatTest.addPeer
//  standing in for the user). Every other peer gets a hidden row, holding
//  what the client learned about it: a group member's or channel poster's
//  public key, the names DISPLAY_NAMES.md §5.1 stores for any sender (so
//  group labels, member lists and system notices can name them, as iOS and
//  Android keep a plain contact row), and the sender of a DM or a distro
//  message, and the recipient of a distro sent copy. Group members and
//  channel posters are accepted by association, never listed. A row stored
//  before the flag existed (no `hidden` key) stays a contact: nothing
//  demotes the rows older builds listed by themselves (James, 2026-10-02:
//  "You don't need to clean up anything").
//
//  CONTACTS AND CONVERSATIONS. The contacts (listed()) are what the
//  surfaces that offer contacts show: the New Conversation list and the
//  group picker. The chat list (chats()) shows every contact, with "Tap to
//  chat" until there is a message (iOS createDirectChat, Android
//  getOrCreateDirectChat: a chat with an empty preview), placed and dated
//  by when the user made it a contact, which no announce changes; every hidden
//  row with a DM conversation (MsgStore records), with its preview, as iOS
//  and Android show the chat of a sender they accepted without making it a
//  contact. Such a conversation's contact-info sheet offers "Add contact".
//
//  Separately, a row is `allowlisted` or not: iOS ContactEntity.isAllowlisted,
//  Android ContactEntity.isAllowlisted. The privacy filter (PrivacyFilter)
//  keeps direct messages and group invites only from allowlisted rows. The
//  user allowlists a peer by adding it (Add Contact, New Conversation, an
//  lxma:// link), by sending it a DM, by creating or accepting a group with
//  it, and by its own accept, as a member on the list of a group the user
//  has accepted (allow(); James's group model, shouldProcessGroupMessage:
//  nothing adds a member, so nobody else is allowlisted by an accept). An
//  invite allows nobody until the user accepts it: until 2026-10-01 an
//  allowlisted contact's invite allowlisted every co-member it listed with
//  its key as it arrived.
//  A row a DM created while the filter was off, a distro sender's and a
//  distro sent-copy recipient's are hidden and not allowlisted, as iOS and
//  Android make a plain row for them (ensureContact). Listing and
//  allowlisting are independent: allowlisting never lists a row (a group
//  member is allowlisted and stays hidden, and so does a sender the user
//  writes back to), and a contact is allowlisted because adding it allows it.
//  Deleting a hidden row's conversation takes its allowlisting away unless
//  a group the user has joined lists it (App._deleteContact, disallow()):
//  with the conversation gone the row shows nowhere, so nothing else could.
// =========================================================================
const ContactStore = {
    _contacts: new Map(),
    _listeners: [],

    /**
     * Contacts hold the names of DISPLAY_NAMES.md §5.1: localName (the
     * user's own), messageName (from 0xD1, with messageNameAt, the LXMF
     * timestamp of the message that last set or cleared it), announceName
     * (from the contact's announce) and legacyName (migrated, origin
     * unknown). None is ever a placeholder; the label on screen is resolved
     * by name(). Records stored before 2026-09-27 had one displayName plus
     * nameCustomized, and the first three-slot build had no legacyName; both
     * are migrated as they load (§5.4).
     *
     * Rows stored before the privacy filter (2026-09-30) have no
     * `allowlisted`: a listed row becomes allowlisted, as Android's
     * migration allowlisted every existing contact (NamesMigration.kt:30-35,
     * the `1` of :99-106), so turning the filter on does not silently drop
     * the user's own contacts. A hidden row (a group member's, a channel
     * poster's, a name-only one) does not: it was never a contact.
     *
     * Members of groups the user already held are allowlisted by a second,
     * one-time step once the groups and this device's hash are loaded
     * (allowHeldGroupMembers, from App.start).
     */
    init() {
        const data = sGet("contacts_v2");
        let migrated = false;
        // §5.4, once: rows migrated before the old web announce suffix was
        // a rule (2026-09-30) lose it too (migrateContact ownHashSuffixPass).
        // Once only, so a name typed afterwards is never touched.
        const ownHashSuffixPass = sGet("ownHashSuffixStripped") !== true;
        if (Array.isArray(data)) for (const stored of data) {
            const c = migrateContact(stored, { ownHashSuffixPass });
            if (ownHashSuffixPass && ["localName", "announceName", "legacyName"].some((k) => c[k] !== stored[k] && k in stored)) migrated = true;
            if ("displayName" in stored || "nameCustomized" in stored || !("localName" in stored) || !("legacyName" in stored)) migrated = true;
            if (!("allowlisted" in stored)) {
                c.allowlisted = !c.hidden && !c.nameOnly;
                migrated = true;
            }
            this._contacts.set(c.destHash, c);
        }
        if (migrated) this._save();
        if (ownHashSuffixPass) sSet("ownHashSuffixStripped", true);
    },

    onChange(fn) { this._listeners.push(fn); fn(this.getAll()); },
    _notify() { const all = this.getAll(); this._listeners.forEach(fn => fn(all)); },

    /** Add a contact by destination hash: the user's own act, and only
     *  that (App._addContact is its one caller). Returns the contact.
     *  Adding one that exists keeps everything it holds, names, key and
     *  allowlisting included, and lists a hidden row. It does not
     *  allowlist: a peer the user adds is also passed to allow(). */
    add(destHash, isDistro = false, publicKey = null) {
        return this._put(destHash, isDistro, publicKey, false);
    },

    /** iOS ensureAllowlistedContact (ChatRepository.swift:2984-3000),
     *  Android ensureAllowlistedContact (ChatRepository.kt:277-285): the
     *  privacy filter lets `destHash`'s DMs and invites through from now on.
     *  A peer with no row gets a hidden one (keep), and a name-only row is
     *  one no longer. Listing is left as it is. Returns the row. */
    allow(destHash) {
        const c = this.keep(destHash);
        if (c.allowlisted !== true) {
            c.allowlisted = true;
            this._save();
        }
        return c;
    },

    /** Whether the user allowlisted `destHash` (allow()). */
    allowlisted(destHash) { return this._contacts.get(destHash)?.allowlisted === true; },

    /** Undo allow() for `destHash`: the privacy filter keeps its DMs and
     *  invites out again. The row stays, with its listing, key and names.
     *  Only App._deleteContact calls it, for a conversation's hidden row
     *  whose allowlisting no group the user has joined vouches for. */
    disallow(destHash) {
        const c = this._contacts.get(destHash);
        if (c?.allowlisted === true) {
            c.allowlisted = false;
            this._save();
        }
    },

    /**
     * One-time step of the privacy filter's migration, under James's group
     * trust rule (2026-10-01: "If the invite is accepted, the other group
     * members are considered allowed"): every member of every group the
     * user holds as active (created or accepted) passes the privacy filter,
     * as the phones allowlisted every member when the user created or
     * accepted the group (iOS createGroupChat, ChatRepository.swift
     * :2532-2536, and acceptGroupInvite, :1543-1548, both through
     * ensureAllowlistedContact; Android allowlisted every contact row in
     * NamesMigration.kt). Without it, a member of a group held before the
     * filter could no longer send a DM here, where a phone in the same
     * group still takes it. Since the filter, _acceptGroupInvite and group
     * creation do this as they happen.
     *
     * Each member is allowed as allow() allows it (iOS
     * ensureAllowlistedContact): a row of any kind is allowlisted, hidden,
     * listed or name-only (the name-only mark goes), and a member with no
     * row gets a hidden one. Listing is left as it is. A pending group's
     * members are not touched: the user has not accepted it. `ownHashes`
     * are this device's own hashes (and its distro's), never a contact; a
     * member that is no destination hash is skipped.
     *
     * Runs once, for every user, whether or not the first step (listed rows,
     * init()) ran in an earlier build: `groupMembersAllowlisted` records it
     * (as 2), so a later run never allowlists a member the user met after
     * it. The narrower first version (23af39f, 2026-09-30: hidden rows only)
     * recorded `true`, which is not this marker, so it runs again for anyone
     * who ran that one. Returns how many members it allowed that were not
     * allowed before.
     */
    allowHeldGroupMembers(groups, ownHashes = []) {
        const done = 2;   // this version's marker; 23af39f's was `true`
        if (sGet("groupMembersAllowlisted") === done) return 0;
        const own = new Set(ownHashes.filter(Boolean).map((h) => String(h).toLowerCase()));
        let allowed = 0;
        let changed = false;
        for (const g of groups) {
            if (g.groupStatus !== "active") continue;
            for (const raw of g.members.keys()) {
                const hash = String(raw).toLowerCase();
                if (own.has(hash) || !/^[0-9a-f]{32}$/.test(hash)) continue;
                let c = this._contacts.get(hash);
                if (!c) {
                    c = this._row(hash, null, true, false);
                    this._contacts.set(hash, c);
                    PeerRatchets.rowAdded(hash);
                    changed = true;
                }
                if (c.nameOnly) { c.nameOnly = false; changed = true; }
                if (c.allowlisted !== true) {
                    c.allowlisted = true;
                    allowed++;
                    changed = true;
                }
            }
        }
        if (changed) { this._save(); this._notify(); }
        sSet("groupMembersAllowlisted", done);
        return allowed;
    },

    /** The row for a peer the user has not added (a group member, a channel
     *  poster, the sender of a DM or a distro message, a distro sent copy's
     *  recipient): created hidden when there is none, returned as it is
     *  when there is one, a contact staying a contact. Returns the row.
     *
     *  `nameOnly` marks a row created only to hold the name of a group
     *  sender the client had no row for (_handleGroupMessage). Until
     *  2026-09-30 such a row was the one row that never vouched for an
     *  invite; invites now need an allowlisted source (PrivacyFilter.allows),
     *  which a name-only row never is until allow() clears the mark. Keeping
     *  it for any other reason (its key as a member, a channel post, a send
     *  to it), or adding it, clears the mark, as those paths always created
     *  a row. */
    keep(destHash, publicKey = null, nameOnly = false) {
        const existing = this.get(destHash);
        if (!existing) return this._put(destHash, false, publicKey, true, nameOnly);
        if (existing.nameOnly && !nameOnly) {
            existing.nameOnly = false;
            this._save();
        }
        return existing;
    },

    _put(destHash, isDistro, publicKey, hidden, nameOnly = false) {
        destHash = destHash.toLowerCase().replace(/[^0-9a-f]/g, "");
        if (destHash.length !== 32) throw new Error("Destination hash must be exactly 32 hex characters");
        const contact = this._row(destHash, publicKey, hidden, nameOnly, isDistro);
        this._contacts.set(destHash, contact);
        this._save();
        // the ratchet it announced before it had a row, kept from now on
        PeerRatchets.rowAdded(destHash);
        this._notify();
        return contact;
    },

    /** The row _put stores for `destHash` (32 lowercase hex): what an
     *  existing row holds, names, key and allowlisting included, with the
     *  given listing; nothing is stored.
     *
     *  `listedAt` is when the row became a contact: the time its chat was
     *  made, which places and dates the chat until it has a message (iOS
     *  ensureChat, Android getOrCreateDirectChat's createdAt). Listing a row
     *  that was hidden, or none, sets it; a contact keeps its own. A row
     *  listed before 2026-10-24 has none, and its chat goes by addedAt. */
    _row(destHash, publicKey, hidden, nameOnly = false, isDistro = false) {
        const existing = this._contacts.get(destHash);
        const wasListed = !!existing && !existing.hidden;
        return {
            destHash,
            localName: existing?.localName ?? null,
            messageName: existing?.messageName ?? null,
            messageNameAt: existing?.messageNameAt ?? null,
            announceName: existing?.announceName ?? null,
            legacyName: existing?.legacyName ?? null,
            publicKey: existing?.publicKey ?? publicKey,
            addedAt: existing?.addedAt ?? Date.now(),
            lastSeen: existing?.lastSeen ?? 0,
            reachable: existing?.reachable ?? null,
            isDistro: existing?.isDistro ?? isDistro,
            hidden,
            nameOnly,
            allowlisted: existing?.allowlisted === true,
            listedAt: hidden || wasListed ? (existing?.listedAt ?? null) : Date.now(),
        };
    },

    /** Update contact info from an announce (announce name, distro flag,
     *  public key): the endpoint's announce event (lib/reticulum). The
     *  announce name is replaced on every announce, and cleared by one that
     *  carries none (§5.1). */
    updateFromAnnounce(destHash, announce) {
        const c = this._contacts.get(destHash);
        if (!c) return;

        // The name as the web client reads it (LXMF_BEHAVIOUR.md §4.1):
        // bin or str, cleaned (DISPLAY_NAMES.md §3); §5.4: a web client
        // older than 2026-09-23 still announces its name with " (" + its own
        // hash's first 12 hex + ")"; that goes.
        const read = readDeliveryAppData(announce.appData, { address: fromHex(destHash) });
        c.announceName = read.displayName;
        // §5.1: an announce carrying a name replaces a migrated legacyName.
        if (c.announceName !== null) c.legacyName = null;
        // The lxmf.delivery announce is the source of truth for "distro"
        // (RFed SPEC §17.10): its mark 0xD0 in element 2.
        // No app_data says nothing, so leave the flag as it is.
        if (announce.appData && announce.appData.length > 0) {
            c.isDistro = read.distro;
        }
        if (!c.publicKey && announce.publicKey) {
            c.publicKey = toHex(announce.publicKey);
        }
        c.lastSeen = Date.now();
        this._save();
        this._notify();
    },

    /** A contact the user has: a listed row, not a hidden one. */
    isContact(destHash) {
        const c = this._contacts.get(destHash);
        return !!c && !c.hidden;
    },

    /** Any row, hidden or listed: a peer this client knows (its key, its
     *  names). */
    known(destHash) { return this._contacts.has(destHash); },

    /** The label every surface shows for `destHash` (§5.3):
     *  localName ?? messageName ?? announceName ?? 8-hex short hash. */
    name(destHash) { return contactName(this._contacts.get(destHash), destHash); },

    /** The name the contact provides, ignoring the user's own (§5.3 without
     *  localName): what the rename field falls back to when left empty. */
    providedName(destHash) {
        const c = this._contacts.get(destHash);
        return c?.messageName ?? c?.announceName ?? c?.legacyName ?? shortHash(destHash);
    },

    /** The user's own name for a contact (§5.1). Cleaned; an empty value
     *  clears it, so the provided name shows again. */
    setLocalName(destHash, raw) {
        const c = this._contacts.get(destHash);
        if (!c) return null;
        c.localName = cleanDisplayName(raw ?? "");
        this._save();
        this._notify();
        return c.localName;
    },

    /** Apply a received 0xD1 to the row's messageName under the §5.2 table
     *  and order rule: only from a message whose LXMF `timestamp` (seconds)
     *  is newer than messageNameAt, which an accepted one advances, a repeat
     *  included; accepting one drops legacyName (§5.1). Only rows that
     *  exist: a sender with none gets one (keep) where its message is
     *  processed. Returns true when the shown name may have changed. */
    acceptMessageName(destHash, field, signatureState, timestamp) {
        const c = this._contacts.get(destHash);
        if (!c) return false;
        const next = acceptMessageNameAt(c, field, signatureState, timestamp);
        if (next === null) return false;
        const changed = next.messageName !== (c.messageName ?? null) || (c.legacyName ?? null) !== null;
        Object.assign(c, next);
        this._save();
        if (changed) this._notify();
        return changed;
    },

    setReachable(destHash, reachable) {
        const c = this._contacts.get(destHash);
        if (c) { c.reachable = reachable; this._save(); }
    },

    /** Seconds to wait before propagating: 0 for distro, 5 for online/unknown, 1 for offline. */
    propagationDelay(destHash) {
        const c = this._contacts.get(destHash);
        if (c?.isDistro) return 0; // distro always goes via propagation immediately
        return (c && c.reachable === false) ? 1 : 5;
    },

    /** Reset all contacts' propagation timers to 5s (unknown state). */
    resetPropagationTimers() {
        for (const c of this._contacts.values()) {
            c.reachable = null;
        }
        this._save();
    },

    /** Bump lastSeen without triggering a re-render (caller handles that). */
    touch(destHash) {
        const c = this._contacts.get(destHash);
        if (c) { c.lastSeen = Date.now(); this._save(); }
    },

    remove(destHash) {
        this._contacts.delete(destHash);
        this._save();
        this._notify();
    },

    get(destHash) { return this._contacts.get(destHash) ?? null; },
    /** Every row, hidden ones included: for work over stored conversations. */
    getAll() { return [...this._contacts.values()].sort((a,b) => b.lastSeen - a.lastSeen); },
    /** The user's contacts, for the surfaces that offer contacts (the New
     *  Conversation list, the group picker): hidden rows are left out, a
     *  conversation with one included. */
    listed() { return this.getAll().filter(c => !c.hidden); },
    /** The rows the chat list shows: every contact, and every hidden row
     *  with a DM conversation (`hasConversation(destHash)`: MsgStore holds
     *  records for it). A hidden row with none (a group member, a channel
     *  poster) is not shown. */
    chats(hasConversation) { return this.getAll().filter(c => !c.hidden || hasConversation(c.destHash)); },

    _save() { sSet("contacts_v2", [...this._contacts.values()]); },
};
ContactStore.init();

/**
 * The keys LXMF signatures are checked against (DISPLAY_NAMES.md §7): this
 * client's own device and distro identities, and every contact's stored
 * public key, but only a key that produces its hash as an lxmf.delivery
 * address, so a key pasted or learned under the wrong hash never validates
 * anything. Given to the endpoint (RnsClient._rememberLxmfKeys), where
 * lib/lxmf looks a message's source up: one it does not hold is "source
 * unknown".
 */
function lxmfKeysToRemember() {
    const keys = [];
    if (IdMgr.has) keys.push(IdMgr.id.publicKey);
    if (DistroManager.has) keys.push(DistroManager.identity.publicKey);
    for (const contact of ContactStore.getAll()) {
        const publicKey = contact?.publicKey;
        if (!publicKey || !/^[0-9a-f]{128}$/i.test(publicKey)) continue;
        const bytes = fromHex(publicKey.toLowerCase());
        if (addressHexOf(bytes, "lxmf.delivery") === contact.destHash) keys.push(bytes);
    }
    return keys;
}

// =========================================================================
//  HARNESS — in-memory observation surface for headless E2E drivers.
//  Never used by the UI; exists so tests never scrape the DOM or localStorage.
// =========================================================================
const Harness = {
    inbox: [],
    events: [],
    errors: [],
    _readyResolve: null,
    ready: null,

    recordInbound(peerHash, msg) {
        this.inbox.push({
            peerHash,
            srcHash: msg.srcHash ?? peerHash,
            content: msg.content ?? "",
            via: msg.via ?? "direct",
            timestamp: msg.timestamp,
            id: msg.id,
            // The LXMF message hash (lowercase hex), so a stage finds a
            // captionless message by what its sender printed.
            lxmfHash: msg.lxmfHash ?? null,
        });
        if (this.inbox.length > 500) this.inbox.splice(0, this.inbox.length - 500);
        this.event("rx", { via: msg.via ?? "direct", src: (msg.srcHash ?? peerHash).slice(0, 12), content: (msg.content ?? "").slice(0, 80) });
    },

    event(kind, detail) {
        this.events.push({ t: Date.now(), kind, detail });
        if (this.events.length > 2000) this.events.splice(0, this.events.length - 2000);
    },

    error(where, e) {
        this.errors.push({ t: Date.now(), where, message: e?.message ?? String(e) });
        this.event("error", { where, message: e?.message ?? String(e) });
    },

    /** Resolves once the RNS interface is registered and LXMF is listening. */
    markReady() { if (this._readyResolve) { this._readyResolve(); this._readyResolve = null; } },

    /** True once a message matching `marker` has arrived, optionally via a path. */
    received(marker, via) {
        return this.inbox.some(m => m.content.includes(marker) && (!via || m.via === via));
    },
};
Harness.ready = new Promise(resolve => { Harness._readyResolve = resolve; });
// The harness the page tests read (in the session's worker, its records go
// to the tabs: SessionWorker).
if (!IN_SESSION_WORKER) window.Harness = Harness;

// =========================================================================
//  MESSAGE STORE
// =========================================================================
const MsgStore = {
    // Called with the records a trim or a remove drops, so their attachment
    // bytes go with them (discardAttachments, wired after the stores).
    onDiscard: null,
    get(hash) { return sGet("msg_"+hash) ?? []; },
    /** Store `msg` in conversation order (lib/message_order.js: by
     *  timestamp, then arrival, as iOS and Android list a conversation), so
     *  a message pulled late sits among the messages of its time. Past 500
     *  the records that arrived first go, wherever they are listed, never
     *  one that just arrived older than everything held. Returns the stored
     *  record. */
    add(hash, msg) {
        const msgs = this.get(hash);
        const stored = { id: Date.now().toString(36)+Math.random().toString(36).slice(2,8), timestamp: Date.now(), ...msg };
        const dropped = addInOrder(msgs, stored, 500);
        if (dropped.length) this.onDiscard?.(dropped);
        sSet("msg_"+hash, msgs);
        // In-memory mirror so headless harnesses can assert without reparsing localStorage.
        if (stored.dir === "in") Harness.recordInbound(hash, stored);
        return stored;
    },
    updateStatus(hash, msgId, newStatus) {
        const msgs = this.get(hash);
        const m = msgs.find(x => x.id === msgId);
        if (m) { m.status = newStatus; sSet("msg_"+hash, msgs); }
        return m;
    },
    /** Merge `changes` (status, waitFor, …) into a stored message and persist it. */
    update(hash, msgId, changes) {
        const msgs = this.get(hash);
        const m = msgs.find(x => x.id === msgId);
        if (m) { Object.assign(m, changes); sSet("msg_"+hash, msgs); }
        return m;
    },
    remove(hash) {
        this.onDiscard?.(this.get(hash));
        sSet("msg_"+hash, []);
    },
    preview(hash) {
        const msgs = this.get(hash);
        if (!msgs.length) return null;
        const last = msgs[msgs.length-1];
        return (last.dir === "out" ? "You: " : "") + (last.content?.slice(0,60) || attachmentPreview(last));
    },
};

/** What a distro message shows with neither text nor an attachment to show:
 *  a §17.11 sent-copy of a message that carried only attachments (copies are
 *  text only), or one whose attachments this client cannot read. iOS's words
 *  (RfedDistroClient.swift DistroMessageStore.unavailablePlaceholder). */
const DISTRO_ATTACHMENT_PLACEHOLDER = "[Attachment not available via the distro address]";

/** A captionless attachment's line in the chat list: "📎 name". */
function attachmentPreview(m) {
    const first = m?.attachments?.[0];
    if (!first) return "";
    const more = m.attachments.length > 1 ? ` +${m.attachments.length - 1}` : "";
    return `📎 ${first.name}${more}`;
}

// =========================================================================
//  DISTRO DEDUPE
//
//  A distro blob reaches this device on more than one path, and nothing
//  upstream guarantees it arrives once:
//    * a /lxmf/delivery push on rfed.link (RFed.md §3.4),
//    * the /distro/pull the run after a hello makes when its answer lists
//      something waiting under the distro (RFed.md §3.2, §5.4),
//    * a fresh fanout whenever an RFed node re-ingests the same blob from a
//      federation peer (the blob store dedupes, the fanout does not).
//  All of them carry the same LXMF message, so we key on the message itself —
//  (source hash, LXMF timestamp) — rather than on the bytes, which differ
//  between the live and PULL framings. The keys are persisted because a
//  reload must not re-admit blobs still sitting in a node's deferred queue.
// =========================================================================
const DistroSeen = {
    _keys: new Set(),
    _order: [],
    LIMIT: 500,

    init() {
        const stored = sGet("distro_seen");
        if (Array.isArray(stored)) {
            this._order = stored.slice(-this.LIMIT);
            this._keys = new Set(this._order);
        }
    },

    /** True if `key` has been handled before. Records it either way. */
    check(key) {
        if (this._keys.has(key)) return true;
        this._keys.add(key);
        this._order.push(key);
        if (this._order.length > this.LIMIT) {
            for (const k of this._order.splice(0, this._order.length - this.LIMIT)) {
                this._keys.delete(k);
            }
        }
        sSet("distro_seen", this._order);
        return false;
    },

    /** Un-record `key`: the blob was dropped, not kept, so a later copy of it
     *  is judged again rather than answered "already held". */
    forget(key) {
        if (!this._keys.delete(key)) return;
        this._order = this._order.filter(k => k !== key);
        sSet("distro_seen", this._order);
    },

    clear() { this._keys.clear(); this._order = []; sSet("distro_seen", []); },
};
DistroSeen.init();

// =========================================================================
//  LXMF MESSAGE DEDUPE
//
//  A DM whose direct delivery is not proved in time is also propagated, and
//  since 2026-09-24 the propagated copy is the same LXMF message — same
//  timestamp, title, content and fields, so the same message hash — from
//  every client (_propagateMessage here, LXMF-rust propagated_copy on
//  Android and iOS). A recipient can get both: direct, then from the node
//  on its next fetch. LXMF keeps one, and so does this client: every
//  message is keyed on its hash. Persisted, because the propagated copy of a
//  message received before a reload is still waiting on the node after it.
//  Bounded: the oldest hashes are dropped past LIMIT.
// =========================================================================
// lib/lxmf's client keeps these hashes now, in "lxmf_seen" as this client
// always kept them (lxmfStore), and drops a message seen before it before
// anything reads it (LXMF_BEHAVIOUR.md §7.4 step 5).

// =========================================================================
//  PROPAGATED MESSAGES THIS CLIENT HAS TAKEN
//
//  The transient ids of the propagated messages this client is done with
//  (each one a /get returned, and each one rfed pushed live on rfed.link
//  that was read) go into the haves of the next /get, so the node purges
//  them and they are never downloaded again (LXMF_BEHAVIOUR.md §7.5). rfed
//  keeps a message it pushed live whatever the push's answer, so without
//  this a photo received live crossed the relay a second time on the next
//  /get (round 3 staging, 2026-10-01). lib/lxmf's client keeps these ids
//  now, in "propagated_held" as this client always kept them (lxmfStore).
// =========================================================================

// =========================================================================
//  OUTBOUND TICKETS
//
//  The tickets senders gave this client (LXMF's [expires, ticket] in field
//  0x0C), one per source (LXMF_BEHAVIOUR.md §8.2). Persisted, as LXMF keeps
//  them; an expired one is dropped.
// =========================================================================
// lib/lxmf's client keeps these tickets now, in "outbound_tickets" as this
// client always kept them (lxmfStore; LXMF_BEHAVIOUR.md §8.2), and drops an
// expired one when it reads them.

// =========================================================================
//  RATCHETS
//
//  PeerRatchets: the ratchets other destinations announced, as the endpoint
//  remembers them (lib/reticulum, RETICULUM_BEHAVIOUR.md §6.3), kept across
//  page loads for some destinations. The endpoint holds every announced
//  ratchet in memory. Stock RNS also writes every one to disk; here that
//  would be one entry per announcer heard, in the
//  localStorage the messages share, whose writes sSet drops silently once it
//  is full. So only these are kept: a peer ContactStore has a row for
//  (listed or hidden; a row made after the announce keeps the ratchet then,
//  rowAdded), and one kept already. (Until the switch a destination this
//  page encrypted to with its ratchet was kept too; lib/lxmf encrypts on
//  its own, and nearly every destination the page sends to has a row.) One key, {destination hash (hex): [ratchet (hex),
//  received (s)]}, written only when it changes; an entry received more
//  than 30 days ago (EXPIRY_S, the age at which a ratchet stops counting)
//  is dropped when the page loads. Which ones are kept is this page's own
//  choice: nothing on the wire shows it.
//
//  OwnRatchets: the ratchet keys of this identity's lxmf.delivery (lib/lxmf
//  enables them on it), RNS 1.5.2's ratchet file byte for byte as base64
//  (lib/ratchet_store.js), one key per destination, `ratchets_<destination
//  hash (hex)>`. A stored blob that is not one, or not signed by the
//  identity, is refused and left in place (lib/reticulum ratchets.js).
//
//  IdMgr removes both when the identity is forgotten or replaced.
// =========================================================================
const PeerRatchets = {
    KEY: "ratchets_known_v1",
    /** A ratchet another destination announced is used only while it is
     *  less than 30 days old, counted from when it was received
     *  (RETICULUM_BEHAVIOUR.md §3.2, §16). */
    EXPIRY_S: 30 * 24 * 60 * 60,
    /** An X25519 public key. */
    SIZE: 32,
    _entries: new Map(), // destination hash (hex) → [ratchet (hex), received (s)]
    // A load failure never erases or replaces what is stored (James,
    // 2026-11-30): entries this page cannot read are kept as they are, and
    // a store it cannot read at all is never written over (_frozen).
    _unreadable: {},
    _frozen: false,

    init() {
        let stored = null;
        try {
            const raw = localStorage.getItem(PFX + this.KEY);
            stored = raw === null ? null : JSON.parse(raw);
        } catch (e) {
            stored = undefined;
        }
        if (stored === null) return;
        if (!stored || typeof stored !== "object" || Array.isArray(stored)) {
            this._frozen = true;
            console.warn(`[retichat] The ratchets kept for other destinations cannot be read here: they are left as they are, and none is kept this session`);
            return;
        }
        const now = Date.now() / 1000;
        let dropped = false;
        for (const [dest, entry] of Object.entries(stored)) {
            if (!(Array.isArray(entry) && typeof entry[0] === "string" && /^[0-9a-f]+$/i.test(entry[0]) && entry[0].length === 2 * this.SIZE
                && typeof entry[1] === "number")) {
                this._unreadable[dest] = entry;
            } else if (now < entry[1] + this.EXPIRY_S) {
                this._entries.set(dest, entry);
            } else {
                dropped = true; // expired: dropped, as RETICULUM_BEHAVIOUR.md §16 says
            }
        }
        if (dropped) this._save();
    },
    load(dest) {
        const entry = this._entries.get(dest);
        return entry ? { ratchet: Buffer.from(entry[0], "hex"), received: entry[1] } : null;
    },
    /** A destination announced a new ratchet: kept if the destination is. */
    remembered(dest, entry) {
        if (this._entries.has(dest) || ContactStore.known(dest)) this._keep(dest, entry);
    },
    /** ContactStore made a row for `dest`: the ratchet it announced before
     *  that, held by the endpoint only until now, is kept as a contact's is. */
    rowAdded(dest) {
        const known = RnsClient._endpoint?.known(fromHex(dest));
        if (known?.ratchet) this._keep(dest, { ratchet: known.ratchet.publicKey, received: known.ratchet.receivedAt });
    },
    _keep(dest, { ratchet, received }) {
        const hex = Buffer.from(ratchet).toString("hex");
        const kept = this._entries.get(dest);
        if (kept && kept[0] === hex && kept[1] === received) return;
        this._entries.set(dest, [hex, received]);
        this._save();
    },
    forget() {
        this._entries.clear();
        this._unreadable = {};
        this._frozen = false;
        try { localStorage.removeItem(PFX + this.KEY); } catch (e) {}
    },
    _save() {
        if (this._frozen) return;
        sSet(this.KEY, { ...this._unreadable, ...Object.fromEntries(this._entries) });
    },
};
PeerRatchets.init();

const OwnRatchets = {
    key(dest) { return `ratchets_${dest}`; },
    /** Where the delivery address's ratchets are kept (lxmfStore,
     *  "lxmf.ratchets"): load() is null when none is stored, and throws on
     *  something stored that is not a blob. */
    store(dest) {
        return {
            load: () => {
                const raw = localStorage.getItem(PFX + this.key(dest));
                if (raw === null) return null;
                const blob = JSON.parse(raw);
                if (typeof blob !== "string") throw new Error("what is stored is not a ratchet blob");
                return Buffer.from(blob, "base64");
            },
            save: (blob) => sSetKept(this.key(dest), Buffer.from(blob).toString("base64")),
        };
    },
    forget(dest) {
        try { localStorage.removeItem(PFX + this.key(dest)); } catch (e) {}
    },
};

// =========================================================================
//  GROUP STORE — group chat state matching iOS GroupChatManager + ChatRepository
//
//  James's group model (2026-10-01): "There are no membership changes for a
//  group. One person starts the group with the membership list. Each person
//  can accept or reject. And each person can leave at any time. Once the
//  group is rejected/left, that person cannot rejoin." A group's member list
//  is the creator's (create, or the first invite: addPending) and nothing
//  adds to it; a member's status moves from invited to accepted or left, and
//  never back from left (updateMember). The groups the user declined or left,
//  or deleted from this device only (GROUPS-DISTRO-DESIGN.md §8.7), are
//  recorded (close, isClosed), so an invite to one is ignored
//  (shouldProcessGroupMessage) and the user is never offered it again here.
//
//  The creator (James, 2026-10-06, RFed-spec Group.md "Member statuses and
//  keys"): a group records who started it, the invite's authenticated source
//  (addPending) or this device (create), because a `status` counts only from
//  it and only the creator answers an accept with one. Groups held before
//  that day have no creator recorded and take no part: they answer no accept
//  and count no status. The creator also keeps, per group and member, the
//  packed LXMF message of the newest accept or leave that counted (keepStatus,
//  statusMessages), persisted beside the groups and gone with the group.
// =========================================================================
const GroupStore = {
    // groupId → { groupId, groupName, groupStatus, members: Map<memberHash,
    // status>, lastActivity, creator, ownMember }. `ownMember` is the group's
    // own address (GROUPS-DISTRO-DESIGN.md §8.1): null for the device (every
    // group held before 2026-10-10, and one made or admitted without D), or
    // the distro D's lxmf.delivery hash for a D-group. Kept with the group,
    // never rewritten: a D-group whose D this device no longer holds stays one
    // (§8.7).
    _groups: new Map(),
    _listeners: [],
    // groupId → "rejected" | "left" | "deleted": the groups the user
    // declined or left, or deleted from this device only (a D-group whose D
    // this device no longer holds, GROUPS-DISTRO-DESIGN.md §8.7), oldest
    // first. Bounded: past CLOSED_LIMIT the oldest is forgotten, and an
    // invite to that one would be shown again.
    _closed: new Map(),
    CLOSED_LIMIT: 500,
    // The accepts and leaves held until their source's key is here
    // (RnsClient._holdGroupStatusChange): each {groupId, src, action,
    // lxmfHash, dest, signature, payload}, the last three what the
    // signature covers (hex, hex, base64), oldest first. Persisted, so a
    // reload between a member's accept and its key loses neither. Bounded,
    // as anyone can send one for a member whose key is not here yet: a
    // genuine accept or leave carries no content, so its signed payload is
    // a few hundred bytes (group id, action and sender, a name of at most 64
    // characters, a ticket) and one past HELD_PAYLOAD_LIMIT is not held; a
    // member sends one accept and at most one leave per group (a copy
    // received twice is dropped by its LXMF hash before this), so past
    // HELD_PER_MEMBER for one member, or HELD_LIMIT in all, a new one is
    // refused and those already held stay.
    _held: [],
    HELD_LIMIT: 128,
    HELD_PER_MEMBER: 4,
    HELD_PAYLOAD_LIMIT: 2048,
    // The creator's copies (keepStatus): groupId → Map<memberHash, {action,
    // packed}>, the newest accept or leave that counted for each member,
    // `packed` the whole received LXMF message in base64 (destination,
    // source, signature, payload: lib/group_status.js packedMessage).
    // Persisted as rows under groups_statuses_v1. A copy over
    // STATUS_PACKED_LIMIT is not kept: that is HELD_PAYLOAD_LIMIT plus the 96
    // bytes before the payload (lib/group_status.js STATUS_PACKED_LIMIT, which
    // a test pins this to), and no genuine accept or leave comes near it.
    _statuses: new Map(),
    STATUS_PACKED_LIMIT: 2144,

    init() {
        const data = sGet("groups_v1");
        if (Array.isArray(data)) {
            for (const g of data) {
                const members = new Map();
                if (Array.isArray(g.members)) {
                    for (const m of g.members) members.set(m.hash, m.status);
                }
                this._groups.set(g.groupId, {
                    groupId: g.groupId,
                    groupName: g.groupName || "Group",
                    groupStatus: g.groupStatus || "active",
                    members,
                    lastActivity: g.lastActivity || 0,
                    creator: typeof g.creator === "string" && /^[0-9a-f]{32}$/.test(g.creator) ? g.creator : null,
                    ownMember: typeof g.ownMember === "string" && /^[0-9a-f]{32}$/.test(g.ownMember) ? g.ownMember : null,
                    membersCsv: typeof g.membersCsv === "string" ? g.membersCsv : null,
                });
            }
        }
        const closed = sGet("groups_closed_v1");
        if (Array.isArray(closed)) {
            for (const entry of closed.slice(-this.CLOSED_LIMIT)) {
                if (Array.isArray(entry) && typeof entry[0] === "string") this._closed.set(entry[0], this._closedHow(entry[1]));
            }
        }
        const held = sGet("groups_held_v1");
        if (Array.isArray(held)) {
            const text = (v) => typeof v === "string" && v.length > 0;
            this._held = held.filter(e => e && this._groups.has(e.groupId) && text(e.src)
                && (e.action === "accept" || e.action === "leave")
                && text(e.dest) && text(e.signature) && text(e.payload)).slice(0, this.HELD_LIMIT);
        }
        const kept = sGet("groups_statuses_v1");
        if (Array.isArray(kept)) {
            for (const e of kept) {
                const g = e && typeof e.groupId === "string" ? this._groups.get(e.groupId) : null;
                if (!g || !g.members.has(e.member) || (e.action !== "accept" && e.action !== "leave") || typeof e.packed !== "string") continue;
                if (Buffer.from(e.packed, "base64").length > this.STATUS_PACKED_LIMIT) continue;
                if (!this._statuses.has(e.groupId)) this._statuses.set(e.groupId, new Map());
                this._statuses.get(e.groupId).set(e.member, { action: e.action, packed: e.packed });
            }
        }
    },

    /** Keep `packed` (a Buffer: the accept or leave exactly as it was
     *  received, lib/group_status.js packedMessage) as member `member`'s copy
     *  for the creator's answer (RnsClient.sendGroupStatus): the newest accept
     *  or leave of that member that counted, one per member, replaced by the
     *  next that counts. Called for each that counts, by the three paths that
     *  count one (RnsClient._applyGroupStatusChange), before the member's
     *  status moves. A leave is final here as everywhere: nothing replaces
     *  it, and nothing is kept for a member that left. Returns null when
     *  kept, else why not (the group is not held, the sender is on no list,
     *  it left, or the copy is over STATUS_PACKED_LIMIT). */
    keepStatus(groupId, member, action, packed) {
        const g = this._groups.get(groupId);
        if (!g) return "the group is not held here";
        if (action !== "accept" && action !== "leave") return "it is neither an accept nor a leave";
        const status = g.members.get(member);
        if (status === undefined) return "its sender is on no list";
        if (status === "left") return "its sender left, for good";
        if (!(packed instanceof Uint8Array) || packed.length === 0) return "there is no packed message";
        if (packed.length > this.STATUS_PACKED_LIMIT) return `it is over ${this.STATUS_PACKED_LIMIT} bytes, which no accept or leave is`;
        const rows = this._statuses.get(groupId) ?? new Map();
        if (rows.get(member)?.action === "leave") return "a leave is kept: nothing replaces it";
        rows.set(member, { action, packed: Buffer.from(packed).toString("base64") });
        this._statuses.set(groupId, rows);
        this._saveStatuses();
        return null;
    },

    /** The creator's copies for group `groupId`: [{ member, action, packed
     *  (a Buffer) }], by member hash, ascending: one per member that has
     *  answered. A member that has not is absent: still invited. */
    statusMessages(groupId) {
        const rows = this._statuses.get(groupId);
        if (!rows) return [];
        return [...rows.entries()]
            .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
            .map(([member, row]) => ({ member, action: row.action, packed: Buffer.from(row.packed, "base64") }));
    },

    _saveStatuses() {
        const rows = [];
        for (const [groupId, members] of this._statuses) {
            for (const [member, row] of members) rows.push({ groupId, member, action: row.action, packed: row.packed });
        }
        sSet("groups_statuses_v1", rows);
    },

    /** Hold `entry` (an accept or leave whose source's key is not here
     *  yet) until RnsClient._decideHeldGroupChanges can check it. Returns
     *  null when held, else why not: the group is not held, it is held
     *  already (its LXMF hash), or a bound (above) is reached. */
    hold(entry) {
        if (!this._groups.has(entry.groupId)) return "the group is not held here";
        if (entry.lxmfHash && this._held.some(e => e.lxmfHash === entry.lxmfHash)) return "it is held already";
        if (Buffer.from(entry.payload, "base64").length > this.HELD_PAYLOAD_LIMIT) return `its payload is over ${this.HELD_PAYLOAD_LIMIT} bytes, which no accept or leave is`;
        if (this._held.filter(e => e.groupId === entry.groupId && e.src === entry.src).length >= this.HELD_PER_MEMBER) {
            return `${this.HELD_PER_MEMBER} are held for this member already`;
        }
        if (this._held.length >= this.HELD_LIMIT) return `${this.HELD_LIMIT} are held already`;
        this._held.push(entry);
        sSet("groups_held_v1", this._held);
        return null;
    },
    /** The held accepts and leaves, oldest first (a copy). */
    heldChanges() { return this._held.slice(); },
    /** Stop holding `entry` (decided, or its group gone). */
    release(entry) {
        const before = this._held.length;
        this._held = this._held.filter(e => e !== entry);
        if (this._held.length !== before) sSet("groups_held_v1", this._held);
    },

    onChange(fn) { this._listeners.push(fn); fn(this.getAll()); },
    _notify() { const all = this.getAll(); this._listeners.forEach(fn => fn(all)); },

    /** The group's own address (§8.1): its `ownMember`, or the device for a
     *  group whose own address is the device. */
    ownMemberOf(group) { return group?.ownMember ?? ownLxmfDestinationHash(); },

    /** Create a new group, its creator and own entry `ownMember` (the distro
     *  D on a device that holds it, GROUPS-DISTRO-DESIGN.md §8.5; null for
     *  the device). Returns the group object. */
    create(groupName, memberHashes, ownMember = null) {
        const groupId = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
        const ownHash = ownMember ?? ownLxmfDestinationHash();
        const members = new Map();
        members.set(ownHash, "accepted");
        for (const h of memberHashes) {
            if (h !== ownHash) members.set(h, "invited");
        }
        // The GROUP_MEMBERS csv its invites carry (RnsClient.sendGroupInvites),
        // which a create sync carries too (GROUPS-DISTRO-DESIGN.md §10.2).
        const membersCsv = [...new Set([...memberHashes, ownHash])].join(",");
        const group = { groupId, groupName, groupStatus: "active", members, lastActivity: Date.now(), creator: ownHash, ownMember: ownMember ?? null, membersCsv };
        this._groups.set(groupId, group);
        this._save();
        this._notify();
        return group;
    },

    /** Handle an incoming group invite: create a pending group entry, its
     *  member list the invite's, with the inviter (the creator) accepted.
     *  For a group already held it changes nothing and returns that group:
     *  the list is fixed (James, 2026-10-01). Until then a second invite
     *  merged its list in and marked its sender accepted, so anyone the
     *  filter let invite could add members, or bring back one that left.
     *  The invite's source is the group's creator (James, 2026-10-06): the
     *  one source a `status` counts from, recorded once, with the group, and
     *  never changed by a later invite.
     *  The user is on the list only as the invite lists the user
     *  (GROUPS-DISTRO-DESIGN.md §9.3): `ownMember` is the group's own address
     *  the handler chose (§8.1: D when the list names the D held now, null
     *  for the device), and an invite whose list does not name it is not for
     *  this user: no group, and null is returned (the caller says so). Until
     *  2026-10-10 the device was added to every invite's list. */
    addPending(groupId, groupName, senderHash, memberHashes, ownMember = null, membersCsv = null) {
        const existing = this._groups.get(groupId);
        if (existing) return existing;
        const own = ownMember ?? ownLxmfDestinationHash();
        if (!own || !memberHashes.includes(own)) return null;
        const members = new Map();
        for (const h of memberHashes) {
            members.set(h, "invited");
        }
        members.set(senderHash, "accepted");
        const group = { groupId, groupName, groupStatus: "pending", members, lastActivity: Date.now(), creator: senderHash, ownMember: ownMember ?? null,
            membersCsv: typeof membersCsv === "string" ? membersCsv : null };
        this._groups.set(groupId, group);
        this._save();
        this._notify();
        return group;
    },

    /** GROUPS-DISTRO-DESIGN.md §11.2, "hold the group from G": a group the
     *  user created or accepted as `ownMember` (the distro D) on another of
     *  the user's devices, held here joined: the list `memberHashes` (the
     *  sync's, which names D), `creator` (D for a create, the invite's
     *  source for an accept) and D accepted, every other member invited.
     *  `membersCsv` is the csv the sync carried. Returns the group. */
    holdFromSync(groupId, groupName, memberHashes, creator, ownMember, membersCsv = null) {
        const members = new Map();
        for (const h of memberHashes) members.set(h, "invited");
        members.set(creator, "accepted");
        members.set(ownMember, "accepted");
        const group = { groupId, groupName, groupStatus: "active", members, lastActivity: Date.now(), creator, ownMember, membersCsv };
        this._groups.set(groupId, group);
        this._save();
        this._notify();
        return group;
    },

    /** Accept a pending group invite: the group's own entry (`ownMember`,
     *  §9.2) is accepted, and no other self entry. */
    accept(groupId) {
        const g = this._groups.get(groupId);
        if (!g) return;
        g.groupStatus = "active";
        g.members.set(this.ownMemberOf(g), "accepted");
        g.lastActivity = Date.now();
        this._save();
        this._notify();
    },

    /** Update a member's status: only a member on the list, and never one
     *  that left ("cannot rejoin"). Returns whether it changed. */
    updateMember(groupId, memberHash, status) {
        const g = this._groups.get(groupId);
        const was = g?.members.get(memberHash);
        if (was === undefined || was === "left" || was === status) return false;
        g.members.set(memberHash, status);
        g.lastActivity = Date.now();
        this._save();
        this._notify();
        return true;
    },

    /** Remove a group entirely, with the accepts and leaves held for it and
     *  the creator's copies of its members' (keepStatus). */
    remove(groupId) {
        this._groups.delete(groupId);
        const held = this._held.length;
        this._held = this._held.filter(e => e.groupId !== groupId);
        if (this._held.length !== held) sSet("groups_held_v1", this._held);
        if (this._statuses.delete(groupId)) this._saveStatuses();
        this._save();
        this._notify();
    },

    /** How a group was closed, as recorded: "left", "deleted", else "rejected". */
    _closedHow(how) {
        return how === "left" || how === "deleted" ? how : "rejected";
    },

    /** The user declined (`how` "rejected") or left ("left") group
     *  `groupId`, or deleted it from this device only ("deleted",
     *  §8.7): it is removed, and recorded so that it is never offered or
     *  held here again (isClosed). Persisted, oldest forgotten past
     *  CLOSED_LIMIT. */
    close(groupId, how) {
        this._closed.delete(groupId);
        this._closed.set(groupId, this._closedHow(how));
        for (const old of this._closed.keys()) {
            if (this._closed.size <= this.CLOSED_LIMIT) break;
            this._closed.delete(old);
        }
        sSet("groups_closed_v1", [...this._closed.entries()]);
        this.remove(groupId);
    },

    /** Whether the user declined or left group `groupId`, or deleted it
     *  from this device (close). */
    isClosed(groupId) { return this._closed.has(groupId); },

    get(groupId) { return this._groups.get(groupId) ?? null; },
    getAll() {
        return [...this._groups.values()]
            .sort((a, b) => b.lastActivity - a.lastActivity);
    },
    isGroupChat(id) { return this._groups.has(id); },
    /** Whether `memberHash` is in the member list of a group the user has
     *  joined (accepted or created: active), whatever its status there. A
     *  group still pending does not count: the group trust rule allows the
     *  members an invite lists only once the user accepts it
     *  (PrivacyFilter.knows). */
    hasJoinedMember(memberHash) {
        for (const g of this._groups.values()) if (g.groupStatus === "active" && g.members.has(memberHash)) return true;
        return false;
    },
    /** The status of `memberHash` in group `groupId`'s member list:
     *  "invited", "accepted" or "left"; undefined when it is not on the
     *  list or the group is not held (shouldProcessGroupMessage's
     *  `sourceStatus`). */
    memberStatus(groupId, memberHash) {
        return this._groups.get(groupId)?.members.get(memberHash);
    },
    isActiveGroup(id) {
        const g = this._groups.get(id);
        return g && g.groupStatus === "active";
    },

    migrateOwnMemberHash() {
        const legacyHash = IdMgr.hash;
        const deliveryHash = ownLxmfDestinationHash();
        if (!legacyHash || !deliveryHash || legacyHash === deliveryHash) return;
        let changed = false;
        for (const group of this._groups.values()) {
            if (!group.members.has(legacyHash)) continue;
            const status = group.members.get(legacyHash);
            group.members.delete(legacyHash);
            if (!group.members.has(deliveryHash)) group.members.set(deliveryHash, status);
            changed = true;
        }
        if (changed) this._save();
    },

    _save() {
        const arr = [];
        for (const g of this._groups.values()) {
            arr.push({
                groupId: g.groupId,
                groupName: g.groupName,
                groupStatus: g.groupStatus,
                members: [...g.members.entries()].map(([hash, status]) => ({ hash, status })),
                lastActivity: g.lastActivity,
                creator: g.creator ?? null,
                ownMember: g.ownMember ?? null,
                membersCsv: g.membersCsv ?? null,
            });
        }
        sSet("groups_v1", arr);
    },
};
GroupStore.init();

// =========================================================================
//  PRIVACY FILTER — which received LXMF messages this client keeps
//
//  iOS: UserPreferences.filterStrangers, allowlistDecision and
//  groupMessagePolicy (ChatRepository.swift:3002-3070), applied in
//  handleIncomingMessage (:1947-1972). Android copies it exactly:
//  DeliveryPolicy.kt, applied in onMessageReceived (ChatRepository.kt
//  :1378-1394). The phones turn it on by default; the web does not
//  (departure decided by James 2026-10-01: "on retichat.com I don't want
//  the Privacy Filter on by default"; init). With the filter on, a direct
//  message is kept only from an allowlisted contact (ContactStore.allow); a
//  group invite only from an allowlisted source; a plain group message when
//  its group exists here, whoever sent it; a distro identity transfer is
//  offered whoever sent it. Off, everything is kept but group messages for
//  a group this client does not hold, and an invite is shown for the user
//  to accept or decline. Either way, under James's group model (2026-10-01,
//  shouldProcessGroupMessage), which never asks the filter: an invite to a
//  group the user declined or left is dropped; an accept or leave counts
//  only from a member on the group's list, about itself, and never after it
//  left; a relay request only from a member that accepted a group the user
//  has joined; any other action only from a current member of a group the
//  user has joined; and each only when the message's signature does not
//  show it forged (a relay request, and those other actions, only when it
//  shows the source sent it; an accept or leave from a source whose key is
//  not here yet counts once the key is, and its signature verifies). A
//  dropped one is dropped like any other drop below, unproved and unnamed,
//  with no membership change, no allowlisting and no relay, and a plain
//  message is shown as its source's own unless that source is a current
//  member of a joined group relaying a listed member's post, signed by it
//  (groupTrustsSource). The phones still process every non-invite action
//  from anyone, signature or not. Messages fanned out to the distro address
//  are never filtered:
//  mail to the distro is mail to this person (iOS handleDistroMessage,
//  ChatRepository.swift:2049-2055; Android onDistroMessageReceived,
//  ChatRepository.kt:1436-1437), and _handleDistroBlob does not ask.
//
//  Where the decision is made differs from the phones, on purpose ("drop
//  costs nothing", James 2026-09-30): lib/lxmf's client asks this filter
//  before it spends anything on a message (its `filter` and `accept` hooks,
//  LXMF_BEHAVIOUR.md §7.4; lxmfFilter and lxmfAccept below):
//    1. acceptsSource (the `filter` hook), on the decrypted bytes, before
//       the proof and the parse. A source that is allowlisted or a member of a group this
//       client holds is let through on its hash alone, nothing read. Any
//       other source is a stranger: its message is read just far enough to
//       see whether it is a group message for a group held here (the
//       client's peekFields, read as groupInfoOf reads them: the group id
//       and action), the one thing iOS keeps from a
//       source it has not allowlisted (groupMessagePolicy asks only whether
//       the group exists; James, 2026-09-30: keep it, like iOS), and only a
//       plain one, with no action, unless the source is on that group's
//       member list (the group model above). Anything else from a stranger
//       is dropped there, and costs no proof, no full parse, no signature
//       check, no ticket reply and no write. With the filter off every
//       source is let through here, and step 2 holds the group model.
//    2. acceptsMessage (the `accept` hook), after the parse and before the
//       proof: the whole rule above, for the messages step 1 let through.
//       First of all it drops a distro sent copy (RFed SPEC §17.11), which
//       belongs to the fan-out and never to the device's own address,
//       whoever sent it and filter on or off, as iOS handleIncomingMessage
//       does before its group policy.
//  A dropped message is never proved and never reaches the client's
//  listeners, so it records nothing, its 0xD1 name included (iOS applies
//  the name only once its policy accepts the message). A link Resource is
//  the exception to "no proof": the Resource protocol proves it on
//  assembly, before the source can be read.
//
//  Departure from iOS and Android, decided by James (2026-09-30, "Add
//  another device" is strict): a distro identity transfer from a device
//  that is neither allowlisted nor a co-member is dropped (the phones
//  offer it whoever sent it). The user adds the sending device first, or
//  turns the filter off; the Identity screen says so where the transfer is
//  received (_buildDistroIdentitySection), or the key is pasted (Import).
// =========================================================================
const PrivacyFilter = {
    _on: false,

    /** Off unless the user turned it on. Departure decided by James
     *  2026-10-01: the web defaults off; the phones keep on (iOS
     *  filterStrangers and Android filter_strangers default to true,
     *  UserPreferences.swift:192-195). Only the Settings switch stores it
     *  (set; and the harness, through Debug.privacyFilter and
     *  debug.html?privacy=), so a user who never touched it is off from this
     *  build on (from 2026-09-30 until then the web read nothing stored as
     *  on), and one who turned it on stays on. */
    init() { this._on = sGet("filterStrangers") === true; },

    get on() { return this._on; },

    /** The Settings "Privacy filter" toggle: persisted, and applied to the
     *  next message at once (the router asks at every delivery), as
     *  Android's setCoreFilterStrangers. */
    set(on) {
        this._on = !!on;
        sSet("filterStrangers", this._on);
    },

    /** iOS allowlistDecision(...).isAllowed, Android DeliveryPolicy
     *  .allowlisted: a DM, or a group invite, from `srcHash` (hex) is kept
     *  when the filter is off, or when `srcHash` is an allowlisted row. */
    allows(srcHash) {
        return !this._on || ContactStore.allowlisted(srcHash);
    },

    /** A source step 1 lets through on its hash alone, and the one a distro
     *  identity transfer is taken from: allowlisted (or the filter is off),
     *  or in the member list of a group the user has joined. A member
     *  listed only in a pending group is not one: the group trust rule
     *  allows nobody an invite lists until the user accepts it ("If the
     *  invite is accepted, the other group members are considered
     *  allowed"), so its DM and its transfer are dropped as a stranger's
     *  are, and its group messages pass only by the group rule on the
     *  router's look at them (acceptsSource). Until 2026-10-01 every held
     *  group's list counted, so an invite the user never answered let each
     *  member it listed put the Import Distro Identity prompt in front of
     *  the user. */
    knows(src) {
        return this.allows(src) || GroupStore.hasJoinedMember(src);
    },

    /** The facts the group model asks about a message from `src` (hex)
     *  naming group `groupId`. */
    _groupStanding(groupId, src) {
        const held = GroupStore.get(groupId);
        const groupStatus = held ? held.groupStatus : null;
        const sourceStatus = GroupStore.memberStatus(groupId, src);
        // The invite's source, kept with the group (GroupStore): a `status`
        // counts only from it. A group whose creator is not recorded has
        // none, so nothing is the creator's for it.
        const sourceIsCreator = !!held && typeof held.creator === "string" && held.creator === src;
        return { sourceAllowed: this.allows(src), groupStatus, sourceStatus,
            closed: GroupStore.isClosed(groupId),
            trusted: groupTrustsSource(groupStatus, sourceStatus),
            sourceIsCreator };
    },

    /** The group rule (shouldProcessGroupMessage: iOS groupMessagePolicy
     *  under James's group model) for a message from `src` (hex) naming
     *  `group` ({groupId, groupAction, groupSender?}: step 1's look carries
     *  no GROUP_SENDER): held here means pending or active (iOS: a group
     *  ChatEntity, which a pending invite creates). `signature` is the
     *  message's signature state (messageRecord), null at step 1's look
     *  (not checked yet). */
    groupAccepts(group, src, signature = null) {
        const s = this._groupStanding(group.groupId, src);
        const named = group.groupSender ? String(group.groupSender).toLowerCase() : src;
        return shouldProcessGroupMessage(group.groupAction, s.sourceAllowed, s.groupStatus, s.sourceStatus, named !== src, s.closed, signature, s.sourceIsCreator);
    },

    /** The same rule for a group held here pending, as if the user had
     *  joined it (GROUPS-DISTRO-DESIGN.md §6.5: its list is known, so a
     *  listed source, nothing naming another member, a status from the
     *  recorded creator, proven where the rule asks for proof). */
    groupAcceptsIfJoined(group, src, signature) {
        const s = this._groupStanding(group.groupId, src);
        const named = group.groupSender ? String(group.groupSender).toLowerCase() : src;
        return shouldProcessGroupMessage(group.groupAction, s.sourceAllowed, "active", s.sourceStatus, named !== src, s.closed, signature, s.sourceIsCreator);
    },

    /** Whom a group message the rule kept is from: its GROUP_SENDER
     *  (lowercased) when the group trusts its source (groupTrustsSource: a
     *  current member of a group the user has joined, relaying), the
     *  message's signature shows that source sent it (`signature`
     *  "validated"), and it names a member on the group's list; otherwise
     *  its source. Everyone else speaks only for itself: a stranger's post
     *  for a held group, an allowlisted contact's that is no member, or one
     *  whose signature does not show its source, is shown as its own, never
     *  as the member it names, filter on or off. An accept or a leave the
     *  rule kept is always about its source (it names nobody else). */
    groupMember(group, src, signature) {
        if (!group.groupSender) return src;
        const named = String(group.groupSender).toLowerCase();
        return signature === "validated" && this._groupStanding(group.groupId, src).trusted
            && GroupStore.memberStatus(group.groupId, named) !== undefined ? named : src;
    },

    /** Step 1, for lib/lxmf's `filter` hook (lxmfFilter): may a message from
     *  `sourceHash` (16 bytes, straight from the decrypted plaintext) be
     *  kept by any rule? A stranger's only as a group message for a group
     *  held here: `peekGroup()` is the client's look at its group id and
     *  action (peekFields, read by groupInfoOf), asked for nobody else. Then the
     *  rule is the group rule, as in step 2 (groupAccepts): an invite needs
     *  an allowlisted source, and any other action a source on that group's
     *  member list, which a stranger is not; so only a plain group message,
     *  for a group held here. A member listed only in a pending group is
     *  not known either (knows): it passes here only by that look, with its
     *  own accept or leave (shouldProcessGroupMessage) or a plain group
     *  message, and step 2 decides on the parsed message, GROUP_SENDER
     *  included. */
    acceptsSource(sourceHash, path, peekGroup = null) {
        const src = Buffer.from(sourceHash).toString("hex");
        if (this.knows(src)) return true;
        const group = peekGroup ? peekGroup() : null;
        const accepted = !!group?.groupId && this.groupAccepts(group, src);
        if (!accepted) console.log(`[retichat] 🔒 Privacy filter: a ${path} message from ${src.slice(0,12)}, not a contact${group?.groupId ? ", and no group message the group rule lets in" : ""}, dropped unread`);
        Harness.event(accepted ? "privacy-group-stranger" : "privacy-drop", { src: src.slice(0, 12), path, at: "source" });
        return accepted;
    },

    /** Step 1 as lib/lxmf's client asks it (its `filter`, LXMF_BEHAVIOUR.md
     *  §7.4): "source" for a source this step knows, "group" for a
     *  stranger's message the group rule lets in only as a Group message
     *  (its group id and action, peeked from its fields), false to drop it
     *  unread and unproved. */
    lxmfFilter({ source, method, peekFields }) {
        let group = null;
        const kept = this.acceptsSource(source, method, () => {
            const fields = peekFields();
            const info = fields ? groupInfoOf(fields) : null;
            // The look takes the group id and action, nothing else: the rest
            // (GROUP_SENDER among it) is step 2's, on the message read.
            group = info ? { groupId: info.groupId, groupAction: info.groupAction } : null;
            return group;
        });
        if (!kept) return false;
        return group ? "group" : "source";
    },

    /** Step 2 as lib/lxmf's client asks it (its `accept`), on the message read. */
    async lxmfAccept({ message, validity, method }) {
        const record = await RnsClient._recordOf({ message, validity, method });
        // A Group message, as the Distro path and the phones tell one: a
        // GROUP_ID entry in either form, of any type, and no Distro marker
        // (lib/group_sync.js groupEntriesOf, on the entries as the bytes
        // hold them). One whose Group id is not a str of 32 hex characters
        // is always refused, never taken as a direct message
        // (LXMF_BEHAVIOUR.md §7.4 step 2, RFed SPEC §17.14).
        const entries = groupEntriesOf(record.groupFields);
        if (entries.has_group_id && entries.group_id === null) {
            console.log(`[retichat] ${method} message from ${toHex(message.sourceHash).slice(0, 12)}: refused, its group id is not 32 hex`);
            return false;
        }
        return this.acceptsMessage(record, method);
    },

    /** Step 2, for lib/lxmf's `accept` hook (lxmfAccept): is this read
     *  message, as its record (messageRecord), kept? */
    acceptsMessage(lxmfMsg, path) {
        const src = Buffer.from(lxmfMsg.sourceHash ?? []).toString("hex");
        // A distro sent copy (RFed SPEC §17.11) is addressed to the distro
        // and reaches this client only as fan-out (_handleDistroBlob, never
        // lib/lxmf's client, which serves the device's own address). One that
        // arrives here is forged or misrouted, and kept it would show the
        // user's own message as someone's incoming one, or put it in a
        // group. So it is dropped first, whoever sent it and filter on or
        // off: before the group policy, as iOS does (handleIncomingMessage,
        // ChatRepository.swift:1935-1942, "DROPPED distro sent-copy marker
        // outside fan-out"), and like every drop here, unproved, unnamed and
        // unstored. Android's onMessageReceived has no such check; this
        // follows iOS, since Android's way would show a false message.
        // The custom triple is read under integer keys only, a str or bin
        // each (lib/message_fields.js customText), as both
        // phones read it.
        if (distroSentCopyFromFields(lxmfMsg.groupFields) !== null) {
            console.log(`[retichat] ${path} message from ${src.slice(0, 12)}: DROPPED distro sent-copy marker outside fan-out (RFed SPEC §17.11)`);
            Harness.event("sent-copy-drop", { src: src.slice(0, 12), path });
            return false;
        }
        // The same for every other Distro control message (0xFB
        // "rfed.distro.*": the Distro Sync of a channel join or leave, of
        // Group actions, a kind this build does not know) that is no group
        // message: kept, it was a blank direct message from the Distro
        // Address, a chat row (James, 2026-10-24: none of our sync packets
        // may make one). Here the web departs from iOS and Android, which
        // drop only the sent copy. Not the Distro Identity transfer, the one
        // that goes to a Device Address, which is read as the phones read it
        // (a malformed one goes on as a message); and beside a group id the
        // marker means nothing, as on Android (DeliveryPolicy.directRoute):
        // the group id decides, read as the handler reads it.
        const distroType = distroControlType(lxmfMsg.groupFields);
        if (distroType !== null && distroType !== DISTRO_TRANSFER_TYPE && !lxmfMsg.groupInfo?.groupId) {
            console.log(`[retichat] ${path} message from ${src.slice(0, 12)}: DROPPED Distro control message ${distroType} outside Distro Fanout`);
            Harness.event("distro-control-drop", { src: src.slice(0, 12), path, type: distroType });
            return false;
        }
        let accepted;
        if (distroTransferKeyFromFields(lxmfMsg.groupFields) !== null) {
            // An offer the user answers, checked before the allowlist on iOS
            // (handleIncomingMessage, ChatRepository.swift:1926-1933) and
            // Android (onMessageReceived, ChatRepository.kt:1365-1373) —
            // but only from a source step 1 knows: a stranger, or a member
            // listed only in a group the user has not accepted, reaches this
            // step only as a group message, and a transfer that also carries
            // a group id is still a transfer, which "Add another device"
            // takes only from a device the user added (James, 2026-09-30).
            accepted = this.knows(src);
        } else {
            // The group entries from the message's fields, keyed as the
            // phones key them (lib/retichat_message.js groupInfoOf; a payload
            // that repeats a key is refused whole first, RFed SPEC §17.14),
            // as the handler reads them.
            const group = lxmfMsg.groupInfo;
            accepted = group?.groupId ? this.groupAccepts(group, src, lxmfMsg.signatureState ?? "invalid") : this.allows(src);
        }
        if (!accepted) Harness.event("privacy-drop", { src: src.slice(0, 12), path, at: "message" });
        return accepted;
    },
};
PrivacyFilter.init();

// =========================================================================
//  GROUP MESSAGE STORE — per-group messages
// =========================================================================
const GroupMsgStore = {
    // As MsgStore.onDiscard: the attachment bytes of dropped records go too.
    onDiscard: null,
    get(groupId) { return sGet("gmsg_"+groupId) ?? []; },
    /** As MsgStore.add: in conversation order; returns the stored record. */
    add(groupId, msg) {
        const msgs = this.get(groupId);
        const stored = { id: Date.now().toString(36)+Math.random().toString(36).slice(2,8), timestamp: Date.now(), ...msg };
        const dropped = addInOrder(msgs, stored, 500);
        if (dropped.length) this.onDiscard?.(dropped);
        sSet("gmsg_"+groupId, msgs);
        return stored;
    },
    updateStatus(groupId, msgId, newStatus) {
        const msgs = this.get(groupId);
        const m = msgs.find(x => x.id === msgId);
        if (m) { m.status = newStatus; sSet("gmsg_"+groupId, msgs); }
        return m;
    },
    /** Merge `changes` (status, waitFor, …) into a stored message and persist it. */
    update(groupId, msgId, changes) {
        const msgs = this.get(groupId);
        const m = msgs.find(x => x.id === msgId);
        if (m) { Object.assign(m, changes); sSet("gmsg_"+groupId, msgs); }
        return m;
    },
    /** A system notice. `actor`, when given, is the hash of the member it
     *  is about: it is stored as a hash and named when shown
     *  (systemMessageText), never frozen into the text (DISPLAY_NAMES.md
     *  §5.3), so a name learned later, or a rename, reaches old notices. */
    addSystem(groupId, text, actor = null) {
        return this.add(groupId, actor
            ? { dir: "system", content: text, actor, status: "delivered" }
            : { dir: "system", content: text, status: "delivered" });
    },
    remove(groupId) {
        this.onDiscard?.(this.get(groupId));
        sSet("gmsg_"+groupId, []);
    },
    preview(groupId, systemText = (m) => m.content) {
        const msgs = this.get(groupId);
        if (!msgs.length) return null;
        const last = msgs[msgs.length-1];
        if (last.dir === "system") return systemText(last)?.slice(0,60) ?? "";
        return (last.dir === "out" ? "You: " : "") + (last.content?.slice(0,60) || attachmentPreview(last));
    },
    /** Notices stored before 2026-09-27 had the member's name frozen into the
     *  text ("?1a2b3c4d joined the group"). Give each one whose member can be
     *  identified an actor hash, so it is named when shown like a new one
     *  (§5.3). One pass per page load; a notice that cannot be matched to
     *  exactly one member keeps its text. */
    migrateLegacyNotices(groups, nameOf) {
        for (const g of groups) {
            const members = [...g.members.keys()];
            const msgs = this.get(g.groupId);
            let changed = false;
            for (const m of msgs) {
                if (m.dir !== "system" || m.actor) continue;
                const found = legacyNoticeActor(m.content, members, nameOf);
                if (!found) continue;
                m.actor = found.actor;
                m.content = found.content;
                changed = true;
            }
            if (changed) sSet("gmsg_"+g.groupId, msgs);
        }
    },
};
GroupMsgStore.migrateLegacyNotices(GroupStore.getAll(), (hash) => ContactStore.name(hash));
MsgStore.onDiscard = discardAttachments;
GroupMsgStore.onDiscard = discardAttachments;

// =========================================================================
//  CHANNEL STORE — RFed channel subscriptions matching iOS ChannelEntity
// =========================================================================
const ChannelStore = {
    _channels: new Map(),  // channelName → { channelName, channelHash, rfedNodeHash, isSubscribed, lastActivity }
    _listeners: [],

    init() {
        const data = sGet("channels_v1");
        if (Array.isArray(data)) {
            for (const ch of data) {
                this._channels.set(ch.channelName, {
                    channelName: ch.channelName,
                    channelHash: ch.channelHash || "",
                    rfedNodeHash: ch.rfedNodeHash || "",
                    isSubscribed: ch.isSubscribed ?? true,
                    lastActivity: ch.lastActivity || 0,
                });
            }
        }
    },

    onChange(fn) { this._listeners.push(fn); fn(this.getAll()); },
    _notify() { const all = this.getAll(); this._listeners.forEach(fn => fn(all)); },

    /** Join a channel — persist subscription. `channelHash` (hex) is the
     *  channel identity's hash, the 16-byte prefix of every post on the wire
     *  (RFed/spec Channel.md): the caller works it out from the name
     *  (lib/rfed_channel.js channelHash, asynchronous) or has it from a
     *  Distro sync of the join. */
    join(channelName, rfedNodeHash, channelHash) {
        if (!/^[0-9a-f]{32}$/.test(channelHash ?? "")) throw new Error(`a channel hash of 32 hex is needed to join #${channelName}`);

        const ch = {
            channelName,
            channelHash,
            rfedNodeHash,
            isSubscribed: true,
            lastActivity: Date.now(),
        };
        this._channels.set(channelName, ch);
        this._save();
        this._notify();
        return ch;
    },

    /** Leave a channel. */
    leave(channelName) {
        this._channels.delete(channelName);
        this._save();
        this._notify();
    },

    /** Every channel is at `rfedNodeHash`, the node this device uses: the
     *  web has one node, and a channel joined at another (one the user gave
     *  up, or of an old version: RFed.md §11.1) moves to it, where the
     *  node's hello subscribes it (iOS RfedChannelClient.moveChannels).
     *  Returns how many moved. */
    moveToNode(rfedNodeHash) {
        let moved = 0;
        for (const ch of this._channels.values()) {
            if (ch.rfedNodeHash !== rfedNodeHash) { ch.rfedNodeHash = rfedNodeHash; moved++; }
        }
        if (moved) { this._save(); this._notify(); }
        return moved;
    },

    /** The channel was active: a post was sent from it, or one came in while
     *  it was open (one it loaded on opening included). lastActivity places
     *  the channel in the chat list, so this moves it to the top; opening it,
     *  or a post that comes in while it is not open, leaves it in its place
     *  (James, 2026-11-03). Joining sets it too. */
    touch(channelName) {
        const ch = this._channels.get(channelName);
        if (ch) { ch.lastActivity = Date.now(); this._save(); }
    },

    get(channelName) { return this._channels.get(channelName) ?? null; },
    getByHash(hash) {
        for (const ch of this._channels.values()) {
            if (ch.channelHash === hash) return ch;
        }
        return null;
    },
    getAll() {
        return [...this._channels.values()]
            .sort((a, b) => b.lastActivity - a.lastActivity);
    },

    _save() {
        const arr = [];
        for (const ch of this._channels.values()) {
            arr.push({ ...ch });
        }
        sSet("channels_v1", arr);
    },
};
ChannelStore.init();

// =========================================================================
//  CHANNEL MESSAGE STORE — per-channel messages
// =========================================================================
const ChannelMsgStore = {
    get(channelName) { return sGet("cmsg_"+channelName) ?? []; },
    /**
     * The stored post whose identity is (srcHash, timestamp), or null
     * (RFed-spec/Channel.md "Deduplication"). A post's identity is its
     * source's lxmf.delivery hash and its LXMF timestamp in ms, which every
     * post record keeps as `srcHash` and `timestamp`: a received one stores
     * the time its poster sent it (sentTimeMs), this client's own the
     * timestamp it packed (sendChannelMessage). System lines have neither.
     */
    held(channelName, srcHash, timestamp) {
        if (!srcHash || !Number.isFinite(timestamp)) return null;
        return this.get(channelName).find(m => (m.dir === "in" || m.dir === "out")
            && m.srcHash === srcHash && m.timestamp === timestamp) ?? null;
    },
    /** As MsgStore.add: in conversation order (a post carries its post
     *  time), so history pulled late sits under its own day; returns the
     *  stored record. A post whose identity is already held is not stored
     *  again: the held record is returned, unchanged. That holds across
     *  reloads, which the in-memory echo set (_chanSeenIds) does not: until
     *  2026-10-03 rfed's echo of an own post, pulled after a reload, was
     *  stored a second time as an incoming post. */
    add(channelName, msg) {
        const msgs = this.get(channelName);
        if ((msg.dir === "in" || msg.dir === "out") && msg.srcHash && Number.isFinite(msg.timestamp)) {
            const held = msgs.find(m => (m.dir === "in" || m.dir === "out")
                && m.srcHash === msg.srcHash && m.timestamp === msg.timestamp);
            if (held) return held;
        }
        const stored = { id: Date.now().toString(36)+Math.random().toString(36).slice(2,8), timestamp: Date.now(), ...msg };
        addInOrder(msgs, stored, 500);
        sSet("cmsg_"+channelName, msgs);
        return stored;
    },
    updateStatus(channelName, msgId, newStatus) {
        const msgs = this.get(channelName);
        const m = msgs.find(x => x.id === msgId);
        if (m) { m.status = newStatus; sSet("cmsg_"+channelName, msgs); }
        return m;
    },
    /** As GroupMsgStore.update: `changes` onto one record. */
    update(channelName, msgId, changes) {
        const msgs = this.get(channelName);
        const m = msgs.find(x => x.id === msgId);
        if (m) { Object.assign(m, changes); sSet("cmsg_"+channelName, msgs); }
        return m;
    },
    remove(channelName) {
        sSet("cmsg_"+channelName, []);
    },
    preview(channelName) {
        const msgs = this.get(channelName);
        if (!msgs.length) return null;
        const last = msgs[msgs.length-1];
        return (last.dir === "out" ? "You: " : "") + (last.content?.slice(0,60) ?? "");
    },
};

// =========================================================================
//  RNS CLIENT — with privacy filter
// =========================================================================
const RnsClient = {
    // The connection: lib/reticulum's Endpoint, its PostInterface to the
    // PHP node, and lib/lxmf's client on them. Null while disconnected.
    _endpoint: null, _iface: null, _lxmf: null, _cfg: null,
    _status: "offline", _connType: "none", // "direct" | "websocket" | "none"
    // Why the page's own Content-Security-Policy blocks the exchange URL
    // this connection was given (found by _checkSavedExchange, or by the
    // browser's refusal, _watchExchangeRefusal), which stopped its
    // interface; the status is then "blocked". null otherwise.
    exchangeBlocked: null,
    // Why the PHP node's answer stopped this connection's interface
    // (PostInterface "stopped", REGISTRATION-STAGE1.md §10: superseded by
    // another tab or device, refused, out of date): a sentence for the
    // person, shown under the status dot (App._applyStatusDot) while the
    // status is "stopped". Never kept in exchangeBlocked, which Settings
    // shows as the policy error on the exchange URL. null otherwise.
    exchangeStopped: null,
    _exchangeCheck: null,     // that check, for this connection's saved URL (a promise that never rejects); null for the node's own
    _exchangeRefusalWatch: null, // unhooks this connection's securitypolicyviolation listener (_watchExchangeRefusal)
    _annTimer: null,
    _rfedLinks: new Map(),
    _rfedLinkPromises: new Map(),
    _rfedServiceReady: new Set(),
    _rfedServiceWaiters: new Map(),
    // Per-aspect link state and the operation waiting on it, mirroring the
    // reference LXMF propagation router. See RFED_LINK_* and _rfedPending.
    _rfedLinkState: new Map(),
    _rfedPending: new Map(),
    _rfedServicePathsRequested: false,
    _propagationPathRequested: false,
    _pathAskedAt: new Map(), // address hex -> when its path was last asked for
    _propagationInitialized: false,
    // Persistent links (RFED_PERSISTENT_KEYS): the keys whose one-shot
    // re-open is armed, and the count of rfed.link establishments (each
    // pull records the generation it completed on, _rfedPullState .gen).
    _rfedReopenArmed: new Set(),
    // When home goes quiet (_rfedRelinkIfQuiet): the held link being closed
    // to link home again once it has closed, the next link to be marked, and
    // the links so marked (no further relink on them until an answer).
    _rfedRelinkAfterClose: null,
    _rfedRelinkNext: false,
    _rfedRelinked: new WeakSet(),
    _rfedLinkGeneration: 0,
    // The node's rfed.link announce as this connection last heard it
    // (lib/rfed.js readNodeAnnounce: { name, cost, version, backup }), and
    // LXMF's terms at the node from its lxmf.propagation announce
    // (readPropagationTerms: { cost, flexibility, limit }), which Distro
    // Sync is stamped at (§5.5). Null until heard.
    _rfedNode: null,
    _rfedLxmfTerms: null,
    // The last hello the node accepted on the link that is up: { link,
    // answer (lib/rfed.js readHello), at }. Its VIP cost is a post's cost
    // (§4.2), its age decides a renewal (RFED_HELLO_RENEW_MS).
    _rfedHello: null,
    // One run of what follows a hello at a time (_runAfterHello): the run
    // under way, and the newest accepted hello waiting for it to end.
    _rfedHelloRun: null,
    _rfedHelloParked: null,
    // A hello said again on the link that is up, while it is on its way
    // (_rfedHelloAgain): { link, hello }.
    _rfedHelloAgainInFlight: null,
    // Why this device is telling its node to forget it (_forgetAtNode), or
    // null: while it is, nothing follows a hello.
    _rfedForgetting: null,
    // The nodes found in this page to announce an old version (§11.1), and
    // what the user is told about it (App._applyStatusDot shows it).
    _rfedOldNodes: new Set(),
    rfedNotice: null,
    // The backup (RFed.md §7, "Backup" above). What is kept of it across
    // restarts (lib/rfed_backup.js BackupState, in localStorage).
    _backup: new BackupState({ get: sGet, set: sSet }),
    // The backup node while the held rfed.link goes there, the backup
    // activated (_rfedNodeInUse); null while it goes to the home node.
    _rfedUsing: null,
    // The nodes whose rfed.link announce this connection heard
    // (NodesHeard): the node the home node names as the backup, and the key
    // of a node a link of its own goes to (_rfedVisit).
    _nodesHeard: new NodesHeard(),
    // The hello each rfed.link says (_rfedOpening, _sayHello): link →
    // { node, active, sinceFrom }: `since` with the hello that activates the
    // backup, counted from the last answer of home `sinceFrom`. A link not in
    // it says [true, nil].
    _rfedOpenings: new WeakMap(),
    // The links to the home node, whose answers and pushes are this device
    // hearing from home (_heardHomeOn, _heardOn).
    _homeLinks: new WeakSet(),
    // Received messages are taken one after another (connect).
    _messageChain: Promise.resolve(),
    // Distro blobs are handled one after another (_handleDistroBlob).
    _distroBlobs: Promise.resolve(),
    // The requests on rfed.link whose packet loss the app decides
    // (_requestKeptWhenLost): packet hash (hex) → what hears it.
    _lossWatch: new Map(),
    // The propagated copies being made ready, by message id: a direct proof
    // cancels its copy (_propagateMessage).
    _propagationCopies: new Map(),
    // The DMs whose stamp is being made (LXMF_BEHAVIOUR.md §8.4), by message
    // id: { contactHash, outgoing }. Deleting the conversation cancels them.
    _stampingSends: new Map(),
    // The messages a stamp is being made for now, or waits its turn
    // (LXMF_BEHAVIOUR.md §8.3, §8.4), by message id: how many of their sends
    // wait for one (_showStamping). Their bubbles show it (App._shownStatus).
    _stampingNow: new Map(),
    // The search for a network stamp, while one runs (_searchStamp): its
    // AbortController, with the key its stamp is to be kept under.
    // disconnect() aborts it.
    _stampSearch: null,
    // An announce of the distro that waits for its network stamp
    // (_publishDistroAnnounce): { link, why }, the rfed.link it was due on
    // and why it was due.
    _distroAnnounceWaits: null,
    // §8.5: the stamps each message waits for, by message id:
    // { conversationHash, waits: Map(key -> { cost, kind, started, estimate,
    // cancel }) }, key the send (or a channel post's stamp) it is made for.
    // Its bubble shows one (stampShown), and Cancel stops them all
    // (cancelStamp).
    _stampWaits: new Map(),
    // §8.5: the messages whose stamps the user cancelled: a stamp asked for
    // them later (a Group member's envelope that waited for its path, a
    // propagated fallback) stops at once too.
    _stampsCancelled: new Set(),
    // A Group post's envelopes, by their LXMF hash, while they are handed to
    // delivery: { groupId, postId }, so the stamps made for them show on the
    // post (_sendGroupEnvelope, _deliverGroupEnvelope).
    _postEnvelopes: new Map(),
    // The user's yes to a stamp above the max stamp setting, for their next
    // send to that contact (App._askAboveMaxStamp): { contactHash, cost }.
    _stampAllowance: null,
    // The held accepts and leaves are decided one run at a time.
    _heldDecisions: Promise.resolve(),
    // The links of their own open now (_rfedVisit), closed by disconnect().
    _rfedVisits: new Set(),
    // The nodes that refused a silent hello `no_backup` in this connection
    // (§7.1): not chosen again, nor linked as backup, until one says in its
    // announce that it takes backups.
    _backupRefused: new Set(),
    // The link address the home node named as the backup (/backup,
    // _askHomeForBackup), while its announce is awaited (_onNodeHeard); null
    // otherwise. One /backup at a time (_backupAsking), and home is asked at
    // the first hello it accepts on a connection (_homeAnswered).
    _backupNamed: null,
    _backupAsking: false,
    _homeAnswered: false,
    // The link to home made while the backup is in use (_probeHome), and
    // the switch back (_backupBack), each while it runs.
    _rfedProbe: null,
    _backupBackRun: null,
    // The backup brought in step, one run at a time (_backupInStep), and
    // why a run waits for the backup's announce, the event it goes on.
    _backupInStepRuns: null,
    _backupInStepWaits: null,
    _distroPullInFlight: null,
    // Why each stopped connection (its Endpoint, `_endpoint`) was
    // stopped, as disconnect() was told: a request it closed under it says
    // that it was cancelled by that, never that it failed (the truth rule).
    _stopReasons: new WeakMap(),
    _stopWhy: null,
    _pageHooks: null,
    _rfedOpenedChannelHashes: new Set(),
    // Whether channel `name` is open on screen: the UI's to say (App sets
    // it; in the session's worker, whether any tab shows it).
    channelOnScreen: (name) => false,
    // channelHash → { inFlight, morePending, gen }: gen is the rfed.link
    // generation of the last pull that completed.
    _rfedPullState: new Map(),
    // channelHash → the /channel/subscribe of this connection for it, once
    // asked, or one the last accepted hello listed as it is here (§3.2):
    // what is subscribed is not asked again until the next hello says the
    // node has lost it.
    _rfedSubscriptionPromises: new Map(),
    // channelHash → the /channel/unsubscribe of a channel being left, until
    // rfed answers it: a subscription to that channel waits for it, so a
    // join right after a leave (the user's, or a sibling's, §17.12) is never
    // overtaken by the leave it follows (DESIGN_PRINCIPLES §5).
    _rfedUnsubscribes: new Map(),
    // This device's channel posts until rfed's answer to each publish, or
    // its echo of the post, decides it (lib/channel_publish.js).
    _channelPublishes: new ChannelPublishes(),
    _rfedSendChain: Promise.resolve(),
    // The uploads made for the distro (the §17.11 sent-copy, the §17.12
    // membership message), each a /distro/sync on rfed.link, until the
    // node's [true] proves it (lib/distro_upload.js, _uploadForDistro).
    _distroUploads: new DistroUploads(),
    // id → { link, packed, upload }: the entries owed to the distro
    // (DistroOutboxStore) whose upload is under way, from its build until
    // it is decided (_uploadOwed); `upload` is set once it has left
    // (lib/distro_upload.js). A flush skips an entry being built for its own
    // link, and one whose upload has left and is not decided, on any link
    // (_distroAttemptOpen): at most one upload of an entry is in flight at a
    // time (DESIGN_PRINCIPLES §3, the distro exception). A build for an
    // earlier link never leaves (_uploadForDistro), so it holds nothing
    // back. Each attempt removes its own entry when it ends. One left by a
    // stopped connection is either an upload that disconnect()'s cut
    // decides, or a build for a link that is gone, which never leaves and
    // holds nothing back, so disconnect() need not clear it.
    _distroOutboxInFlight: new Map(),
    // How many times the link that carries what the distro is owed has
    // come up in this page: rfed.link since RFed version 3 (§5.5), each
    // hello the node accepted on a new link, and each "recovered" of the
    // current link from STALE (James, 2026-10-03, of the propagation link
    // that carried it before: both are the link coming up). Each one runs
    // one flush of what the distro is owed, which takes the new value
    // (_sendDistroOutbox).
    _propComingUps: 0,
    // The messages owed whose last upload (or its build) was decided not
    // proved, each with the value of _propComingUps when it was
    // (lib/distro_outbox.js UnprovedUploads). A flush taken at value G
    // uploads such a message only if its record is below G: a failure
    // waits for the next coming-up, even when a flush is already running
    // on the link that is up (James, 2026-10-03; DESIGN_PRINCIPLES §3, what
    // a device owes its distro). Until then a flush under way uploaded at
    // once an entry whose upload, made outside that flush (the user's own,
    // or one on a replaced link), was decided while the flush built an
    // earlier entry: a retry on the failure alone. A record is one
    // message's, never its channel's: a join's upload decided after the
    // leave that replaced it was reported lost must not take the leave's
    // record (review of 367b266, VR4-OW). Only a message owed has one
    // (_uploadOwed, _oweDistro, _dropMembershipOwedToOtherDistros), and it
    // lives in this page's memory alone. The same object holds, apart from
    // the failures, the messages whose last upload never left the device
    // (James, 2026-10-06): nothing was sent, so that is no failure, it has
    // no coming-up, and it goes at the next coming-up like a message not yet
    // uploaded, and when the exchange is back (_sendDistroNeverLeft). Its
    // forget() ends both.
    _distroUnproved: new UnprovedUploads(),
    _groupPeerReady: new Set(),
    _groupPeerWaiters: new Map(),
    _groupPathsRequested: new Set(),
    _groupFallbacks: new GroupFallbackRegistry(),
    _pendingTickets: new Map(),  // ticket → {contactHash, messageId}
    // The sends this session made (DMs, Group posts, channel posts, by
    // record id): every other one still "sending" in storage is a stopped
    // session's, which _decideStoppedSends decides (LXMF_BEHAVIOUR.md §11.1).
    _liveSends: new Set(),
    _pendingTimeouts: new Map(),  // messageId → timeoutId
    // The initialization-complete signal (DESIGN_PRINCIPLES §5): false until
    // this connection's exchange interface has registered, reset by
    // disconnect(). A DM or group message sent before it is stored "queued"
    // (waitFor "init") and dispatched by _dispatchQueued() when it flips.
    _initialized: false,
    _onStatus: [], _onMsg: [],
    // What the session is busy with besides connecting, by kind ("sync",
    // "pull", "stamp"), with how many of each are running (busy): the
    // status dot pulses while any is (App._applyBusy).
    _busy: new Map(), _onBusy: [],
    // The Resources an outgoing message waits on: its progress (0.10 + 0.90
    // x fraction) and the send ceiling's deferral while one moves
    // (lib/send_progress.js). The §1 watch for bulk transfers is each
    // Resource's own (lib/reticulum).
    _sendTransfers: new SendTransfers(),
    _onSendProgress: [],      // (convHash, msgId, progress)
    _onAttachmentState: [],   // (convHash, msgId): an attachment's `stored` changed
    _onTick: [],              // (): the announce interval came round (_tick)

    get status() { return this._status; },
    get connType() { return this._connType; },
    /** This device's lxmf.delivery address (hex), while connected. */
    get ownHash() { return this._lxmf?.addressHex ?? null; },

    /**
     * The identity outgoing messages are signed and addressed from.
     *
     * When a distro identity is loaded it wins, unconditionally. The point of a
     * distro is that it is *the* address for a person rather than for one of
     * their devices: replies then land on the distro and RFed fans them out to
     * every device, instead of stranding the conversation on whichever device
     * happened to send. Sending as the device would make the reply reachable on
     * that device only, which defeats the feature.
     *
     * Returns { identity, hash, isDistro }. `hash` is the lxmf.delivery hash
     * that recipients see as the source and reply to.
     */
    sendingIdentity() {
        if (DistroManager.has) {
            return {
                identity: DistroManager.identity,
                hash: DistroManager.lxmfDeliveryHash,
                isDistro: true,
            };
        }
        return { identity: IdMgr.id, hash: this.ownHash, isDistro: false };
    },
    /** The identity whose LXMF delivery hash is `srcHash`, if this client
     *  still holds it: the current sender, or the device under a distro. */
    _signerFor(srcHash) {
        const current = this.sendingIdentity();
        if (current.hash === srcHash) return current;
        if (srcHash && srcHash === this.ownHash) return { identity: IdMgr.id, hash: this.ownHash, isDistro: false };
        return null;
    },

    /** Who the user is in a group listing `members` (an iterable of hashes)
     *  whose own address is `ownMember` (null: the device):
     *  GROUPS-DISTRO-DESIGN.md §9.1. X is `ownMember` when that is a distro,
     *  else the D this device holds now when the list names it. Where the
     *  list names X, self is X, the device and X's known siblings (learned
     *  from the 0xFD of the D-signed syncs this device accepted); otherwise
     *  the device alone, as before 2026-10-10, so a sibling listed in a group
     *  that names no D of the user's is a member like any other. A Set. */
    _selfOf(members, ownMember) {
        const device = this.ownHash ?? ownLxmfDestinationHash();
        const listed = new Set(members ?? []);
        const nowD = DistroManager.has ? DistroManager.lxmfDeliveryHash : null;
        const x = ownMember && ownMember !== device ? ownMember : (nowD && listed.has(nowD) ? nowD : null);
        const mine = new Set(device ? [device] : []);
        if (x && listed.has(x)) {
            mine.add(x);
            for (const sibling of KnownSiblingsStore.of(x)) mine.add(sibling);
        }
        return mine;
    },

    /** The self set of a group held here (_selfOf; the device alone when
     *  there is no group). Every group site asks it (§9.2): never a target,
     *  never allowlisted or kept as a contact, shown as "You", the creator
     *  test, the own-key skip, and a status element about it skipped. */
    _groupSelf(group) {
        return group ? this._selfOf(group.members.keys(), group.ownMember ?? null) : this._selfOf([], null);
    },

    /** The group signer (GROUPS-DISTRO-DESIGN.md §8.1), resolved at send
     *  time from the group's own address and the distro held then: the
     *  device for a group whose own address is the device; D, through
     *  _signerFor, only while this device holds that very D, for a D-group;
     *  otherwise null, and the caller refuses with the §8.7 text
     *  (groupFormerDistroText), sending and queuing nothing. Never
     *  sendingIdentity(), which falls back to the device, or to another
     *  distro, and would send what the members drop while it shows as sent.
     *  Returns { identity, hash, isDistro } or null. */
    _groupSigner(group) {
        if (!group) return null;
        if (!group.ownMember) {
            const hash = this.ownHash ?? ownLxmfDestinationHash();
            return IdMgr.has && hash ? { identity: IdMgr.id, hash, isDistro: false } : null;
        }
        const signer = this._signerFor(group.ownMember);
        return signer?.isDistro && signer.hash === group.ownMember ? signer : null;
    },

    /** The own address an invite listing `listed` is admitted with
     *  (GROUPS-DISTRO-DESIGN.md §8.1, either path): the D this device holds
     *  now when the list names it (a list naming the device too gives D: the
     *  user acts as D only), else null (the device) when it names the
     *  device; undefined when it names neither, and the invite is not for
     *  this user (§9.3). */
    _inviteOwnMember(listed) {
        const nowD = DistroManager.has ? DistroManager.lxmfDeliveryHash : null;
        if (nowD && listed.includes(nowD)) return nowD;
        const device = this.ownHash ?? ownLxmfDestinationHash();
        return device && listed.includes(device) ? null : undefined;
    },

    /** On the distro path the user is also the D this device holds and
     *  D's known siblings, whatever the group (GROUPS-DISTRO-DESIGN.md
     *  §6.3): D first. Empty without a distro. */
    _distroSelf() {
        const d = DistroManager.has ? DistroManager.lxmfDeliveryHash : null;
        return d ? [d, ...KnownSiblingsStore.of(d)] : [];
    },

    /** Whether `hash` is a known sibling (§9.1) of the user's D in `group`
     *  (its own address, when a distro) or of the D this device holds. */
    _isKnownSibling(group, hash) {
        const distros = [group?.ownMember, DistroManager.has ? DistroManager.lxmfDeliveryHash : null];
        return distros.some(d => d && KnownSiblingsStore.has(d, hash));
    },

    /** §8.7: the text a D-group shows when this device can no longer sign
     *  for its own address (D given up or replaced), shown with "Delete from
     *  this device"; null when it can, and for a group whose own address is
     *  the device. The words are James's (2026-10-11), the address its first
     *  8 hex characters and "…", as on both phones. */
    groupFormerDistroText(group) {
        if (!group?.ownMember || this._groupSigner(group)) return null;
        return `This group uses your distro address ${shortHash(group.ownMember)}, which is no longer on this device. New messages in it don't reach this device, and you can't post, join or leave from here. Import that distro again to use the group here.`;
    },
    get cfg() { return this._cfg || DEFAULT_CONFIG; },

    onStatus(fn) { this._onStatus.push(fn); },
    onBusy(fn) { this._onBusy.push(fn); },
    onMessage(fn) { this._onMsg.push(fn); },
    onSendProgress(fn) { this._onSendProgress.push(fn); },
    onAttachmentState(fn) { this._onAttachmentState.push(fn); },
    onTick(fn) { this._onTick.push(fn); },

    // =========================================================================
    //  REACTIONS — REACTIONS-DESIGN.md
    // =========================================================================

    /**
     * §3 apply_reaction: reactor `reactor`'s reaction `emoji` ("" taken
     * back), made at `at` (ms), on `record` of conversation `convHash` in
     * `store` (MsgStore or GroupMsgStore). A reaction as new as the one the
     * reactor holds there, or older, is ignored (lib/reactions.js
     * applyReaction). The open chat is told with a "reaction" event, which
     * repaints the record's chips and nothing else: no bubble, no
     * notification, no unread, the chat list's order unchanged. Returns
     * whether the record changed.
     */
    _applyReaction(store, convHash, record, reactor, emoji, at) {
        const next = applyReaction(record.reactions, reactor, emoji, at);
        const tag = `${emoji ? `reaction ${emoji}` : "reaction taken back"} by ${reactor.slice(0, 12)} on ${record.id} in ${convHash.slice(0, 12)}`;
        if (!next) {
            console.log(`[retichat] ${tag} ignored: the reaction held from it is as new or newer`);
            return false;
        }
        store.update(convHash, record.id, { reactions: next });
        record.reactions = next;
        console.log(`[retichat] ${tag} applied`);
        Harness.event("reaction", { conv: convHash.slice(0, 12), id: record.id, by: reactor.slice(0, 12), emoji });
        this._onMsg.forEach(fn => fn({ kind: "reaction", id: record.id }, convHash));
        return true;
    },

    /**
     * §3, every receive path: a received reaction (lib/message_fields.js
     * readReaction's reading, not null and not `notAMap`) applied, or dropped with one
     * line. `chat` says where it arrived: { store, convHash, reactor, at
     * (ms), where (for the log), byPostId (a Group: REACTION_TO is the 16
     * bytes of the post's id, else the 32 of a message's LXMF hash) }. The
     * target is looked for in that conversation only (find_target): a
     * reactor reaches only messages of a chat they are part of, and nothing
     * here makes a chat or a contact. Returns whether it was applied.
     */
    _takeReaction(reaction, chat) {
        if (reaction.problem) {
            console.log(`[retichat] reaction dropped: ${reaction.problem} (${chat.where})`);
            return false;
        }
        const to = Buffer.from(reaction.to).toString("hex");
        const records = chat.store.get(chat.convHash);
        const target = chat.byPostId
            ? (to.length === 32 ? records.find(m => m.postId === to && m.dir !== "system") : null)
            : (to.length === 64 ? records.find(m => m.lxmfHash === to && m.dir !== "system") : null);
        if (!target) {
            console.log(`[retichat] reaction dropped: target ${to.slice(0, 16) || "(empty)"} not in ${chat.where}`);
            return false;
        }
        this._applyReaction(chat.store, chat.convHash, target, chat.reactor, reaction.content, chat.at);
        return true;
    },

    /**
     * §2: the user's reaction `emoji` ("" takes theirs back) to `record`,
     * a message of the direct chat with `contact`, by its LXMF hash. An
     * otherwise-empty LXMF message (no title, no content) carrying only
     * FIELD_REACTION, signed as whoever sends now, sent the way a text
     * message goes (_dispatchReaction: direct, the propagated copy as its
     * fallback; no retry, no wait), and applied here at once with its own
     * time. Sending as the distro, the Distro Sync of this send is owed too
     * (RFed SPEC §17.11, REACTIONS-DESIGN.md §5.2), carrying its 0x40 and
     * its hash. No bubble, no record of its own. Throws, with why, when it
     * cannot go now: nothing is then applied or sent.
     */
    async sendReaction(contact, record, emoji) {
        if (!record?.lxmfHash || !/^[0-9a-f]{64}$/.test(record.lxmfHash)) throw new Error("This message cannot be reacted to: its LXMF hash is not known here.");
        if (!contact?.publicKey) throw new Error("No public key for this contact yet.");
        if (!this._initialized || this._exchangeIsDown()) throw new Error("Not connected: the reaction was not sent.");
        // The max stamp setting: above it only with the user's yes, asked
        // before (App._react); without one it is not sent, nor applied.
        const stampAllowed = this._stampAllowance?.contactHash === contact.destHash ? this._stampAllowance.cost : null;
        this._stampAllowance = null;
        const above = this.stampAskedAbove?.(contact.destHash);
        if (above && !(stampAllowed >= above.cost)) throw new Error(`they ask for a stamp of cost ${above.cost}, above your max stamp of ${above.max} (Settings)`);
        const sender = this.sendingIdentity();
        const to = Buffer.from(record.lxmfHash, "hex");
        const fields = new Map([[Field.REACTION, reactionField(to, emoji)]]);
        await this._rememberLxmfKey(fromHex(contact.publicKey));
        const message = await packMessage({
            source: sender.identity,
            destinationHash: fromHex(contact.destHash),
            sourceHash: fromHex(sender.hash),
            timestamp: Date.now() / 1000,
            title: "",
            content: "",
            fields,
        });
        const hash = message.hashHex;
        console.log(`[retichat] ${emoji ? `Reaction ${emoji}` : "Reaction taken back"} on ${record.lxmfHash.slice(0, 12)} to ${contact.destHash.slice(0, 12)} as ${sender.hash.slice(0, 12)} (${hash.slice(0, 12)})`);
        this._applyReaction(MsgStore, contact.destHash, record, sender.hash, emoji, sentTimeMs(message.timestamp));
        if (stampAllowed) message.stampAllowed = stampAllowed;
        this._dispatchReaction(contact, message);
        if (sender.isDistro && contact.destHash !== sender.hash) {
            this._sendDistroSentCopy(contact.destHash, "", "", { hash, reaction: { to, content: emoji } }).catch(error => {
                console.warn(`[distro] ⚠️ Sent-copy of a reaction to the distro for ${contact.destHash.slice(0,8)} failed:`, error.message);
                Harness.error("distro-sent-copy", error);
            });
        }
        return hash;
    },

    /**
     * A reaction's LXMF message to `contact`, the way lib/lxmf sends a
     * message on its own plan (LXMF_BEHAVIOUR.md §6.3, §6.4): directly, its
     * propagated copy, the same bytes, when the direct attempt fails or
     * nothing proved it within the contact's propagation delay; to a distro
     * address only propagated, at once. Nothing is retried and nothing waits
     * for it; each outcome is said in one line.
     */
    _dispatchReaction(contact, message) {
        const tag = `reaction ${message.hashHex.slice(0, 12)} to ${contact.destHash.slice(0, 8)}`;
        const outgoing = this._lxmf.send(message, {
            unreachable: ContactStore.propagationDelay(contact.destHash) < 5,
            ...(message.stampAllowed ? { maxStampCost: message.stampAllowed } : {}),
        });
        outgoing.once("delivered", () => console.log(`[retichat] ✅ ${tag}: delivered`));
        outgoing.once("sent", () => console.log(`[retichat] ✓ ${tag}: the propagation node took it`));
        outgoing.once("failed", (error) => console.warn(`[retichat] ✗ ${tag}: it did not go: ${error?.message ?? error}`));
    },

    /**
     * §4: the user's reaction `emoji` ("" takes theirs back) to `record`, a
     * post of Group `groupId`, by its post id: the usual Group envelope
     * (GROUP_ID, GROUP_SENDER the group signer, no action), no content, and
     * FIELD_REACTION whose REACTION_TO is the 16 bytes of the post's id,
     * Group Fanned out like a post (same members, signed by the group
     * signer), applied here at once. Taking part as the distro, the Distro
     * Sync of Group actions owes its `react` (§5.3) once its first member
     * envelope was handed on, or at once with no member to send to, as a
     * post's is. A post without an id (from a client older than reactions)
     * is not offered. Throws, with why, when it cannot go now.
     */
    async sendGroupReaction(groupId, record, emoji) {
        const group = GroupStore.get(groupId);
        if (!group || group.groupStatus !== "active") throw new Error("Reactions go only to a group joined here.");
        if (!record?.postId || !/^[0-9a-f]{32}$/.test(record.postId)) throw new Error("This post cannot be reacted to: it came without a post id.");
        const signer = this._groupSigner(group);
        if (!signer) throw new Error(this.groupFormerDistroText(group) ?? "This device's identity is not loaded");
        if (!this._initialized || this._exchangeIsDown()) throw new Error("Not connected: the reaction was not sent.");
        const to = Buffer.from(record.postId, "hex");
        reactionField(to, emoji); // a content no receiver would take throws here, before anything is applied
        const at = Date.now();
        this._applyReaction(GroupMsgStore, groupId, record, signer.hash, emoji, at);
        const mine = this._groupSelf(group);
        const targets = [...group.members.entries()]
            .filter(([hash, status]) => !mine.has(hash) && status === "accepted")
            .map(([hash]) => hash);
        const oweReact = () => this._syncGroupAction("react", groupId, { content: emoji, atMs: at, postId: record.postId });
        const fanout = this._fanoutGroupEnvelope(targets, "", {
            groupId,
            groupName: group.groupName,
            groupSender: signer.hash,
            reaction: { to, content: emoji },
        }, signer, oweReact);
        if (targets.length === 0) oweReact();
        const delivery = await fanout;
        console.log(`[retichat] 👥 ${emoji ? `Reaction ${emoji}` : "Reaction taken back"} on post ${record.postId.slice(0, 8)} of group ${groupId.slice(0, 8)} delivered to ${delivery.fulfilled} of ${delivery.total} member(s)`);
        return delivery;
    },

    /**
     * Keep the attachments a received (or sent) message carries: each one's
     * bytes go to the attachment store under "<msgId>:<index>", and the record
     * gets {key, name, mime, size, sha256, field, stored}. `found` is
     * lib/message_fields.js attachmentsFromFields's list (its `skipped` count of entries that
     * could not be read is kept too, and so is `fieldsUnreadable`, a fields
     * map that could not be decoded at all: the bubble says so). Called right
     * after the record is added and before anyone is told of it. `stored`
     * starts "saving" and becomes "persisted", "session" or "failed" when the
     * write lands; anything but "persisted" is shown on the bubble.
     * Returns the record as updated.
     */
    _keepAttachments(store, convHash, record, found, fieldsUnreadable = null) {
        const list = found ?? [];
        const metas = list.map((a, i) => ({
            key: attachmentKey(record.id, i),
            name: a.name,
            mime: a.mime,
            size: a.bytes.length,
            sha256: toHex(sha256(a.bytes)),
            field: a.field,
            stored: "saving",
        }));
        const changes = {};
        if (metas.length) changes.attachments = metas;
        if (list.skipped) changes.attachmentsSkipped = list.skipped;
        if (fieldsUnreadable) changes.fieldsUnreadable = true;
        if (!Object.keys(changes).length) return record;
        const updated = store.update(convHash, record.id, changes) ?? Object.assign(record, changes);
        if (list.skipped || fieldsUnreadable) {
            console.warn(`[attachments] message ${record.id} kept without ${fieldsUnreadable ? "its fields (unreadable: " + fieldsUnreadable + ")" : list.skipped + " malformed attachment(s)"}`);
        }
        if (!metas.length) return updated;
        Promise.all(list.map((a, i) => Attachments.put(metas[i].key, a.bytes))).then((results) => {
            const current = store.get(convHash).find(m => m.id === record.id);
            if (!current?.attachments) return;   // deleted meanwhile
            const byKey = new Map(metas.map((m, i) => [m.key, results[i]]));
            let unsaved = false;
            const attachments = current.attachments.map((m) => {
                const r = byKey.get(m.key);
                if (!r) return m;
                if (r.stored !== "persisted") unsaved = true;
                return { ...m, stored: r.stored, ...(r.error ? { storeError: r.error } : {}) };
            });
            store.update(convHash, record.id, { attachments });
            if (unsaved) {
                console.warn(`[attachments] message ${record.id}: not saved to IndexedDB — kept for this session only`);
                this._onAttachmentState.forEach(fn => fn(convHash, record.id));
            }
        });
        return updated;
    },

    /** The stored record with id `msgId`, in a DM or a group: {store, convHash, record}. */
    _findRecord(msgId) {
        for (const c of ContactStore.getAll()) {
            const record = MsgStore.get(c.destHash).find(m => m.id === msgId);
            if (record) return { store: MsgStore, convHash: c.destHash, record };
        }
        for (const g of GroupStore.getAll()) {
            const record = GroupMsgStore.get(g.groupId).find(m => m.id === msgId);
            if (record) return { store: GroupMsgStore, convHash: g.groupId, record };
        }
        return null;
    },

    /**
     * The attachments of stored message `msgId`, each read back from where
     * the page keeps it (IndexedDB, or this tab's memory when it is
     * session-only): [{name, size, sha256, mime, field, stored}], [] for a
     * message with none. size and sha256 are of the bytes read back (null
     * when nothing holds them any more). The staging harness's hook
     * (test-harnesses/staging/lib/attach.mjs HOOK_CONTRACT).
     */
    async attachmentsFor(msgId) {
        const found = this._findRecord(msgId);
        const out = [];
        for (const meta of found?.record?.attachments ?? []) {
            const bytes = await Attachments.readBack(meta.key);
            out.push({
                name: meta.name,
                size: bytes ? bytes.length : null,
                sha256: bytes ? toHex(sha256(bytes)) : null,
                mime: meta.mime,
                field: meta.field,
                stored: meta.stored,
            });
        }
        return out;
    },

    /**
     * Why a DM with these attachments ([{name, bytes}]) cannot be sent, or
     * null (lib/attachment_limits.js): at most MAX_ATTACHMENTS, within LXMF's
     * delivery limit, and within what the propagation node announced it
     * holds in one upload. Checked before anything is stored.
     */
    attachmentRefusal(contact, content, attachments) {
        if (!attachments?.length) return null;
        return attachmentRefusal({
            count: attachments.length,
            packedSize: estimatePackedSize(content, attachments),
            deliveryLimit: DELIVERY_LIMIT_BYTES,
            perSyncKb: this._propagationLimits()?.perSyncKb ?? null,
        });
    },

    /** An outgoing record's attachments as [[name, bytes], ...], for
     *  setAttachmentFields, from the bytes this tab holds now (sync:
     *  _sendPacket packs in the same tick it is called). null for a record
     *  with none; throws when one is not held. */
    _attachmentFieldNow(record) {
        if (!record?.attachments?.length) return null;
        return record.attachments.map((meta) => {
            const bytes = Attachments.peek(meta.key);
            if (!bytes) throw new Error(`the attachment ${meta.name} is not in memory to send`);
            return [meta.name, bytes];
        });
    },

    /** As _attachmentFieldNow, reading the bytes from the store if need be.
     *  Rejects when the store no longer holds one (a session-only
     *  attachment after a reload). */
    async _attachmentField(record) {
        if (!record?.attachments?.length) return null;
        const field = [];
        for (const meta of record.attachments) {
            const bytes = await Attachments.get(meta.key);
            if (!bytes) throw new Error(`the attachment ${meta.name} is no longer held (it was kept for an earlier session only)`);
            field.push([meta.name, bytes]);
        }
        return field;
    },

    /** Update the delivery status of an outgoing message (e.g. "proved", "failed"). */
    updateMessageStatus(contactHash, msgId, newStatus) {
        MsgStore.updateStatus(contactHash, msgId, newStatus);
    },

    _setStatus(s, type) {
        if (type) this._connType = type;
        if (this._status === s) return;
        this._status = s;
        Harness.event("status", { status: s, connType: this._connType });
        if (s === "online") Harness.markReady();
        this._onStatus.forEach(fn => fn(s));
    },

    /** Work of the kind `reason` started (`on`) or ended. The listeners
     *  hear when a kind starts or stops, not each piece of it. */
    busy(reason, on) {
        const was = this._busy.has(reason);
        const count = (this._busy.get(reason) ?? 0) + (on ? 1 : -1);
        if (count > 0) this._busy.set(reason, count);
        else this._busy.delete(reason);
        if (this._busy.has(reason) !== was) this._onBusy.forEach(fn => fn());
    },

    /** `work()`, counted as work of the kind `reason` until it settles. */
    async busyWith(reason, work) {
        this.busy(reason, true);
        try {
            return await work();
        } finally {
            this.busy(reason, false);
        }
    },

    /**
     * What this connection takes from its exchange interface, hooked before
     * addInterface() connects it. Each event counts only while `iface` is
     * this connection's: one that lands after disconnect() belongs to the
     * stopped interface.
     */
    _followExchange(iface) {
        const current = () => this._iface === iface;
        iface.on("registered", () => {
            if (current()) this._onExchangeRegistered();
        });
        // The status dot follows the exchange itself (U6): "up" on its first
        // 200 after a registration or a failure, "down" on a failure. Until
        // 2026-09-25 a 2 s monitor showed online whenever the interface held
        // credentials, so a dead exchange stayed green.
        //
        // The exchange coming back ("up" after a "down", once it had been
        // up) is also an explicit event for the persistent links, the web's
        // interface up-edge (app-links interface_online, lib.rs:1040): an
        // outage long enough to time out rfed.link or the propagation link
        // leaves them down, and nothing else brings them back while the tab
        // stays visible and idle (rfed announces every 65 minutes). The
        // connection's first "up" is not one: that is initialization, which
        // the registration and the announces drive (§5).
        //
        // That return is also the event that sends what is owed to the
        // distro and never left the device while the exchange was down
        // (_sendDistroNeverLeft; James, 2026-10-06, DESIGN_PRINCIPLES §3,
        // what a device owes its distro): nothing was sent, so it was no
        // failure, and a short outage leaves the propagation link up, so no
        // coming-up follows to send it. It is the interface's own up-edge,
        // not the window's "online", which says only that the browser has a
        // network: that makes the interface check (PostInterface.check), and
        // the "up" it then emits, if the exchange answers, is this.
        //
        // Neither moves the status once this connection's exchange is found
        // blocked by the page's policy (exchangeBlocked, _exchangeIsBlocked):
        // it stays "blocked"; nor once the PHP node's answer stopped it
        // (exchangeStopped, _exchangeIsStopped): it stays "stopped", its
        // reason under the status dot. The interface's events are heard on a later
        // task (EventEmitter.emit), so the "down" of the first request the
        // browser refused can be heard after the refusal's
        // securitypolicyviolation has stopped the interface; until
        // 2026-10-01 it then turned "blocked" back to "offline", and the
        // line under the status dot went.
        let wasUp = false;
        let wentDown = false;
        iface.on("up", () => {
            if (!current() || this.exchangeBlocked || this.exchangeStopped) return;
            this._setStatus("online");
            const back = wasUp && wentDown;
            wasUp = true;
            wentDown = false;
            if (back) {
                this._onPageResume("exchange back");
                this._sendDistroNeverLeft("exchange back");
            }
        });
        iface.on("down", () => {
            if (!current() || this.exchangeBlocked || this.exchangeStopped) return;
            this._setStatus("offline");
            wentDown = true;
        });
        iface.on("lost", (lost) => {
            if (current()) this._onPacketsLost(lost);
        });
        iface.on("stopped", (reason) => {
            if (current()) this._exchangeIsStopped(iface, reason);
        });
    },

    /**
     * The saved exchange URL `exchangeUrl` that connection `iface` was given
     * (loadConfig: saved in this browser and not the node's own), checked
     * against the page's own Content-Security-Policy with the check
     * Settings makes (PagePolicy.blockedReason, lib/connect_policy.js). One
     * saved before Settings checked it (a71c32a), or edited in storage, can
     * be one the policy blocks: the browser then refuses every request to
     * it before it is sent, and the page would sit offline with nothing to
     * say why. Found blocked, the interface is stopped (PostInterface.block:
     * nothing is asked of that URL again, and what is sent through it fails
     * at once) and the status is "blocked", which the page says where it
     * shows the connection status (App._applyStatusDot) until the user
     * changes the URL in Settings. The client behind it stays as built, as
     * it is while the exchange is down. Run alongside the connection
     * (connect), so the interface's first request, refused by the browser,
     * is made before this answer; the browser's refusal is heard on its
     * own (_watchExchangeRefusal), whichever comes first stops the
     * interface (_exchangeIsBlocked), and a page load with a blocked URL
     * costs one securitypolicyviolation. A policy that cannot be read
     * decides nothing (blockedReason). Only for this connection: one a
     * disconnect has ended (Settings saved another URL, another tab took
     * over) is not this check's to stop.
     */
    async _checkSavedExchange(iface, exchangeUrl) {
        const blocked = await PagePolicy.blockedReason(exchangeUrl);
        if (blocked) this._exchangeIsBlocked(iface, exchangeUrl, blocked, "policy");
    },

    /**
     * The browser's own word that this page's Content-Security-Policy blocks
     * connection `iface`'s exchange at `exchangeUrl`: a securitypolicyviolation
     * event on the document naming one of the requests the interface makes
     * there, refused under a policy the browser enforces
     * (exchangeRefusalFromViolation, lib/connect_policy.js). The browser
     * refuses the first request to a blocked exchange before it is sent and
     * fires the event for it, a definite event with no read and no wait, so
     * a blocked exchange is said even when the page's server never answers
     * the policy read (_checkSavedExchange): its interface is stopped and
     * the page says so (_exchangeIsBlocked), with the reason the event's
     * policy gives. Heard for any exchange URL, the node's own included (it
     * costs no request; deploy.sh's boot gate keeps the node's own
     * unblocked). Hooked before addInterface() makes the first request,
     * unhooked by disconnect() or the next connection's hook. Until
     * 2026-10-01 a blocked saved URL whose policy read went unanswered left
     * the page offline with nothing said, its interface asking again every
     * reconnect wait, each request refused.
     */
    _watchExchangeRefusal(iface, exchangeUrl) {
        this._exchangeRefusalWatch?.();
        const listener = (event) => {
            const reason = exchangeRefusalFromViolation(event, exchangeUrl, location.href);
            if (reason) this._exchangeIsBlocked(iface, exchangeUrl, reason, "violation");
        };
        // The page's document, or the session's worker itself: a refusal is
        // told where the request was made (LXMF_BEHAVIOUR.md §11.1).
        const target = typeof document !== "undefined" ? document : globalThis;
        target.addEventListener("securitypolicyviolation", listener);
        this._exchangeRefusalWatch = () => target.removeEventListener("securitypolicyviolation", listener);
    },

    /**
     * Connection `iface`'s exchange at `exchangeUrl` is blocked by this
     * page's own Content-Security-Policy, for `reason`, as `found` ("policy":
     * the policy read says so, _checkSavedExchange; "violation": the browser
     * refused a request to it, _watchExchangeRefusal). The interface is
     * stopped (PostInterface.block: nothing is asked of that URL again, and
     * what is sent through it fails at once), the reason kept for Settings
     * and the status set "blocked". Once per connection, whichever is found
     * first, and only while `iface` is this connection's.
     */
    _exchangeIsBlocked(iface, exchangeUrl, reason, found) {
        if (this.exchangeBlocked || this._iface !== iface) return;
        this.exchangeBlocked = reason;
        const how = found === "violation" ? "the browser refused a request to it" : "found by reading the policy";
        console.warn(`[retichat] The exchange URL ${exchangeUrl} is blocked by this page's Content-Security-Policy (${how}): its interface is stopped. ${reason}`);
        Harness.event("exchange-blocked", { exchangeUrl, found });
        iface.block("the exchange URL is blocked by this page's Content-Security-Policy");
        this._setStatus("blocked");
    },

    /**
     * Connection `iface`'s interface stopped on the PHP node's answer
     * (PostInterface "stopped", REGISTRATION-STAGE1.md §10): another tab or
     * device of this identity connected after it (§8), the PHP node refused
     * the registration, or this page is out of date. Nothing is asked of the
     * PHP node again until a reload or a reconnect. `reason` is the sentence
     * the person reads, kept as this connection's own state and shown under
     * the status dot (App._applyStatusDot), with the status "stopped"; from
     * here on the interface's "up" and "down" move nothing (_followExchange).
     * Once per connection, and only while `iface` is this connection's.
     */
    _exchangeIsStopped(iface, reason) {
        if (this.exchangeStopped || this.exchangeBlocked || this._iface !== iface) return;
        this.exchangeStopped = reason;
        console.warn(`[retichat] The PHP node's answer stopped this connection: ${reason}`);
        Harness.event("exchange-stopped", { reason });
        this._setStatus("stopped");
    },

    async connect() {
        if (!IdMgr.has) throw new Error("No identity");
        // D11: only the tab holding this identity's lock registers with the
        // exchange. A second registration rotates the node's session token
        // and knocks the other tab's session out.
        if (!ActiveTab.held) throw new Error("Retichat is active in another tab");
        // LXMF_BEHAVIOUR.md §11.1: what a stopped session left on its way.
        this._decideStoppedSends();
        this._cfg = await loadConfig();
        // Taken over while the config loaded: disconnect() has already run
        // and the lock is gone, so this connection must not start.
        if (!ActiveTab.held) return;
        // Builds before 2026-10-14 kept the exchange session, its token in
        // plain text, in localStorage as rns_exchange_creds_<hash16>, and
        // took it away at each connect. lib/post keeps nothing there, so
        // what such a build left is removed here, as it was then.
        // They were in the page's own localStorage (which a shared worker has
        // none of: a tab that runs the session cleans it there), never moved
        // to the session's storage, which is cleaned too.
        try {
            for (const store of new Set([localStorage, globalThis.localStorage])) {
                if (!store) continue;
                for (const key of store.keys?.() ?? Object.keys(store)) if (key.startsWith("rns_exchange_creds_")) store.removeItem(key);
            }
        } catch (e) {}
        this.exchangeBlocked = null;
        this.exchangeStopped = null;

        // The RFed node in use at this start: home, or the backup while it is
        // activated (RFed.md §7.3).
        this._rfedUsing = this._backupInUseAtStart();

        // Resolve propagation node hash: explicit override, or derive from
        // the RFed node in use (while the backup is activated, LXMF goes to
        // its lxmf.propagation: the plan's §7).
        if (this._cfg.lxmfPropagationOverride) {
            this._cfg.propagationNodeHash = this._cfg.lxmfPropagationOverride;
        } else if (this._rfedNodeInUse()) {
            this._cfg.propagationNodeHash = Rfed.propagationAddress(this._rfedNodeInUse());
        }
        // A key kept for another propagation node (the node in use changed
        // since it was learned) is not this one's: a link built from it
        // would go to the other. This one's announce brings its own.
        const keptKey = this._cfg.propagationNodePubKey;
        if (keptKey && this._cfg.propagationNodeHash) {
            let ours = false;
            try {
                ours = addressHexOf(fromHex(keptKey), "lxmf.propagation") === this._cfg.propagationNodeHash;
            } catch (e) {}
            if (!ours) this._cfg.propagationNodePubKey = "";
        }
        console.log(`[retichat] Propagation node: ${this._cfg.propagationNodeHash.slice(0,12)}...`);

        // Reset all propagation timers to 5s on fresh open
        ContactStore.resetPropagationTimers();

        this._setStatus("connecting");

        // HTTP Exchange (Reticulum-php) — the only transport.
        if (!this._cfg.exchangeUrl) {
            this._setStatus("offline");
            throw new Error("No exchangeUrl configured. Set exchangeUrl in config.json.");
        }

        // The connection: an Endpoint (lib/reticulum) on a PostInterface to
        // the PHP node (lib/post), and lib/lxmf's client on the endpoint.
        const endpoint = new Endpoint({ log: rnsLog });
        this._endpoint = endpoint;
        console.log("[rns] HTTP exchange →", this._cfg.exchangeUrl);
        // The identity signs the registration and decrypts its session
        // token (Reticulum-post spec/POST.md §4).
        const iface = new PostInterface({ url: this._cfg.exchangeUrl, identity: IdMgr.id, name: this._cfg.interfaceName });
        this._iface = iface;
        // The browser's refusal of this exchange under the page's policy, a
        // definite event, heard from the interface's first request on.
        this._watchExchangeRefusal(iface, this._cfg.exchangeUrl);
        this._followExchange(iface);
        endpoint.attach(iface);
        this._connType = "exchange";

        // An exchange URL saved in this browser (loadConfig; never the
        // node's own) is checked against the page's Content-Security-Policy
        // while the interface connects, with the check Settings makes
        // (_checkSavedExchange). Nothing waits on it: everything else here
        // is built as for any URL, so a check the page's server is slow to
        // answer, or never answers, holds back neither the exchange nor the
        // client (§5: the two are independent; only what the status says
        // depends on both). Until 2026-10-01 connect() awaited it first and
        // returned for a blocked URL before it built the router, so the
        // page stayed usable with no router behind it (an accept said keys
        // were missing, or threw halfway), and a read that never came back
        // kept even an allowed exchange from ever being asked.
        this._exchangeCheck = this._cfg.exchangeUrlSaved
            ? this._checkSavedExchange(iface, this._cfg.exchangeUrl).catch((e) => console.error("[retichat] Checking the saved exchange URL against this page's Content-Security-Policy failed:", e?.message || e))
            : null;

        // The keys LXMF signatures are checked against (lxmfKeysToRemember),
        // with the ratchets kept for them (PeerRatchets).
        await this._rememberLxmfKeys();
        await this._knowRfedNodes();
        if (this._endpoint !== endpoint) return; // disconnected meanwhile

        // LXMF: lib/lxmf's client, with the Announce Display Name its
        // announces carry (DISPLAY_NAMES.md §2.2; nil until the user sets
        // one) and the privacy filter, which it asks before it proves or
        // reads anything (PrivacyFilter.lxmfFilter), then again before the
        // proof (lxmfAccept). What it remembers (its seen hashes, the
        // propagated messages it holds, the tickets senders gave, the
        // delivery address's ratchets) is kept where the web client kept it
        // before the switch (lxmfStore).
        const lxmf = new LxmfClient({
            endpoint,
            identity: IdMgr.id,
            store: lxmfStore(ownLxmfDestinationHash()),
            filter: (asked) => PrivacyFilter.lxmfFilter(asked),
            accept: (asked) => PrivacyFilter.lxmfAccept(asked),
            displayName: OwnNames.announce,
            // The max stamp setting (James, 2026-11-29).
            maxStampCost: this.maxStampCost?.() ?? 20,
        });
        await lxmf.start();
        if (this._endpoint !== endpoint) return;
        // In the order lib/lxmf hands them over: a record can wait on a key
        // check (_recordOf), and the next message waits behind it.
        lxmf.on("message", (event) => {
            this._messageChain = this._messageChain
                .then(() => this._recordOf(event))
                .then((record) => this._takeLxmfMessage(record))
                .catch((e) => console.error(`[retichat] A received message could not be taken: ${e?.stack ?? e}`));
        });
        lxmf.on("notification", (event) => this._onDeliveryNotification(event));
        if (this._cfg.propagationNodeHash) await lxmf.setPropagationNode(fromHex(this._cfg.propagationNodeHash));
        if (this._endpoint !== endpoint) return;
        // Only now the client counts as there (App._groupActionsReady): it
        // has its delivery address and its listeners.
        this._lxmf = lxmf;
        endpoint.on("announce", (announce) => this._onAnnounce(announce));

        if (this._cfg.announceIntervalMs > 0) {
            this._annTimer = setInterval(() => this._tick(), this._cfg.announceIntervalMs);
        }

        // The page events that re-drive the persistent links (online,
        // visible, back from the back/forward cache). Unhooked by
        // disconnect(), so a stopped or taken-over tab drives nothing.
        this._hookPageLifecycle();

        // The client is built: the start has finished, and the page offers
        // the group acts it greyed until now (App._groupActionsReady,
        // _syncGroupActions: an onStatus listener). Whether the exchange
        // answers is another matter, which they do not wait for.
        this._onStatus.forEach(fn => fn(this._status));

        console.log(`[rns] Connecting via ${this._connType}...`);
        // Last, so nothing arrives before everything above is in place.
        iface.start();
    },

    /**
     * A message lib/lxmf's client received, on any path (opportunistic, a
     * link packet or Resource, fetched from the node or pushed by RFed),
     * once its privacy filter, its proof and its seen hashes have handled it
     * (LXMF_BEHAVIOUR.md §7.4): `lxmfMsg` is the app's record of it
     * (lib/retichat_message.js messageRecord).
     */
    _takeLxmfMessage(lxmfMsg) {
            const srcHash = lxmfMsg.sourceHash?.toString("hex");
            const content = lxmfMsg.content?.toString() ?? "";
            const title = lxmfMsg.title?.toString() ?? "";
            const ts = lxmfMsg.timestamp;

            // Every message here has passed the privacy filter: the router
            // asked PrivacyFilter before it proved or parsed it, and a
            // dropped one never reaches this handler.
            console.log(`[retichat] 📥 RX message: src=${srcHash?.slice(0,12) ?? "???"}... title="${title.slice(0,40)}" content="${content.slice(0,80)}" ts=${ts} fields=${lxmfMsg.fields?.size ?? 0}`);
            console.log(`[retichat]   ownHash=${RnsClient.ownHash?.slice(0,12)} msg.destHash=${lxmfMsg.destinationHash?.toString("hex")?.slice(0,12)}`);

            if (!srcHash) return;

            // ---- Duplicate message ----
            // The same LXMF message can arrive twice: direct, then as the
            // propagated copy fetched from the node. lib/lxmf drops the
            // second before it reaches here (LXMF_BEHAVIOUR.md §7.4 step 5,
            // its seen hashes kept where LxmfSeen kept them, lxmfStore), so a
            // transfer, a group action, a proof or a bubble never runs twice.
            const lxmfHashHex = lxmfMsg.hash ? Buffer.from(lxmfMsg.hash).toString("hex") : null;

            // ---- Display name (field 0xD1) ----
            // DISPLAY_NAMES.md §5.2, on every path that yields an LXMF
            // message, group messages included: the name belongs to the LXMF
            // source (a relayed group message names the relayer, never
            // GROUP_SENDER), and whether it is taken depends on the
            // signature — validated sets or clears it, a source whose key is
            // not known yet only fills an empty name, an invalid signature
            // changes nothing. The message itself is kept either way, as the
            // reference and the native clients keep it. Only a message newer
            // than the one that last set or cleared the name counts (§5.2
            // order: a propagated copy can land after a later direct one).
            // A sender with no row yet gets one where its message is kept:
            // the DM below, a group message in _handleGroupMessage. The name
            // is taken after the privacy filter's decision, never before: the
            // router asks PrivacyFilter before this handler hears of a
            // message, so a dropped one records no name (iOS applies it only
            // once its policy accepts the message, ChatRepository.swift
            // handleIncomingMessage).
            const nameField = lxmfMsg.displayName; // read from the payload bytes (lib/retichat_message.js messageRecord)
            const signatureState = lxmfMsg.signatureState ?? "invalid";
            if (!lxmfMsg.signatureValidated) {
                console.log(`[retichat] RX message from ${srcHash.slice(0,12)}: signature ${signatureState}`);
            }
            ContactStore.acceptMessageName(srcHash, nameField, signatureState, lxmfMsg.timestamp);

            // ---- Distro identity transfer detection ----
            // FIELD_CUSTOM_TYPE == "rfed.distro.transfer", key in
            // FIELD_CUSTOM_DATA (RFed SPEC §17.9). Checked BEFORE the ticket
            // check. Field 0x0D is upstream FIELD_EVENT and is not read.
            // Read from the message's bytes, integer keys only, a str or bin
            // each (lib/message_fields.js customText), as both phones
            // read it: until 2026-10-11 a 0xFC that was no str or bin (5)
            // made a message with a group id a transfer here, lost for a
            // wrong key length, and a group message on the phones.
            const distroKeyHex = distroTransferKeyFromFields(lxmfMsg.groupFields);
            if (distroKeyHex !== null) {
                this._handleDistroIdentityTransfer(lxmfMsg, srcHash, distroKeyHex);
                return;
            }

            // ---- Group message detection ----
            // Check for group fields BEFORE the ticket/epty-content check,
            // since group protocol messages carry content. Read from the
            // message's fields as the phones key them (lib/retichat_message.js groupInfoOf), never from msgpackr's
            // map, which keeps the last of a repeated key and is empty when
            // the fields hold an ext it does not know: until 2026-10-11 such
            // a group message was another group message here than on the
            // phones, or a DM (RFed SPEC §17.14 "Repeated keys").
            const groupInfo = lxmfMsg.groupInfo;
            if (groupInfo && groupInfo.groupId) {
                this._handleGroupMessage(lxmfMsg, srcHash, content, groupInfo);
                return;
            }

            // ---- Reaction (REACTIONS-DESIGN.md §3) ----
            // Before anything that stores a bubble, makes a row or proves a
            // ticket: a reaction carries no content, so the delivery
            // notification test below would take one that has a ticket. It
            // is applied to the message of this chat it names, or dropped
            // with one line; never a bubble, a contact or a chat. A
            // reaction whose signature fails is not its source's, and is
            // dropped. A 0x40 that is no map is no reaction: the message
            // goes on as it always did.
            const reaction = lxmfMsg.reaction ?? null;
            if (reaction?.notAMap) {
                console.log(`[retichat] RX message from ${srcHash.slice(0,12)}: ${reaction.problem}; read as a message, not a reaction`);
            } else if (reaction) {
                if (signatureState === "invalid") {
                    console.log(`[retichat] reaction dropped: its signature does not verify, so it is not ${srcHash.slice(0,12)}'s (direct)`);
                } else {
                    this._takeReaction(reaction, { store: MsgStore, convHash: srcHash, reactor: srcHash,
                        at: sentTimeMs(lxmfMsg.timestamp), where: `the chat with ${srcHash.slice(0,12)}`, byPostId: false });
                }
                return;
            }

            // ---- Delivery notification (proof) ----
            // lib/lxmf recognises one (a ticket, no content, no attachment)
            // and hands it to _onDeliveryNotification instead of here, once
            // the privacy filter, the proof and the seen hashes have handled
            // it as any message (LXMF_BEHAVIOUR.md §9). One with LXMF's own
            // [expires, ticket] instead is no notification of this client's
            // (§9), and storing it would post an empty bubble: not stored,
            // as before the switch.
            if (!content && !(lxmfMsg.attachments?.length) && lxmfMsg.fields?.has(Field.TICKET)) {
                console.log(`[retichat] delivery notification from ${srcHash.slice(0,12)} for a ticket that is not one we are waiting on — not stored`);
                return;
            }

            // The privacy filter has let this DM through (PrivacyFilter): its
            // sender is allowlisted, or the filter is off. A DM never makes
            // its sender a contact (James, 2026-10-02: "prevent adding
            // contacts that aren't explicitly added"): a sender with no row
            // gets a hidden one, as keep() gives any peer, and a hidden row
            // (a group member's, a channel poster's) stays hidden. The chat
            // list shows the conversation because it has messages
            // (ContactStore.chats), as iOS and Android show the chat of a
            // sender they accept without listing it among the contacts
            // (ensureContact, not allowlisted); its contact-info sheet offers
            // "Add contact". A row made here is not allowlisted, so a
            // stranger let in while the filter was off is dropped again once
            // it is on, unless the user adds or answers them.
            const knownSender = ContactStore.known(srcHash);
            ContactStore.keep(srcHash);
            if (!knownSender) {
                // Its name, under the same §5.2 rule as above: a new row
                // has no key yet, so the source is unknown and the name only
                // fills the empty slot. (A row that existed already took it
                // above; this same timestamp is then not newer, a no-op.)
                ContactStore.acceptMessageName(srcHash, nameField, signatureState, lxmfMsg.timestamp);
            }

            // Its attachments (0x05, 0x06, 0x07; messageRecord read them
            // on every path: direct packet, link packet, link Resource and
            // the propagated /get) go to the attachment store; a captionless
            // one keeps content "" and the bubble shows the attachment.
            const stored = MsgStore.add(srcHash, { dir: "in", content, status: "delivered", srcHash, via: "direct", lxmfHash: lxmfHashHex,
                timestamp: sentTimeMs(lxmfMsg.timestamp) });
            if (lxmfMsg.attachments?.length || lxmfMsg.attachments?.skipped || lxmfMsg.fieldsUnreadable) {
                this._keepAttachments(MsgStore, srcHash, stored, lxmfMsg.attachments, lxmfMsg.fieldsUnreadable);
            }
            ContactStore.touch(srcHash);
            // Successfully received a message — reset propagation timer to 5s
            ContactStore.setReachable(srcHash, true);
            this._onMsg.forEach(fn => fn(lxmfMsg, srcHash));
    },

    /**
     * A delivery notification lib/lxmf recognised (LXMF_BEHAVIOUR.md §9):
     * its ticket names the message it marks delivered, when it is one this
     * client waits on (_pendingTickets). Never shown or stored as a
     * message.
     */
    _onDeliveryNotification({ message }) {
        // A reaction never comes here: a message whose field 40 is a map is a
        // reaction whatever ticket it carries (LXMF_BEHAVIOUR.md §9), and
        // lib/lxmf hands it over as a message.
        const srcHash = toHex(message.sourceHash);
        const ticket = notificationTicketOf(message.fields);
        const pending = ticket ? this._pendingTickets.get(ticket) : null;
        if (!pending) {
            console.log(`[retichat] delivery notification from ${srcHash.slice(0,12)} for a ticket that is not one we are waiting on — not stored`);
            return;
        }
        this._pendingTickets.delete(ticket);
        console.log(`[retichat] ✅ PROOF (LXMF) ticket=${ticket.slice(0,8)}... from ${srcHash.slice(0,12)}`);
        if (pending.onProof) pending.onProof(pending.messageId);
        else {
            MsgStore.updateStatus(pending.contactHash, pending.messageId, "proved");
            this._onMsg.forEach(fn => fn(null, srcHash));
        }
    },

    /**
     * The app's record of a message lib/lxmf read (lib/retichat_message.js
     * messageRecord). When lib/lxmf holds no key for its source, an accept
     * or a leave is checked under the key it carries for its own sender,
     * once that key binds (group_status.js boundSenderKey; DISPLAY_NAMES.md
     * §7), as this client always checked it.
     */
    _recordOf(event) {
        return receivedRecord(event);
    },

    /** The record (_recordOf) of a message read off lib/lxmf's own paths
     *  (a Distro blob, a Group status element): its signature checked under
     *  the key held for its source, as lib/lxmf checks the messages it
     *  receives, and for an accept or a leave the key it carries. */
    async _recordOfRead(message, method) {
        const known = await this._identityFor(toHex(message.sourceHash));
        const validity = known ? await validityOf(message, known) : Validity.SOURCE_UNKNOWN;
        return this._recordOf({ message, validity, method });
    },

    /**
     * The identity a source's signatures are checked with off lib/lxmf's own
     * paths: the key the endpoint holds for that lxmf.delivery address, else
     * the one its contact row holds when that key gives the address (a
     * Group member's, kept from an invite, an accept or a leave the moment
     * it came, _rememberGroupMemberKeys, while the endpoint takes it in), or
     * null.
     */
    async _identityFor(sourceHex) {
        const known = this._knownIdentity(sourceHex);
        if (known) return known;
        const key = ContactStore.get(sourceHex)?.publicKey;
        if (typeof key !== "string" || !/^[0-9a-f]{128}$/i.test(key)) return null;
        if (addressHexOf(fromHex(key), "lxmf.delivery") !== sourceHex) return null;
        try {
            return await Identity.fromPublicKey(fromHex(key));
        } catch {
            return null;
        }
    },

    /** The identity lib/lxmf checks a source's signatures with: the key the
     *  endpoint holds for that lxmf.delivery address (lxmfKeysToRemember,
     *  announces), or null. */
    _knownIdentity(sourceHex) {
        return this._endpoint?.known(fromHex(sourceHex))?.identity ?? null;
    },

    /** The signature `signature` over what an LXMF message signs, `dest |
     *  src | payload` and its hash (LXMF_BEHAVIOUR.md §5.2), `payload` being
     *  the hashed one: "validated", "invalid", or "unknown" when no key is
     *  held for the source (or `identity` given) to check it with. */
    async _checkSigned(dest, src, signature, payload, identity = this._knownIdentity(toHex(src))) {
        if (!identity) return "unknown";
        const hashed = concat(dest, src, payload);
        return (await identity.verify(concat(hashed, sha256(hashed)), signature)) ? "validated" : "invalid";
    },

    /** Every announce the endpoint takes in (lib/reticulum), by its name. */
    _onAnnounce(announce) {
        const name = toHex(announce.nameHash);
        const hash = toHex(announce.destinationHash);
        if (name === NAME_HASH.propagation) this._onPropagationAnnounce(hash, announce);
        else if (name === NAME_HASH.delivery) this._onDeliveryAnnounce(hash, announce);
        else if (name === NAME_HASH.rfedLink) this._onRfedLinkAnnounce({ announce });
    },

    /** A propagation node announced (lxmf.propagation): these arrive in
     *  response to path requests and carry the node's key. The node is
     *  infrastructure, never a chat contact. */
    _onPropagationAnnounce(hash, announce) {
        // The RFed node's own lxmf.propagation: LXMF's terms there, which
        // Distro Sync is stamped at (RFed.md §5.5, §8), whatever node an
        // override makes this device's propagation node. The node in use:
        // the backup while it is activated (§7.3).
        const rfedNode = this._rfedNodeInUse();
        if (rfedNode && hash === Rfed.propagationAddress(rfedNode)) {
            const terms = Rfed.readPropagationTerms(announce.appData);
            if (terms) {
                this._rfedLxmfTerms = terms;
                sSet("rfedLxmfTerms", { node: rfedNode, ...terms });
                console.log(`[retichat] 📡 LXMF at the RFed node: cost ${terms.cost}, flexibility ${terms.flexibility}, so Distro Sync is stamped at ${Rfed.propagationAsks(terms)}`);
            }
        }
        if (hash !== this._cfg.propagationNodeHash) return;
        const pk = toHex(announce.publicKey);
        this._cfg.propagationNodePubKey = pk;
        sSet("propagationNodePubKey", pk);
        console.log(`[retichat] 📡 Learned propagation node pub key from announce: ${pk.slice(0,12)}...`);
        // The stamp cost is read from the node's announce, not assumed
        // (lib/lxmf takes it there too, for its own uploads).
        const costs = this._parsePropagationNodeAnnounce(announce.appData);
        if (costs) {
            this._cfg.propagationStampCost = costs.stampCost;
            this._cfg.propagationStampFlexibility = costs.flexibility;
            sSet("propagationStampCost", String(costs.stampCost));
            sSet("propagationStampFlexibility", String(costs.flexibility));
            console.log(`[retichat] 📡 Propagation node stamp cost ${costs.stampCost} (flexibility ${costs.flexibility}) from announce`);
        }
        // Its transfer limits, which bound an outgoing message with
        // attachments (lib/attachment_limits.js).
        const limits = this._parsePropagationNodeLimits(announce.appData);
        if (limits) {
            this._cfg.propagationLimits = limits;
            sSet("propagationLimits", limits);
            console.log(`[retichat] 📡 Propagation node limits: ${limits.perTransferKb} KB per transfer, ${limits.perSyncKb} KB per sync`);
        }
        this._initPropagation();
    },

    /** Another delivery address announced (lxmf.delivery): it enriches a
     *  contact, and its ratchet is kept for a peer this page keeps. */
    _onDeliveryAnnounce(hash, announce) {
        if (announce.ratchet) PeerRatchets.remembered(hash, { ratchet: announce.ratchet, received: Date.now() / 1000 });
        ContactStore.updateFromAnnounce(hash, announce);
        // The key an announce brings may be one a held accept or leave
        // waits for (_holdGroupStatusChange).
        if (GroupStore.heldChanges().some(e => e.src === hash)) this._decideHeldGroupChanges();
        this._markGroupPeerReady(hash, { fresh: !announce.pathResponse });
    },

    /**
     * Gives the endpoint the keys LXMF signatures are checked against
     * (lxmfKeysToRemember), each with the ratchet PeerRatchets keeps for it,
     * so lib/lxmf knows a message from a contact as validated even before
     * that contact announces again.
     */
    async _rememberLxmfKeys() {
        const endpoint = this._endpoint;
        if (!endpoint) return;
        for (const publicKey of lxmfKeysToRemember()) {
            await this._rememberLxmfKey(publicKey, endpoint);
        }
    },

    /** As _rememberLxmfKeys, for one key (a contact's, learned or pasted). */
    async _rememberLxmfKey(publicKey, endpoint = this._endpoint) {
        if (!endpoint) return;
        const dest = addressHexOf(publicKey, "lxmf.delivery");
        const kept = PeerRatchets.load(dest);
        try {
            await endpoint.remember({ publicKey, name: "lxmf.delivery", ratchet: kept?.ratchet ?? null, ratchetReceivedAt: kept?.received ?? null });
        } catch (e) {
            console.warn(`[retichat] The key for ${dest.slice(0,12)} was not taken: ${e.message}`);
        }
    },

    /**
     * The page events that mean "the network or the user is back", hooked
     * once per connection: window "online", document "visibilitychange" to
     * visible, and "pageshow" from the back/forward cache (persisted). Each
     * one is an explicit event for the persistent links (_onPageResume):
     * Android pulls on ON_RESUME (ConversationScreen.kt:618-635) and
     * re-opens on a network change (ConnectionStateManager.kt:572-585); iOS
     * does both on scenePhase .active (RetichatApp.swift:281-310). A hidden
     * tab's timers are throttled, so its links may have died meanwhile.
     */
    _hookPageLifecycle() {
        if (this._pageHooks || typeof window === "undefined" || !window.addEventListener) return;
        this._pageHooks = [
            [window, "online", () => this._onPageResume("online")],
            [window, "pageshow", (event) => { if (event?.persisted) this._onPageResume("pageshow"); }],
        ];
        if (typeof document !== "undefined" && document.addEventListener) {
            this._pageHooks.push([document, "visibilitychange", () => {
                if (document.visibilityState === "visible") this._onPageResume("visible");
            }]);
        }
        for (const [target, type, listener] of this._pageHooks) target.addEventListener(type, listener);
    },

    _unhookPageLifecycle() {
        for (const [target, type, listener] of this._pageHooks ?? []) target.removeEventListener(type, listener);
        this._pageHooks = null;
    },

    /**
     * The page is back (online, visible, or restored from the cache), or
     * the exchange is (_followExchange): arm every persistent link's
     * one-shot re-open, re-drive the ones that are down, and collect what
     * the node holds meanwhile on the ones that are up: at the RFed node by
     * a hello again, whose answer lists what waits (RFed.md §3.2), and at
     * the propagation node by LXMF's /get. A link that is coming up, or
     * STALE and waiting on its keepalive watchdog, is left alone: its own
     * hello lists what waits, and a second link would take the device's one
     * link at the node from it. Only the tab holding the identity does
     * anything.
     */
    _onPageResume(trigger) {
        if (!this._endpoint || !ActiveTab.held) return;
        console.log(`[retichat] Resume (${trigger}): re-arming the persistent links`);
        for (const key of RFED_PERSISTENT_KEYS) this._rfedReopenArmed.add(key);

        // The page came back while the exchange is still down (its own
        // check() on the same event decides): a pull on a link that is up
        // would lose its request, and while it waited out its timeout it
        // would take the place of the pull the exchange's return makes
        // (the in-flight guards); a re-drive would be refused. The return
        // (_followExchange) does all of it.
        if (this._exchangeIsDown()) {
            console.log(`[retichat] Resume (${trigger}): the exchange is down — its return re-drives and pulls`);
            return;
        }

        // rfed.link: say the hello again on the link that is up, whose answer
        // lists what waits at the node, which the run after it pulls (RFed.md
        // §3.2; iOS RfedHello.collect says it again on a held link), or bring
        // the link back, whose own hello does the same (_ensureRfedLink).
        const link = this._rfedLinks.get("link");
        if (link?.state === LinkState.ACTIVE) {
            this._rfedHelloAgain(link, trigger).catch(e =>
                console.warn(`[retichat] RFed hello again (${trigger}) failed: ${e.message}`));
        } else {
            this._redriveRfedLink("link", trigger);
        }
        // While the backup is in use, home is linked again at each page
        // resume and exchange return, the web's wakes (the plan's §7).
        if (this._rfedUsing) this._probeHome(trigger);

        // The propagation node: send what was parked for it and fetch what
        // it holds for us (iOS pollPropagationNode(force: true) on .active).
        this._initPropagation(trigger);
    },

    /**
     * The announce interval came round (connect() arms it, disconnect()
     * clears it): look whether an announce is due, then tell the onTick
     * listeners. It is the page's one interval; a listener rides on it
     * rather than arming a timer of its own. The UI checks the date
     * markers' day here (_checkDayTurn), so a tab left open and idle across
     * midnight relabels within one interval (announceIntervalMs, 300 s by
     * default). The phones relabel on the OS's date-change events (iOS
     * ConversationView.swift NSCalendarDayChanged, Android DayMarkerUi.kt
     * ACTION_DATE_CHANGED); the browser has none. The listeners run whether
     * or not an announce went out.
     */
    _tick() {
        this._announce();
        this._onTick.forEach(fn => fn());
    },

    /**
     * Announces this device's lxmf.delivery when an announce is due and the
     * limit lets it go (LXMF_BEHAVIOUR.md §4.1): lib/lxmf decides, by its
     * record of the last one (lxmfStore, "announce_record"). Asked when the
     * exchange registers, when the network stamp is made, and at each
     * announce interval. With `force` (the harness) it announces, due or
     * not; that one counts in the record too.
     */
    _announce(force = false) {
        if (!this._lxmf) return;
        // The exchange: ready once registered, unless its last exchange
        // failed (a down interface refuses what it is given).
        const iface = this._iface;
        if (!iface?.isRegistered || iface.isDown) {
            console.log("[rns] Skipping announce — no interface ready");
            return;
        }
        // Its network stamp: kept, used while sending it is on, else made;
        // then the distro's.
        this._stampOwnDestination();
        this._stampDistro();
        // [announce_name | nil, nil, []]: the Announce Display Name only
        // when the user has set one (DISPLAY_NAMES.md §2.2; LXMF_BEHAVIOUR.md §4.1).
        this._lxmf.displayName = OwnNames.announce;
        const announced = force ? this._lxmf.announce() : this._lxmf.announceIfDue(iface);
        announced.catch((e) => console.warn("[rns] announce error", e.message));
    },

    /** The network stamp kept under `key` for `dest` (its `hash` and
     *  `stampMaterial`), when it is worth 25 over that material; else null
     *  (none kept, or one kept for another identity). */
    _keptStamp(key, dest) {
        const kept = sGet(key);
        if (!kept || kept.destination !== toHex(dest.hash)) return null;
        try {
            const stamp = fromHex(kept.stamp);
            return isWorth(dest.stampMaterial, stamp, ANNOUNCE_STAMP_COST) ? stamp : null;
        } catch (e) {
            return null;
        }
    },

    /**
     * Searches for the network stamp of `dest` (Reticulum-post
     * RETICULUM_BEHAVIOUR.md §13.2) in the background, on the session's
     * thread in slices that let everything else run, and keeps it under
     * `key`. One search at a time (_stampSearch). Each try is a fresh
     * chance, so a search that a disconnect() stops starts over at the next
     * _announce() at no cost on average, whether an announce is due then or
     * not. `whose` is for the log. Resolves to the stamp, or null when it
     * was not made.
     */
    async _searchStamp(key, dest, whose) {
        const search = Object.assign(new AbortController(), { key });
        this._stampSearch = search;
        const endpoint = this._endpoint;
        const started = Date.now();
        try {
            const { stamp, tries } = await this.busyWith("stamp", () =>
                searchAnnounceStamp(dest.stampMaterial, { signal: search.signal, random: endpoint.random }));
            sSet(key, { destination: toHex(dest.hash), stamp: toHex(stamp) });
            console.log(`[retichat] ${whose} network stamp is made and kept: ${tries} tries in ${((Date.now() - started) / 1000).toFixed(1)} s`);
            return stamp;
        } catch (e) {
            if (e?.code !== "cancelled") console.warn(`[retichat] ${whose} network stamp was not made: ${e.message}`);
            return null;
        } finally {
            if (this._stampSearch === search) this._stampSearch = null;
        }
    },

    /**
     * This device's network stamp, for its lxmf.delivery destination: the
     * one kept with the identity, else one searched for now. While
     * SEND_ANNOUNCE_STAMP is on, the destination uses the stamp, and a stamp
     * just made is announced at once.
     */
    async _stampOwnDestination() {
        const lxmf = this._lxmf;
        const dest = lxmf?.delivery;
        if (!dest) return;
        const kept = this._keptStamp(OWN_STAMP, dest);
        if (kept && SEND_ANNOUNCE_STAMP && !dest.stamp) dest.useStamp(kept);
        if (kept || this._stampSearch) return;
        const stamp = await this._searchStamp(OWN_STAMP, dest, "This device's");
        if (stamp && SEND_ANNOUNCE_STAMP && this._lxmf === lxmf) {
            dest.useStamp(stamp);
            this._announce();
        }
    },

    /** The Distro Address as its network stamp is made over it: its hash and
     *  its material (§13.2). Null with no distro on this device. */
    _distroToStamp() {
        if (!DistroManager.has) return null;
        const hash = fromHex(DistroManager.lxmfDeliveryHash);
        return { hash, stampMaterial: announceStampMaterial(hash, DistroManager.identity.publicKey, Rfed.lxmfDeliveryNameHash()) };
    },

    /**
     * The distro's network stamp (LXMF_BEHAVIOUR.md §4.1): the one kept for
     * this Distro Address, else one searched for now, once this device's own
     * is made. An announce that waited for it is handed in then, when the
     * link it was due on is still up. On any other link, that link's own
     * hello sees to it (_distroAtHello).
     */
    async _stampDistro() {
        const own = this._lxmf?.delivery;
        const distro = this._distroToStamp();
        if (!own || !distro || this._stampSearch) return;
        if (!this._keptStamp(OWN_STAMP, own) || this._keptStamp(DISTRO_STAMP, distro)) return;
        if (!await this._searchStamp(DISTRO_STAMP, distro, "The distro's")) return;
        const waits = this._distroAnnounceWaits;
        if (waits?.link && waits.link === this._rfedCarrier()) await this._publishDistroAnnounce(waits.why);
    },

    /** The distro was made, adopted, replaced or forgotten: the network
     *  stamp kept for one no longer on this device goes, and a search for
     *  it ends. The stamp of the one held now is searched for. */
    _onDistroChangedForStamp() {
        if (DistroManager.loadError) return; // the key that does not open is still kept here
        const kept = sGet(DISTRO_STAMP);
        if (kept && kept.destination !== DistroManager.lxmfDeliveryHash) sSet(DISTRO_STAMP, null);
        if (this._stampSearch?.key === DISTRO_STAMP) {
            this._stampSearch.abort();
            this._stampSearch = null;
        }
        this._distroAnnounceWaits = null;
        this._stampDistro();
    },

    _parsePropagationNodeAnnounce(appData) {
        const read = appData?.length ? readPropagationAppData(appData) : null;
        return read ? { stampCost: read.stampCost, flexibility: read.flexibility } : null;
    },

    /**
     * The transfer limits in the propagation node's announce, in KB of
     * 1000 B: [3] per-transfer and [4] per-sync (lib/lxmf
     * readPropagationAppData, LXMF_BEHAVIOUR.md §4; the whole part of
     * each). Returns {perTransferKb, perSyncKb} or null when the
     * data is not a valid propagation-node announce. What they bind is in
     * lib/attachment_limits.js: the node refuses an upload over per-sync.
     */
    _parsePropagationNodeLimits(appData) {
        const read = appData?.length ? readPropagationAppData(appData) : null;
        if (!read) return null;
        const perTransferKb = Math.trunc(read.transferLimitKb);
        const perSyncKb = Math.trunc(read.syncLimitKb);
        // A limit that is no number of KB from 0 up is none: the limits heard
        // before stand (_propagationLimits refuses such a one anyway).
        if (!(Number.isFinite(perTransferKb) && perTransferKb >= 0 && Number.isFinite(perSyncKb) && perSyncKb >= 0)) return null;
        return { perTransferKb, perSyncKb };
    },

    /** The propagation node's announced limits (_parsePropagationNodeLimits),
     *  from this session's announce or the last one stored; null while none
     *  has been heard. */
    _propagationLimits() {
        const known = this._cfg?.propagationLimits ?? sGet("propagationLimits");
        if (!known || typeof known !== "object") return null;
        const ok = (v) => Number.isFinite(v) && v >= 0;
        return ok(known.perTransferKb) && ok(known.perSyncKb) ? known : null;
    },

    /**
     * A 32-byte stamp for a Distro Sync message (RFed.md §5.5,
     * _buildDistroSync): LXMF's propagation stamp over `material` (its
     * transient id SHA-256(material), a workblock of 1,000 rounds,
     * LXMF_BEHAVIOUR.md §8.3) at `target`, the RFed node's LXMF cost less its
     * flexibility. Resolves to a Buffer, or null when it could not be made.
     * Made as every propagation stamp is (lib/lxmf's nodeStamps: off the
     * page where it can, one at a time); at cost 0, 32 zero bytes.
     */
    async _computePropagationStamp(material, target) {
        try {
            if (!(target > 0)) return Buffer.alloc(32);
            const maker = this._lxmf?.nodeStamps ?? (this._nodeStampMaker ??= new StampMaker());
            return Buffer.from(await maker.make(sha256(material), target, PROPAGATION_STAMP_ROUNDS).done);
        } catch (e) {
            console.warn("[retichat] Stamp computation error:", e.message);
            return null;
        }
    },

    /**
     * The propagation node can be used: its key is known from its announce
     * (_onPropagationAnnounce), the page or the exchange came back
     * (_onPageResume), or the RFed node's hello says LXMF waits there. lib/lxmf
     * opens its link to the node when something needs it (LXMF_BEHAVIOUR.md
     * §6.3, §7.5), so this is the event that sends what was parked for it
     * (_flushPropagation) and fetches what the node holds
     * (_fetchPropagatedMessages). Nothing while the exchange is down: its
     * return is the event then.
     */
    _initPropagation(trigger = "announce") {
        if (!this._endpoint || !this._lxmf || !ActiveTab.held) return;
        if (!this._needPropagationNode()) return;
        if (this._exchangeIsDown()) {
            console.log(`[retichat] The propagation node is known, but the exchange is down — its return sends and fetches (${trigger})`);
            return;
        }
        this._flushPropagation().catch(e => console.warn(`[retichat] Propagation flush failed: ${e.message}`));
        this._fetchPropagatedMessages();
    },

    /**
     * Propagate the DMs whose propagated copy was parked because the node
     * could not be reached when their fallback fired (_propagateMessage:
     * status "queued", waitFor "propagation"). Runs on the events of
     * _initPropagation. Parked records are persisted, so ones parked before a
     * reload go too. A record that was proved, propagated or failed
     * meanwhile is skipped, and one still "sending" is never touched: it is
     * inside its direct window or already being propagated by its own
     * fallback, and a second upload from here would deliver it twice.
     */
    async _flushPropagation() {
        const parked = [];
        for (const contact of ContactStore.getAll()) {
            for (const msg of MsgStore.get(contact.destHash)) {
                if (msg.dir === "out" && msg.waitFor === "propagation") parked.push({ contact, msg });
            }
        }
        parked.sort((a, b) => a.msg.timestamp - b.msg.timestamp);
        for (const { contact, msg } of parked) {
            // Re-read: a proof, or a flush from a later event, may have
            // settled or claimed it while an earlier upload was stamped.
            const stored = MsgStore.get(contact.destHash).find(m => m.id === msg.id);
            if (stored?.waitFor !== "propagation") continue;
            if (stored.status === "proved" || stored.status === "propagated" || stored.status === "failed") continue;
            // Claimed and persisted before the upload, so neither a second
            // event nor a reload can propagate it again.
            MsgStore.update(contact.destHash, msg.id, { status: "sending", waitFor: null });
            this._onMsg.forEach(fn => fn(null, contact.destHash));
            this._armSendCeiling(contact.destHash, msg.id);
            console.log(`[retichat] 📡 Flush propagation for ${contact.destHash.slice(0,8)} msg=${msg.id.slice(0,8)}`);
            try {
                await this._propagateMessage(contact, stored);
            } catch (e) {
                console.warn(`[retichat] Propagation flush failed for ${contact.destHash.slice(0,8)}:`, e.message);
            }
        }
    },

    /**
     * Fetch what the propagation node holds for this client (on the events
     * of _initPropagation, after an RFed hello that says LXMF waits, and by
     * Debug.fetchPropagated): lib/lxmf's /get, the web client's way
     * (LXMF_BEHAVIOUR.md §7.5: the list, one message at a time, a message
     * it holds already not downloaded again, one purge at the end). Each
     * message it takes comes through its "message" event, as any other.
     * One fetch at a time; nothing while the exchange is down.
     */
    async _fetchPropagatedMessages() {
        if (!this._lxmf || this._exchangeIsDown() || !this._needPropagationNode()) return;
        const lxmf = this._lxmf;
        try {
            const { listed, downloaded, purged } = await this.busyWith("pull", () => lxmf.fetch());
            console.log(`[retichat] 📬 Propagation node: ${listed} listed, ${downloaded} downloaded, ${purged} purged`);
            Harness.event("propagated-fetch", { listed, downloaded, purged });
        } catch (e) {
            if (this._lxmf !== lxmf) return;
            console.warn(`[retichat] 📬 Fetch from the propagation node failed: ${e.message}`);
        }
    },

    /**
     * Send a DM. The record is stored first, whatever the connection is
     * doing. Until initialization has finished (_initialized: this
     * connection's exchange interface has registered) there is nothing to
     * send it through — before connect(), during loadConfig(), after
     * disconnect() — so it is stored "queued" (waitFor "init") and
     * _dispatchQueued() sends it when the signal fires. It lives in
     * localStorage, so a reload keeps it and the next initialization sends
     * it. After initialization, one sent while the exchange is down is
     * stored "failed" and never sent. Returns the stored record.
     *
     * `attachments` ([{name, bytes}], at most MAX_ATTACHMENTS) go at their
     * original size, as iOS and Android send them: one photo as FIELD_IMAGE
     * [type, bytes], the rest as FIELD_FILE_ATTACHMENTS [[name, bytes], ...]
     * (setAttachmentFields). Each one's MIME type is ours, from its
     * name (mimeForName), never one it came with: a picked file's type is
     * whatever the browser guessed (text/html for a .html), and an object
     * URL of that type opened in a tab runs as this page. A message over
     * its limits (attachmentRefusal) throws before anything is stored. Their
     * bytes go to the attachment store with the record, so the bubble shows
     * them and the propagated copy carries the same field.
     *
     * A photo leaves without where it was taken (James, 2026-10-05): each
     * attachment's bytes are withoutLocation's (lib/photo_metadata.js: a
     * JPEG, PNG or WebP without its GPS, XMP and IPTC, nothing re-encoded),
     * here, before the limits are checked and anything is kept, so the
     * bubble, a queued send, the direct send and the propagated copy all
     * carry those bytes and no others. One it cannot make safe throws: it
     * is not sent as picked.
     */
    sendMessage(contact, content, attachments = []) {
        if (!contact.publicKey) throw new Error("No public key for this contact yet.");
        if (attachments.length) attachments = attachments.map((a) => {
            const bytes = withoutLocation(a.bytes);
            if (!bytes) throw new Error(`${a.name}: where it was taken could not be removed from it, so it is not sent.`);
            return bytes === a.bytes ? a : { ...a, bytes };
        });
        const refusal = attachments.length ? this.attachmentRefusal(contact, content, attachments) : null;
        if (refusal) throw new Error(refusal);

        console.log(`[retichat] ✉️ SEND to ${contact.destHash.slice(0,12)}... content="${content.slice(0,60)}"${attachments.length ? ` attachments=${attachments.length}` : ""}`);

        // The user wrote to them, so their answer passes the privacy filter.
        // A departure from iOS and Android, asked for with the web's filter
        // (2026-09-30): neither phone allowlists on a send (iOS sendMessage,
        // ChatRepository.swift:1029; Android sendMessage, ChatRepository.kt
        // :507). They allowlist a chat the user starts (iOS createDirectChat
        // :2481, reached from New Chat, QR and links), which the web's Add
        // Contact and New Conversation do too. The difference: replying to
        // a sender kept while the filter was off allowlists it here, and not
        // on the phones.
        ContactStore.allow(contact.destHash);

        // Create the outgoing message record
        ContactStore.touch(contact.destHash);
        // The max stamp setting: the user's yes to a stamp above it, asked
        // before this send (App._askAboveMaxStamp), goes with this message.
        const stampAllowed = this._stampAllowance?.contactHash === contact.destHash ? this._stampAllowance.cost : null;
        this._stampAllowance = null;
        // Attachments are kept with the record whatever happens to it next
        // (queued, failed or sent): the bubble shows what the user sent.
        // Each one's field is the one it leaves in (setAttachmentFields).
        const image = attachments.length ? outgoingImage(attachments.map(a => a.name)) : null;
        const withAttachments = (record) => attachments.length
            ? this._keepAttachments(MsgStore, contact.destHash, record, attachments.map((a, i) => ({
                name: a.name, mime: mimeForName(a.name), bytes: a.bytes, field: i === image?.index ? FIELD_IMAGE : FIELD_FILE_ATTACHMENTS,
            })))
            : record;
        if (!this._initialized) {
            const queued = MsgStore.add(contact.destHash, {
                dir: "out", content, status: "queued", waitFor: "init",
                ...(stampAllowed ? { stampAllowed } : {}),
                srcHash: this.sendingIdentity().hash, destHash: contact.destHash,
            });
            // sSet swallows a failed write (storage full): a queued message
            // exists only in storage, so throw and keep it in the composer.
            if (!MsgStore.get(contact.destHash).some(m => m.id === queued.id)) {
                throw new Error("Could not store the message to send when connected (storage full?)");
            }
            console.log(`[retichat] ⏳ Queued for ${contact.destHash.slice(0,8)} until initialization finishes`);
            return withAttachments(queued);
        }
        // D3 (James, 2026-09-25): a send is an immediate act; "it should fail
        // in front of the user and be considered dead". Outside the
        // initialization hold above, a DM with no exchange to leave through
        // fails now, and nothing sends it later.
        if (this._exchangeIsDown()) {
            const failed = MsgStore.add(contact.destHash, {
                dir: "out", content, status: "failed",
                srcHash: this.sendingIdentity().hash, destHash: contact.destHash,
            });
            console.warn(`[retichat] ✗ Not sent to ${contact.destHash.slice(0,8)}: the exchange is down`);
            return withAttachments(failed);
        }
        // LXMF_BEHAVIOUR.md §8.4: a DM whose recipient asks a stamp of work,
        // and gave no ticket, is not yet sent while its stamp is made, so it
        // never shows as sending meanwhile (_followStamp moves it on); one
        // above the max stamp setting only with the user's yes.
        const asked = this._lxmf?.costAskedBy?.(contact.destHash) ?? null;
        const waitsForStamp = asked !== null && !this._lxmf.ticketFor?.(contact.destHash) && asked <= (stampAllowed ?? this.maxStampCost?.() ?? Infinity);
        const outMsg = withAttachments(MsgStore.add(contact.destHash, {
            dir: "out", content, ...(waitsForStamp ? { status: "queued", waitFor: "stamp" } : { status: "sending" }),
            ...(stampAllowed ? { stampAllowed } : {}),
            srcHash: this.sendingIdentity().hash, destHash: contact.destHash,
        }));
        this._dispatchMessage(contact, outMsg).catch(error =>
            console.warn(`[retichat] ✗ ${outMsg.id.slice(0,8)} to ${contact.destHash.slice(0,8)} did not go: ${error.message}`));
        return outMsg;
    },

    /**
     * Dispatch a stored outgoing DM: the direct attempt, the §17.11
     * sent-copy, the propagation fallback and the 30 s ceiling. Runs once
     * per user message — from sendMessage once initialized, or from
     * _dispatchQueued for one queued before that. Sending as the distro, it
     * owes the distro a new sent-copy, uploaded at once while the
     * propagation link is up and reading no failure record (_oweDistro). So
     * it has those two callers alone, each for a DM the user sent:
     * distro_sent_sync.test.mjs fails if anything else names it, or if
     * anything new reaches them (verifier of b6c7f7f, R12: the window's
     * "online" dispatching every failed DM again passed every test).
     */
    async _dispatchMessage(contact, outMsg) {
        // A send of this session's (§11.1: never decided as a stopped one's).
        this._liveSends.add(outMsg.id);
        const content = outMsg.content;
        // §11.1: a DM carried on after the session stopped in the middle of
        // its stamp (_dispatchQueued) goes as the same message it was first
        // handed on as: its signer, name, time and ticket, so its hash is the
        // one recorded then. Its Distro sent copy is owed once: after the
        // stamp, as always, unless it was owed before the session stopped
        // (sentCopyOwed: a DM to a distro address owes it before its
        // propagated copy's stamp). Its signer gone (a distro removed
        // meanwhile), it is a new message from the current sender.
        const resumed = outMsg.resumed === true && typeof outMsg.lxmfTimestamp === "number" && outMsg.lxmfTicket && outMsg.lxmfHash
            ? this._signerFor(outMsg.srcHash) : null;
        // Signed as whoever sends it now, which a record queued before
        // connect() could not know.
        const signer = resumed ?? this.sendingIdentity();
        // DISPLAY_NAMES.md §4.1: whether this message carries the Message
        // Display Name (0xD1) is decided here, once, for the source it is
        // signed as, and kept on the record. The direct send (_sendPacket)
        // and the propagated copy (_propagateMessage) both read it from
        // there, so they carry identical bytes and one message hash — the
        // copy of a message the recipient already has is still a duplicate
        // (LxmfSeen).
        const lxmfName = resumed ? outMsg.lxmfName : this._decideMessageName(signer.hash, contact.destHash);
        // Not yet sent while a stamp of work is to be made (§8.4, sendMessage).
        const asked = this._lxmf?.costAskedBy?.(contact.destHash) ?? null;
        const waitsForStamp = asked !== null && !this._lxmf.ticketFor?.(contact.destHash) && asked <= (outMsg.stampAllowed ?? this.maxStampCost?.() ?? Infinity);
        const status = waitsForStamp ? { status: "queued", waitFor: "stamp" } : { status: "sending" };
        // §11.1: not gone out yet (the "going" of its send marks it gone).
        MsgStore.update(contact.destHash, outMsg.id, { ...status, srcHash: signer.hash, lxmfName, resumed: undefined, wentOut: false });
        if (outMsg.status !== status.status) this._onMsg.forEach(fn => fn(null, contact.destHash));

        // The propagated copy goes once: at once when the direct attempt
        // fails (as on Android and iOS, a DIRECT failure starts the copy and
        // is not the bubble's outcome), otherwise after the propagation delay
        // if no proof came. Until 2026-09-24 a direct failure showed the
        // message failed while its copy was still to go.
        let propagationStarted = false;
        const propagate = () => {
            if (propagationStarted) return;
            propagationStarted = true;
            this._propagateMessage(contact, outMsg).catch(error =>
                console.warn(`[retichat] ⚠️ Propagation for ${contact.destHash.slice(0,8)} failed:`, error.message));
        };

        // Send directly to the destination (skip for distro — always use propagation)
        let directDispatched = false;
        if (!contact.isDistro) {
            await this._sendPacket(contact.destHash, contact.publicKey, content, outMsg.id,
                (msgId) => {
                    // Direct proof callback: the message is DELIVERED, so the
                    // name it carried is now known to the recipient (§4.1).
                    // A propagated copy still being made ready is not wanted
                    // any more: it stops before its upload goes (lib/lxmf
                    // cancel; one already handed on is the same message,
                    // which the recipient keeps once).
                    this._propagationCopies.get(msgId)?.cancel("the message was delivered directly");
                    MsgStore.updateStatus(contact.destHash, msgId, "proved");
                    this._sendTransfers.settle(msgId);
                    this._recordNameDelivered(contact.destHash, msgId);
                    ContactStore.setReachable(contact.destHash, true);
                    console.log(`[retichat] ✅ Direct proof for ${contact.destHash.slice(0,8)}`);
                    this._onMsg.forEach(fn => fn(null, contact.destHash));
                },
                (msgId) => {
                    // Direct send error after the dispatch returned (the
                    // link or resource failed): the copy goes now, and is
                    // still to go. A copy that went earlier may have failed
                    // already: then nothing is left to deliver it, and this
                    // failure is its outcome now, not the ceiling's later.
                    // One that throws out of _sendPacket never left, and
                    // fails as before (see the §17.11 note below).
                    if (!directDispatched) { this._failSending(contact.destHash, msgId); return; }
                    const copyWentEarlier = propagationStarted;
                    propagate();
                    const nothingLeft = this._sendTransfers.legFailed(msgId, "direct");
                    if (copyWentEarlier && nothingLeft) this._failSending(contact.destHash, msgId);
                },
                resumed ? { sender: signer, timestamp: outMsg.lxmfTimestamp, ticket: outMsg.lxmfTicket, hash: outMsg.lxmfHash } : null
            );
            this._sendTransfers.openLeg(outMsg.id, "direct");
            directDispatched = true;
        }

        // RFed SPEC §17.11: a message sent AS the distro is also copied to the
        // distro, so every other device of the distro shows it as sent. Only
        // once M's dispatch has returned without throwing — a send that
        // throws never leaves, so siblings must not show it (Android sends
        // after messageSendViaAppLinks accepts M, iOS after M is submitted).
        // Once per user message: this function runs once per composer send
        // (directly, or from the queue), and neither the direct attempt, the
        // propagation fallback below nor _flushPropagation() comes back
        // through it, so a DIRECT attempt plus a propagated fallback of the
        // same message still yields ONE copy.
        // Fire-and-forget: the copy never touches outMsg's status. It names
        // M by its LXMF hash (key 12, REACTIONS-DESIGN.md §5.2), known by
        // now: the direct attempt packed M above, and a message with none
        // is packed here first as its propagated copy will be (_sentHashFor).
        const sender = this.sendingIdentity();
        if (sender.isDistro && contact.destHash !== sender.hash && !(resumed && outMsg.sentCopyOwed)) {
            this._sentHashFor(contact, outMsg)
                .then((hash) => this._sendDistroSentCopy(contact.destHash, "", content, { hash }))
                .then(() => MsgStore.update(contact.destHash, outMsg.id, { sentCopyOwed: true }))
                .catch(error => {
                    console.warn(`[distro] ⚠️ Sent-copy to the distro for ${contact.destHash.slice(0,8)} failed:`, error.message);
                    Harness.error("distro-sent-copy", error);
                });
        }

        // After the propagation delay with no direct proof, the copy goes to
        // the propagation node too — counting only time without transfer
        // activity: a direct Resource that keeps moving gets no copy, as
        // AppLinks Timer P (app-links 07bea51; Android 4b5bd9b, iOS 4744376).
        // Until 2026-09-30 a photo still moving direct got a second upload
        // of the whole attachment 5 s in. The delay is unchanged; what it
        // measures changed.
        const delayMs = ContactStore.propagationDelay(contact.destHash) * 1000;
        const fallback = () => {
            if (propagationStarted) return;
            const quiet = this._sendTransfers.quietFor(outMsg.id);
            if (quiet !== null && quiet < delayMs) {
                setTimeout(fallback, delayMs - quiet);
                return;
            }
            propagate();
        };
        setTimeout(fallback, delayMs);

        // The 30 s ceiling: failed if nothing proved or propagated it, unless
        // a transfer of it is still in flight (_armSendCeiling).
        this._armSendCeiling(contact.destHash, outMsg.id);
    },

    /**
     * The LXMF hash of the outgoing DM `outMsg` to `contact`, for its Distro
     * Sync of a send (REACTIONS-DESIGN.md §5.2): the record's, when the
     * direct attempt packed it (_sendPacket); otherwise M is packed here as
     * _propagateMessage will pack it, and its timestamp, ticket and hash are
     * kept on the record, so the copy that goes later is this very message.
     * null, said, when it cannot be packed now (its attachments' bytes are
     * not in this tab): the copy then goes without the hash, as before.
     */
    async _sentHashFor(contact, outMsg) {
        const record = MsgStore.get(contact.destHash).find(m => m.id === outMsg.id);
        if (!record) return null;
        if (record.lxmfHash) return record.lxmfHash;
        try {
            const sender = this._signerFor(record.srcHash) ?? this.sendingIdentity();
            const ticket = newNotificationTicket();
            const timestamp = Date.now() / 1000;
            const message = await this._packDM(contact.destHash, sender, {
                content: record.content, timestamp, ticket, name: record.lxmfName, attachments: this._attachmentFieldNow(record),
            });
            MsgStore.update(contact.destHash, outMsg.id, { lxmfTimestamp: timestamp, lxmfTicket: ticket, lxmfHash: message.hashHex });
            return message.hashHex;
        } catch (error) {
            console.warn(`[distro] ⚠️ The sent-copy for ${contact.destHash.slice(0,8)} goes without its message's hash: ${error.message}`);
            return null;
        }
    },

    /**
     * The LXMF message of a DM to `contactHash`, as lib/lxmf packs it
     * (LXMF_BEHAVIOUR.md §5), signed as `sender` (sendingIdentity's shape):
     * `content`, its `timestamp`, its delivery-notification `ticket` (field
     * 0x0C, §9), the name decided for it (`name`, DISPLAY_NAMES.md §4.1, in
     * 0xD1) and its `attachments` ([[name, bytes], ...]; setAttachmentFields),
     * in that order. The direct message and its propagated copy are both
     * built here from the record, so they are the same bytes, with the same
     * hash, and a recipient that gets both keeps one (§6.3); the copy then
     * takes the direct message's stamp (_propagateMessage, §8.4).
     */
    async _packDM(contactHash, sender, { content, timestamp, ticket, name = null, attachments = null }) {
        const fields = new Map([[Field.TICKET, ticket]]);
        applyDisplayName(fields, name);
        if (attachments?.length) setAttachmentFields(fields, attachments);
        return packMessage({
            source: sender.identity,
            destinationHash: fromHex(contactHash),
            sourceHash: fromHex(sender.hash),
            timestamp,
            title: "",
            content: String(content ?? ""),
            fields,
        });
    },

    /** The max stamp setting (James, 2026-11-29): the highest cost of a
     *  stamp of work made for a message without asking first; 20 unless
     *  set in Settings. */
    maxStampCost() {
        const saved = sGet("maxStampCost");
        return Number.isInteger(saved) && saved >= 1 && saved <= 254 ? saved : 20;
    },

    /** Sets it, a whole number from 1 to 254, for lib/lxmf too; gives what is set. */
    setMaxStampCost(value) {
        const cost = Number(value);
        if (Number.isInteger(cost) && cost >= 1 && cost <= 254) {
            sSet("maxStampCost", cost);
            if (this._lxmf) this._lxmf.maxStampCost = cost;
        }
        return this.maxStampCost();
    },

    /** `{ cost, max }` when `contactHash` asks for a stamp of work above the
     *  max stamp setting (and gave no ticket), else null: Send asks first. */
    stampAskedAbove(contactHash) {
        const lxmf = this._lxmf;
        if (!lxmf) return null;
        const cost = lxmf.costAskedBy(contactHash);
        const max = this.maxStampCost();
        return cost !== null && cost > max && !lxmf.ticketFor(contactHash) ? { cost, max } : null;
    },

    /** The user said yes to a stamp of `cost` for their next send to `contactHash`. */
    allowStamp(contactHash, cost) {
        this._stampAllowance = { contactHash, cost };
    },

    /** The average time a stamp of `cost` takes on this device, in seconds,
     *  from this device's speed, measured once. */
    stampEstimate(cost, { fresh = false } = {}) {
        const maker = this._lxmf?.stamps ?? (this._stampMeter ??= new StampMaker());
        return maker.estimateSeconds(cost, { fresh });
    },

    /** Stops the work on the stamps of the messages to `contactHash` (its
     *  conversation deleted, LXMF_BEHAVIOUR.md §8.5): they are not sent. */
    stopStampsFor(contactHash, why) {
        for (const { contactHash: to, outgoing } of [...this._stampingSends.values()]) {
            if (to === contactHash) outgoing.cancel(why);
        }
        for (const entry of [...this._stampWaits.values()]) {
            if (entry.conversationHash === contactHash) for (const wait of [...entry.waits.values()]) wait.cancel(why);
        }
    },

    /** §8.5: what message `messageId`'s bubble shows while it waits for a
     *  stamp: the stamp whose work runs (the earliest started), else the
     *  first that waits its turn. Its cost, the average a stamp of that cost
     *  takes here (as the max stamp setting measures it, §8.4; null until
     *  measured), and when its work started (ms since the epoch; null while
     *  it waits its turn). Null when it waits for none. */
    stampShown(messageId) {
        const waits = [...(this._stampWaits.get(messageId)?.waits.values() ?? [])];
        if (!waits.length) return null;
        const running = waits.filter((w) => w.started).sort((a, b) => a.started - b.started)[0];
        const shown = running ?? waits[0];
        return { cost: shown.cost, started: shown.started, estimate: shown.estimate };
    },

    /** §8.5 Cancel: the work on every stamp message `messageId` waits for
     *  stops, and on any asked for it later, and nothing that waited for
     *  one is sent. The message stays where it is, marked not sent, and
     *  says that its stamp was cancelled. For a Group post every stamp
     *  still to be made stops, and the members they were for are not sent
     *  it. */
    cancelStamp(messageId) {
        const entry = this._stampWaits.get(messageId);
        if (!entry) return false;
        console.log(`[retichat] ⛏️ ${messageId.slice(0,8)}: the user cancelled its stamp, so it is not sent`);
        this._stampsCancelled.add(messageId);
        if (GroupStore.isGroupChat(entry.conversationHash)) GroupMsgStore.update(entry.conversationHash, messageId, { sendError: STAMP_CANCELLED });
        for (const wait of [...entry.waits.values()]) wait.cancel(STAMP_CANCELLED);
        return true;
    },

    // A stamp message `messageId` waits for (`key`: the send, or the post's
    // stamp, it is made for), shown on its bubble until it is made or
    // stopped (§8.5). `maker` measures the average (§8.4).
    _stampWaitBegins(conversationHash, messageId, key, { cost, kind, cancel, maker }) {
        let entry = this._stampWaits.get(messageId);
        if (!entry) this._stampWaits.set(messageId, entry = { conversationHash, waits: new Map() });
        const wait = { cost, kind, started: null, estimate: null, cancel };
        entry.waits.set(key, wait);
        // Asked after its message's stamp was cancelled: it stops too, once
        // the event that asked it is told.
        if (this._stampsCancelled.has(messageId)) queueMicrotask(() => cancel(STAMP_CANCELLED));
        Promise.resolve(cost ? maker?.estimateSeconds?.(cost) : null).then((seconds) => {
            if (entry.waits.get(key) !== wait || !Number.isFinite(seconds)) return;
            wait.estimate = seconds;
            this._onMsg.forEach(fn => fn(null, conversationHash));
        }, () => {});
        return wait;
    },

    _stampWorkStarted(messageId, key, at) {
        const entry = this._stampWaits.get(messageId);
        const wait = entry?.waits.get(key);
        if (!wait || wait.started) return;
        wait.started = at;
        this._onMsg.forEach(fn => fn(null, entry.conversationHash));
    },

    _stampWaitEnds(messageId, key) {
        const entry = this._stampWaits.get(messageId);
        if (!entry) return;
        entry.waits.delete(key);
        if (!entry.waits.size) this._stampWaits.delete(messageId);
    },

    /** The user dismissed the RFed notice (App._applyStatusDot). */
    dismissRfedNotice() {
        this.rfedNotice = null;
    },

    /** Whether a stamp is being made for message `msgId` now, or waits its
     *  turn (LXMF_BEHAVIOUR.md §8.3, §8.4; RFed.md §4.2): its bubble shows
     *  it. */
    isStamping(msgId) {
        return this._stampingNow.has(msgId);
    },

    /** One more (`on`) or one fewer of message `messageId`'s sends waits for
     *  a stamp; the marks of its conversation are redrawn. */
    _countStamping(conversationHash, messageId, on) {
        const count = (this._stampingNow.get(messageId) ?? 0) + (on ? 1 : -1);
        if (count > 0) this._stampingNow.set(messageId, count);
        else this._stampingNow.delete(messageId);
        this._onMsg.forEach(fn => fn(null, conversationHash));
    },

    /** Follows the stamps lib/lxmf makes for `outgoing`, one of the sends of
     *  message `messageId` in conversation `conversationHash`: the
     *  recipient's (§8.4) and the propagation node's (§8.3). While one is
     *  being made, or waits its turn, the message is stamping (isStamping);
     *  its bubble is redrawn as that starts and ends. */
    _showStamping(outgoing, conversationHash, messageId) {
        let shown = false;
        const show = (on) => {
            if (on === shown) return;
            shown = on;
            if (on) {
                // §8.5: its cost, the average, when its work starts, and Cancel.
                const asked = outgoing.stamping;
                this._stampWaitBegins?.(conversationHash, messageId, outgoing, {
                    cost: asked?.cost ?? null,
                    kind: asked?.for ?? null,
                    cancel: (why) => outgoing.cancel(why),
                    maker: asked?.for === "node" ? this._lxmf?.nodeStamps : this._lxmf?.stamps,
                });
                if (asked?.started) this._stampWorkStarted?.(messageId, outgoing, asked.started);
            } else {
                this._stampWaitEnds?.(messageId, outgoing);
            }
            this._countStamping(conversationHash, messageId, on);
        };
        if (outgoing.stamping) show(true);
        outgoing.on("stamping", () => show(true));
        outgoing.on("stamp-started", (asked) => { if (shown) this._stampWorkStarted?.(messageId, outgoing, asked.started); });
        outgoing.on("stamped", () => show(false));
        outgoing.once("failed", () => show(false));
    },

    /** LXMF_BEHAVIOUR.md §8.4 for a DM's send (its direct attempt, or a
     *  propagated copy with no stamp decided yet): while lib/lxmf makes its
     *  stamp, the record says so (`stamping`), and the stamp it goes with is
     *  kept on it (`lxmfStamp`, hex, or "" for none), so every copy of it
     *  carries that same stamp, a copy parked across a reload too. A stamp
     *  that was cancelled leaves the message not sent, and the record says
     *  why. */
    _followStamp(outgoing, contactHash, messageId) {
        const stamping = outgoing.state === "stamping";
        const record = () => MsgStore.get(contactHash).find(m => m.id === messageId);
        const waitingForStamp = (m) => m?.status === "queued" && m.waitFor === "stamp";
        if (stamping) {
            this._stampingSends.set(messageId, { contactHash, outgoing });
            // Not yet sent: queued for its stamp, never "sending" meanwhile.
            MsgStore.update(contactHash, messageId, { status: "queued", waitFor: "stamp", stamping: true });
            console.log(`[retichat] ⛏️ Making a stamp of cost ${outgoing.stamping?.cost} for ${messageId.slice(0,8)} to ${contactHash.slice(0,8)} before it goes`);
            this._onMsg.forEach(fn => fn(null, contactHash));
        }
        const forget = () => {
            if (this._stampingSends.get(messageId)?.outgoing === outgoing) this._stampingSends.delete(messageId);
        };
        const refused = (error) => {
            forget();
            const m = record();
            if (!m) return;
            // It never went: not delivered, saying why.
            const why = error?.code === "cancelled" ? error.message
                : error?.code === "stamp-cost" ? `they ask for a stamp of cost ${outgoing.stampCostAsked}, above your max stamp of ${m.stampAllowed ?? this.maxStampCost?.() ?? "?"} (Settings)`
                : `the stamp it needs could not be made (${error?.message ?? error})`;
            const failed = waitingForStamp(m) || m.status === "sending" ? { status: "failed", waitFor: null } : {};
            MsgStore.update(contactHash, messageId, { ...failed, stamping: false, sendError: why });
            this._sendTransfers.settle(messageId);
            this._onMsg.forEach(fn => fn(null, contactHash));
        };
        outgoing.ready.then((message) => {
            forget();
            const m = record();
            if (!m) return;
            const going = waitingForStamp(m) ? { status: "sending", waitFor: null } : {};
            MsgStore.update(contactHash, messageId, { ...going, stamping: false, lxmfStamp: message.stamp ? toHex(message.stamp) : "" });
            if (stamping || going.status) this._onMsg.forEach(fn => fn(null, contactHash));
        }, refused);
        // A recipient never heard before asks for its stamp in the announce
        // that brings the route to it, once the send has begun: its copies
        // carry that stamp too, and one that is not made fails the message.
        outgoing.on("stamped", ({ for: kind }) => {
            if (kind === "recipient" && record()) MsgStore.update(contactHash, messageId, { lxmfStamp: toHex(outgoing.message.stamp) });
        });
        outgoing.once("failed", (error) => { if (error?.code === "stamp-cost") refused(error); });
    },

    /**
     * Follows the transfer of an outgoing message's `leg` ("direct" or
     * "propagated") that lib/lxmf sends as a Resource: its steps are the
     * message's progress (SendTransfers, onSendProgress), and while it moves
     * the propagation fallback and the send ceiling wait for it.
     */
    _followTransfer(outgoing, convHash, msgId, leg) {
        let transfer = null;
        outgoing.on("progress", (p) => {
            if (p.method !== leg) return;
            if (!transfer) transfer = this._sendTransfers.begin(msgId, `${leg} transfer of ${msgId.slice(0, 8)} to ${convHash.slice(0, 8)}`, leg);
            const value = this._sendTransfers.progress(transfer, p.total ? p.sent / p.total : 0);
            if (value !== null) this._onSendProgress.forEach(fn => fn(convHash, msgId, value));
        });
        const end = (ok, error = null) => {
            if (transfer) this._sendTransfers.end(transfer, ok, error);
            transfer = null;
        };
        outgoing.once(leg === "direct" ? "delivered" : "sent", () => end(true));
        outgoing.once("failed", (error) => end(false, error));
    },

    /**
     * Upload the propagated copy of a stored outgoing DM: from the fallback
     * timer in _dispatchMessage, and from _flushPropagation for a copy
     * parked earlier. Nothing goes once the message is proved, propagated
     * or failed (D3: a failed send is dead). With no link to upload on —
     * the node's identity is not known yet, or the attempt closed before
     * establishment — the copy is parked rather than dropped: "queued",
     * waitFor "propagation", persisted. The link's next "established"
     * uploads it, and the 30 s ceiling, which fails only "sending", leaves
     * it alone meanwhile.
     */
    async _propagateMessage(contact, outMsg) {
        // A send of this session's (§11.1), a copy parked across a reload
        // too (_flushPropagation).
        this._liveSends.add(outMsg.id);
        const stored = () => MsgStore.get(contact.destHash).find(m => m.id === outMsg.id);
        // Gone, proved or propagated: nothing left to upload. Failed: the
        // user was shown it failed (a lost batch, _onPacketsLost), and a
        // copy now would be a re-send of a message they saw fail (D3).
        const settled = (m) => !m || m.status === "proved" || m.status === "propagated" || m.status === "failed";
        const park = (why) => {
            if (settled(stored())) return;
            MsgStore.update(contact.destHash, outMsg.id, { status: "queued", waitFor: "propagation" });
            console.log(`[retichat] ⏳ Propagation node not reached (${why}) — ${contact.destHash.slice(0,8)} msg=${outMsg.id.slice(0,8)} parked until it can be`);
            this._needPropagationNode();
            this._onMsg.forEach(fn => fn(null, contact.destHash));
        };
        if (settled(stored())) return;
        // The copy is a way to deliver the message from here until its proof
        // or its failure (_propagationFailed), parked or not: a direct
        // failure while it waits for its stamp or its upload sees it still
        // to go (legFailed in _dispatchMessage). Never opened for a message
        // already delivered or failed.
        this._sendTransfers.openLeg(outMsg.id, "propagated");
        if (!this._lxmf || !this._cfg.propagationNodeHash) {
            park("no propagation node yet");
            return;
        }
        const reason = contact.isDistro ? "distro address" : "no direct proof";
        console.log(`[retichat] 📡 Propagating via ${this._cfg.propagationNodeHash.slice(0,12)}... (${reason})`);

        // The copy is the direct message itself: its timestamp and ticket
        // from the record (_sendPacket), with the same title, content and
        // fields, give it the same LXMF hash, so a recipient that got the
        // direct message drops this one as a duplicate. A record never sent
        // direct (a distro address) has neither and gets its own. Signed by
        // the identity the direct message was signed with: the source is
        // part of the hash, and a parked copy can wait across a distro being
        // imported or removed. If that identity is gone, the copy is a new
        // message from the current sender.
        const record = stored();
        const sender = this._signerFor(record.srcHash) ?? this.sendingIdentity();
        const sameMessage = sender.hash === record.srcHash;
        const ticket = (sameMessage && record.lxmfTicket) || newNotificationTicket();
        const timestamp = sameMessage && typeof record.lxmfTimestamp === "number" ? record.lxmfTimestamp : Date.now() / 1000;
        // Its attachments, read from the attachment store: a copy can go
        // long after the send, or after a reload. One whose bytes are gone
        // (kept for an earlier session only) cannot be the message the user
        // sent, so it fails, saying why.
        let attachments = null;
        if (record.attachments?.length) {
            try {
                attachments = await this._attachmentField(record);
            } catch (e) {
                console.warn(`[retichat] ✗ Propagated copy of ${outMsg.id.slice(0,8)} to ${contact.destHash.slice(0,8)}: ${e.message}`);
                MsgStore.update(contact.destHash, outMsg.id, { sendError: e.message });
                this._failSending(contact.destHash, outMsg.id);
                return;
            }
            if (settled(stored())) return;
        }
        // The name decided for this message (_dispatchMessage), as in
        // _sendPacket, so the bytes are the same. A copy that is a new
        // message (the signer changed) gets its own decision, which is never
        // recorded: a propagated copy is never confirmed (§4.1).
        // Its stamp (LXMF_BEHAVIOUR.md §8.4): the one the direct message went
        // with, or none when it went with none. A copy of a message no
        // direct attempt sent (to a distro address) gets its own from
        // lib/lxmf as it goes.
        const decided = sameMessage && typeof record.lxmfStamp === "string" ? record.lxmfStamp : undefined;
        const packed = await this._packDM(contact.destHash, sender, {
            content: outMsg.content, timestamp, ticket, attachments,
            name: sameMessage ? record.lxmfName : this._decideMessageName(sender.hash, contact.destHash),
        });
        const message = decided ? withStamp(packed, fromHex(decided)) : packed;
        // A message no direct attempt packed (to a distro address) is named
        // by this copy's hash from now on (REACTIONS-DESIGN.md §2); one the
        // direct attempt packed keeps the hash it went with.
        if (!record.lxmfHash) MsgStore.update(contact.destHash, outMsg.id, { lxmfHash: message.hashHex });
        if (!this._pendingTickets.has(ticket)) this._pendingTickets.set(ticket, { contactHash: contact.destHash, messageId: outMsg.id, onProof: null });
        // The node refuses an upload over the per-sync limit it announces
        // (lib/attachment_limits.js). The composer checked an estimate; this
        // is the copy as built (the LXMF data is its packing less the
        // destination hash, encrypted, then a 32-byte stamp). Not uploaded:
        // a direct attempt still open decides; with none, the message has
        // failed, now, with why.
        // A stamp lib/lxmf has still to put on it counts too (§8.4: a ticket
        // stamp adds 18 bytes, a stamp of work 34).
        const perSyncKb = record.attachments?.length ? this._propagationLimits()?.perSyncKb : undefined;
        const stampToCome = () => {
            if (decided !== undefined) return 0;
            const destination = fromHex(contact.destHash);
            return this._lxmf.ticketFor(destination) ? 18 : this._lxmf.costAskedBy(destination) ? 34 : 0;
        };
        const uploadSize = perSyncKb === undefined ? 0 : message.packed.length + stampToCome() + LXMF_PROPAGATION_FORM_OVERHEAD;
        if (perSyncKb !== undefined && uploadSize > perSyncKb * 1000) {
            const why = `the propagated copy is ${formatSize(uploadSize)}, over the ${formatSize(perSyncKb * 1000)} the propagation node takes`;
            console.warn(`[retichat] ✗ ${outMsg.id.slice(0,8)} to ${contact.destHash.slice(0,8)}: ${why} — not uploaded`);
            this._propagationFailed(contact.destHash, outMsg.id, why);
            return;
        }
        if (settled(stored())) return;
        await this._rememberLxmfKey(fromHex(contact.publicKey));
        // A direct proof that landed during that wait: nothing to upload.
        if (settled(stored())) return;
        const outgoing = this._lxmf.send(message, {
            method: "propagated",
            ...(decided === "" ? { stamp: null } : {}),
            ...(record.stampAllowed ? { maxStampCost: record.stampAllowed } : {}),
        });
        // §11.1: its upload handed to the link: it may have left.
        outgoing.once("going", () => MsgStore.update(contact.destHash, outMsg.id, { wentOut: true }));
        if (decided === undefined) this._followStamp(outgoing, contact.destHash, outMsg.id);
        // Its bubble shows the stamps made for it: the propagation node's
        // (§8.3), and the recipient's when none was decided (§8.4).
        this._showStamping?.(outgoing, contact.destHash, outMsg.id);
        // Until it is handed on, a direct proof stops it (_dispatchMessage).
        this._propagationCopies.set(outMsg.id, outgoing);
        const forgetCopy = () => { if (this._propagationCopies.get(outMsg.id) === outgoing) this._propagationCopies.delete(outMsg.id); };
        outgoing.once("sent", forgetCopy);
        outgoing.once("failed", forgetCopy);
        // Its progress is the message's while it goes as a Resource, and the
        // send ceiling waits for its end.
        this._followTransfer(outgoing, contact.destHash, outMsg.id, "propagated");
        outgoing.once("sent", () => {
            // Delivery outranks everything: a direct proof keeps its ✓✓.
            if (stored()?.status === "proved") return;
            MsgStore.updateStatus(contact.destHash, outMsg.id, "propagated");
            this._sendTransfers.settle(outMsg.id);
            console.log(`[retichat] ✓ Propagation proof for ${contact.destHash.slice(0,8)}`);
            this._onMsg.forEach(fn => fn(null, contact.destHash));
        });
        outgoing.once("failed", (error) => {
            // Its stamp cancelled by the user (§8.5): not sent, saying so,
            // unless the direct attempt still open delivers it. Otherwise
            // stopped by a direct proof: the message is delivered, nothing to
            // do.
            if (error?.code === "cancelled") {
                if (error.message === STAMP_CANCELLED) this._propagationFailed(contact.destHash, outMsg.id, STAMP_CANCELLED);
                return;
            }
            // Never handed to the node (its key or path is not known yet, its
            // link did not come up): parked for the next event that reaches it
            // (_initPropagation). Refused, or failed on the way: the copy's
            // failure (_propagationFailed).
            if (!outgoing.uploading && error?.code !== "refused") {
                park(error?.message ?? "the node could not be reached");
                return;
            }
            console.warn(`[retichat] ⚠️ Propagation upload failed for ${contact.destHash.slice(0,8)}:`, error?.message ?? error);
            this._propagationFailed(contact.destHash, outMsg.id, propagationFailure(error));
        });
        // Mark as likely offline
        if (contact.reachable !== false) {
            ContactStore.setReachable(contact.destHash, false);
        }
    },

    /**
     * DISPLAY_NAMES.md §4.1: the 0xD1 state of one outgoing message from
     * `sourceHex` to `recipientHex` — the Message Display Name when the
     * recipient has not had it confirmed in 30 days, an empty value once to
     * clear a name it has, otherwise nothing. Every outgoing DM, group and
     * group-control message goes through this, whatever its source (device
     * or distro); distro sent-copies and identity transfers, which go to
     * one's own devices, never do.
     */
    _decideMessageName(sourceHex, recipientHex) {
        return NameLedgerStore.decideFor(OwnNames.message, sourceHex, recipientHex, Math.floor(Date.now() / 1000));
    },

    /** §4.1: a DM reached DELIVERED; record the name it carried, if any. */
    _recordNameDelivered(contactHash, msgId) {
        const record = MsgStore.get(contactHash).find(m => m.id === msgId);
        if (!record?.srcHash) return;
        NameLedgerStore.recordDelivered(record.srcHash, contactHash, record.lxmfName, Math.floor(Date.now() / 1000));
    },

    /**
     * §2.2: a new Announce Display Name goes into the app_data of every
     * delivery destination at once. The device's next announce carries it,
     * and the new name makes one due at the next announce interval; the
     * distro's announce is the one RFed replays, so it is handed over again
     * now.
     */
    applyAnnounceName() {
        // lib/lxmf reads it at each look (LXMF_BEHAVIOUR.md §4.1).
        if (this._lxmf) this._lxmf.displayName = OwnNames.announce;
        // RFed.md §5.2: a new announce is handed in whenever what it says
        // changes. With no link up, the next hello finds it changed
        // (_distroAnnounceDue) and hands it in then.
        if (DistroManager.has && this._initialized && this._rfedCarrier()) {
            this._publishDistroAnnounce("its name changed").catch(error =>
                console.warn("[distro] Re-publishing the distro announce with the new name failed:", error.message));
        }
    },

    /** The 30 s ceiling on a DM send: a record still "sending" when it
     *  expires has failed. Re-arming (a parked copy being flushed) replaces
     *  the earlier ceiling.
     *
     *  A Resource of the message still in flight when it expires decides
     *  instead (DESIGN_PRINCIPLES §1, bulk transfers): its proof delivers
     *  the message, its failure (its own watchdog, a refusal, the link
     *  closing) ends it. The ceiling waits for that end. A failed direct
     *  Resource has started the propagated copy, which gets the same 30 s
     *  from there. A failed propagated Resource leaves nothing to come, and
     *  the ceiling, already run out, fails the message at that failure. A
     *  moving transfer is never failed for its length, and a silence in it
     *  is logged as a §1 violation by the Resource itself. Until 2026-09-30 a
     *  photo whose Resource was still moving was failed at 30 s, then shown
     *  delivered at its late proof. */
    _armSendCeiling(contactHash, msgId) {
        clearTimeout(this._pendingTimeouts.get(msgId));
        const timeoutId = setTimeout(() => {
            this._pendingTimeouts.delete(msgId);
            // LXMF_BEHAVIOUR.md §8.4: a send whose stamp is still being made
            // has not gone; its ceiling starts again once it does.
            const stamping = this._stampingSends.get(msgId);
            if (stamping) {
                stamping.outgoing.ready.then(() => this._armSendCeiling(contactHash, msgId), () => {});
                return;
            }
            if (this._sendTransfers.inFlight(msgId)) {
                console.log(`[retichat] ⏳ ${msgId.slice(0,8)} to ${contactHash.slice(0,8)} is still transferring at the send ceiling — its transfer decides`);
                this._sendTransfers.deferCeiling(msgId, (ok, leg, error) => {
                    if (!ok && leg === "propagated") this._failSending(contactHash, msgId, propagationFailure(error));
                    else this._armSendCeiling(contactHash, msgId);
                });
                return;
            }
            this._failSending(contactHash, msgId);
        }, 30000);
        this._pendingTimeouts.set(msgId, timeoutId);
    },

    /** Fail a DM send that is still "sending", saying `why` when given.
     *  Anything else outranks the failure: a delivery (proved, propagated),
     *  or a copy parked for the propagation link ("queued"), which
     *  _flushPropagation still sends. Its ceiling has nothing left to do. */
    _failSending(contactHash, msgId, why = null) {
        const msg = MsgStore.get(contactHash).find(m => m.id === msgId);
        // A DM still waiting for its stamp (§8.4) never went: it fails too.
        const waitingForStamp = msg?.status === "queued" && msg.waitFor === "stamp";
        if (msg?.status !== "sending" && !waitingForStamp) return;
        clearTimeout(this._pendingTimeouts.get(msgId));
        this._pendingTimeouts.delete(msgId);
        if (why) MsgStore.update(contactHash, msgId, { sendError: why });
        if (waitingForStamp) MsgStore.update(contactHash, msgId, { waitFor: null });
        MsgStore.updateStatus(contactHash, msgId, "failed");
        this._sendTransfers.settle(msgId);
        this._onMsg.forEach(fn => fn(null, contactHash));
    },

    /** The propagated copy of a DM failed: its Resource failed, or the node
     *  would not take it. Its reason goes on the record (shown if the
     *  message fails). A direct attempt still open decides the outcome; with
     *  none, nothing can deliver the message any more, and it fails now, on
     *  this event (DESIGN_PRINCIPLES §1, bulk transfers: the Resource's own
     *  events decide). Until 2026-09-30 only the 30 s ceiling failed it,
     *  so a distro send stayed "sending" after its upload had failed. */
    _propagationFailed(contactHash, msgId, why) {
        const msg = MsgStore.get(contactHash).find(m => m.id === msgId);
        if (msg?.status === "sending") MsgStore.update(contactHash, msgId, { sendError: why });
        if (this._sendTransfers.legFailed(msgId, "propagated")) this._failSending(contactHash, msgId);
    },

    /** True while this connection's exchange is down: its last exchange or
     *  registration failed and nothing has succeeded since (PostInterface
     *  isDown). Not while it is still starting, nor after a registration
     *  whose first exchange has yet to answer. */
    _exchangeIsDown() {
        return this._iface?.isDown === true;
    },

    /**
     * PostInterface "lost": an exchange failed and took these packets with
     * it, or they were sent while it was down. Until 2026-09-25 they
     * vanished unseen and a DM among them showed "sending" until the 30 s
     * ceiling. D3: a DM whose packet was lost fails now, in front of the
     * user, and nothing sends it again; lib/lxmf tells its sender
     * (_sendPacket, _dmPacketLost), and a proof that still arrives is the
     * truth and outranks the failure.
     *
     * Two requests on rfed.link keep waiting for the node's answer after
     * such a report (_requestKeptWhenLost, lib/reticulum's failOnLost
     * false), and hear of it here, by their packet's hash: a Distro Sync
     * (_uploadForDistro) and a channel post's publish (sendChannelMessage).
     * The node may have taken the batch before the exchange failed, so its
     * answer, should it still come, is the truth: a Distro Sync proved after
     * all is owed no more, and a post that failed is "sent"
     * (lib/distro_upload.js, lib/channel_publish.js). `unsent` is the part
     * of `hashes` the exchange says went into no request (refused while it
     * was down or blocked, or still queued when an exchange failed): a
     * Distro Sync none of which left is no loss and no failure (James,
     * 2026-10-06, DESIGN_PRINCIPLES §3, what a device owes its distro). A
     * request sent as a Resource is decided by its Resource, never here.
     */
    _onPacketsLost({ hashes = [], reason, unsent = [] }) {
        if (hashes.length) console.warn(`[rns] ${hashes.length} packet(s) lost with the exchange (${reason})${unsent.length ? `, ${unsent.length} of them never left` : ""}`);
        for (const hash of hashes) {
            const heardLost = this._lossWatch.get(hash);
            if (!heardLost) continue;
            this._lossWatch.delete(hash);
            heardLost({ unsent: unsent.includes(hash), reason });
        }
    },

    /**
     * A request on rfed.link `link` that keeps waiting for its answer when
     * the exchange reports its packet lost (lib/reticulum's failOnLost
     * false): `heardLost({ unsent, reason })` hears that report
     * (_onPacketsLost), and the answer, should it still come, settles the
     * request as ever. A request sent as a Resource has no packet of its own
     * to watch: its Resource decides it.
     */
    _requestKeptWhenLost(link, path, data, options, heardLost) {
        const request = link.request(path, data, { ...options, failOnLost: false });
        let watched = null;
        request.once("delivered", () => {
            if (request.sentAs !== "packet" || !request.packetHash) return;
            watched = toHex(request.packetHash);
            this._lossWatch.set(watched, heardLost);
        });
        const forget = () => { if (watched && this._lossWatch.get(watched) === heardLost) this._lossWatch.delete(watched); };
        request.response.then(forget, forget);
        // Home gone quiet, or answering again (_rfedRelinkIfQuiet).
        request.response.then(
            () => this._rfedAnsweredOn?.(link, path),
            (e) => { if (e?.code === "timeout") this._rfedRelinkIfQuiet?.(link, path); },
        );
        return request;
    },

    /**
     * A DM's packet was lost (lib/lxmf's send failed with "lost": the
     * exchange's batch carrying it failed, or it never left): the message
     * failed, in front of the user (D3), unless something delivered it
     * meanwhile.
     */
    _dmPacketLost(contactHash, messageId, error) {
        const msg = MsgStore.get(contactHash).find(m => m.id === messageId);
        if (msg?.status !== "sending") return;
        clearTimeout(this._pendingTimeouts.get(messageId));
        this._pendingTimeouts.delete(messageId);
        MsgStore.updateStatus(contactHash, messageId, "failed");
        console.warn(`[retichat] ✗ DM ${messageId.slice(0,8)} to ${contactHash.slice(0,8)} failed: its packet was lost (${error?.message ?? "lost"})`);
        Harness.event("dm-lost", { to: contactHash.slice(0, 12), id: messageId, reason: error?.message ?? "lost" });
        this._onMsg.forEach(fn => fn(null, contactHash));
    },

    /**
     * LXMF_BEHAVIOUR.md §11.1, "Unconfirmed" (James, 2026-11-30): as each
     * connection starts (connect), every send still "sending" in storage
     * that this session did not make (_liveSends) is a stopped session's:
     * its worker closed with the send on its way (the last tab, a reload, a
     * newer version), or another tab took the session over. lib/unconfirmed
     * .js decides each. One that had not gone out yet carries on, as the
     * same message (queued for _dispatchQueued). One that had gone out with
     * no answer is unconfirmed: nothing sends it again but the user (Send
     * again, sendAgain), and no timer decides it. An unconfirmed DM's
     * delivery-notification ticket is waited on again, at every connection,
     * so a notification that comes later still marks it delivered (§9). A
     * channel post is decided by the node's echo of it: when the echo comes
     * it shows as sent (_handleChannelPost), unconfirmed until then.
     */
    _decideStoppedSends() {
        const changed = new Set();
        const said = (id, to, update, what) => console.log(update.status === UNCONFIRMED
            ? `[retichat] ? ${what} ${id.slice(0,8)} to ${to.slice(0,8)} had gone out when the session that sent it stopped, with no answer: unconfirmed, and not sent again`
            : `[retichat] ⏳ ${what} ${id.slice(0,8)} to ${to.slice(0,8)} had not gone out when the session that sent it stopped: it carries on`);
        for (const contact of ContactStore.getAll()) {
            for (const msg of MsgStore.get(contact.destHash)) {
                let record = msg;
                const update = this._liveSends.has(msg.id) ? null : directMessageAtOpen(msg);
                if (update) {
                    record = MsgStore.update(contact.destHash, msg.id, update) ?? msg;
                    changed.add(contact.destHash);
                    said(msg.id, contact.destHash, update, "DM");
                }
                if (record.dir === "out" && record.status === UNCONFIRMED && record.lxmfTicket && !this._pendingTickets.has(record.lxmfTicket)) {
                    this._pendingTickets.set(record.lxmfTicket, { contactHash: contact.destHash, messageId: record.id, onProof: null });
                }
            }
        }
        for (const group of GroupStore.getAll()) {
            for (const msg of GroupMsgStore.get(group.groupId)) {
                const update = this._liveSends.has(msg.id) ? null : groupPostAtOpen(msg);
                if (!update) continue;
                GroupMsgStore.update(group.groupId, msg.id, update);
                changed.add(group.groupId);
                const unconfirmed = unconfirmedMembers({ ...msg, ...update }).length;
                console.log(`[retichat] 👥 Post ${msg.id.slice(0,8)} in group ${group.groupId.slice(0,8)} was on its way when the session that sent it stopped: `
                    + `${unconfirmed} member(s) unconfirmed, not sent again${update.status === "queued" ? "; it carries on to the members it had not gone to" : ""}`);
            }
        }
        for (const channel of ChannelStore.getAll()) {
            for (const msg of ChannelMsgStore.get(channel.channelName)) {
                const update = this._liveSends.has(msg.id) ? null : channelPostAtOpen(msg);
                if (!update) continue;
                ChannelMsgStore.update(channel.channelName, msg.id, update);
                changed.add(channel.channelName);
                said(msg.id, `#${channel.channelName}`, update, "Channel post");
            }
        }
        for (const id of changed) this._onMsg.forEach(fn => fn(null, id));
    },

    /**
     * Send again (LXMF_BEHAVIOUR.md §11.1): the user's own action on an
     * unconfirmed send, the only thing that sends one again. A direct
     * message goes as the same message, with the same hash, so a recipient
     * that has it already keeps one (§6.3). A Group post goes to the members
     * it was not confirmed for, each the envelope it had, with the same
     * hash. A channel post goes as the same post, which a node that has it
     * already answers `[true]` without storing it or fanning it out again
     * (RFed.md §4.2). Throws, saying why, when it cannot go now; it stays
     * unconfirmed then.
     */
    async sendAgain(conversationHash, msgId) {
        const isGroup = GroupStore.isGroupChat(conversationHash);
        const channel = !isGroup && ChannelStore.get(conversationHash);
        const records = isGroup ? GroupMsgStore.get(conversationHash) : channel ? ChannelMsgStore.get(conversationHash) : MsgStore.get(conversationHash);
        const record = records.find(m => m.id === msgId);
        if (record?.dir !== "out" || record.status !== UNCONFIRMED) throw new Error("Only a message whose delivery was not confirmed can be sent again");
        if (this._exchangeIsDown()) throw new Error("The exchange is down: send it again once it is back");
        this._liveSends.add(record.id);
        console.log(`[retichat] ↻ ${record.id.slice(0,8)} in ${conversationHash.slice(0,8)}: sent again, by the user`);
        Harness.event("send-again", { conversation: conversationHash.slice(0, 12), id: record.id, kind: isGroup ? "group" : channel ? "channel" : "dm" });
        if (isGroup) {
            const sends = { ...(record.sends ?? {}) };
            for (const member of unconfirmedMembers(record)) sends[member] = { ...sends[member], state: "packed" };
            if (!this._initialized) {
                GroupMsgStore.update(conversationHash, record.id, { status: "queued", waitFor: "init", sends });
                this._onMsg.forEach(fn => fn(null, conversationHash));
                return;
            }
            GroupMsgStore.update(conversationHash, record.id, { sends });
            await this._dispatchGroupMessage(conversationHash, GroupMsgStore.get(conversationHash).find(m => m.id === record.id));
            return;
        }
        if (channel) {
            if (!record.postWire) throw new Error("Its bytes were not kept, so it cannot go again as the same post");
            const poster = this._signerFor(record.srcHash);
            if (!poster) throw new Error("The identity it was posted as is not this device's any more");
            this._setChannelPostStatus(conversationHash, record.id, "sending");
            await this._publishChannelPost(conversationHash, record, poster, { again: true });
            return;
        }
        const contact = ContactStore.get(conversationHash);
        if (!contact?.publicKey) throw new Error("No public key is known for this contact yet");
        // The same message: its signer, name, time and ticket as first
        // packed (_dispatchMessage, resumed). Not gone out again yet.
        const again = { resumed: true, wentOut: false, sendError: undefined };
        if (!this._initialized) {
            MsgStore.update(conversationHash, record.id, { ...again, status: "queued", waitFor: "init" });
            this._onMsg.forEach(fn => fn(null, conversationHash));
            return;
        }
        // Its attachments' bytes in memory while it is packed, as
        // _dispatchQueued reads them (_sendPacket packs from memory).
        const keys = (record.attachments ?? []).map(a => a.key);
        const missing = keys.length ? await Attachments.warm(keys) : [];
        try {
            if (missing.length) {
                const why = `${missing.length === 1 ? "an attachment was" : "attachments were"} kept for an earlier session only and ${missing.length === 1 ? "is" : "are"} gone`;
                throw new Error(`It cannot go again as the same message: ${why}`);
            }
            MsgStore.update(conversationHash, record.id, again);
            this._dispatchMessage(contact, MsgStore.get(conversationHash).find(m => m.id === record.id)).catch(error =>
                console.warn(`[retichat] ✗ ${record.id.slice(0,8)} to ${conversationHash.slice(0,8)}, sent again, did not go: ${error.message}`));
        } finally {
            if (keys.length) Attachments.cool(keys);
        }
    },

    /**
     * Dispatch every message stored "queued" until initialization finished
     * (waitFor "init"): DMs and group messages, oldest first. Each record is
     * claimed — waitFor cleared and persisted — in the same tick it is
     * dispatched, so a second "registered" (a 401 re-registration) or a
     * reload mid-dispatch cannot send it twice. A DM whose contact has no
     * public key stays queued for the next initialization.
     *
     * A queued DM with attachments may hold them only in the attachment
     * store (it waited across a reload), and _sendPacket packs them
     * synchronously from memory. So when any is queued, the bytes of all of
     * them are read into memory first (Attachments.warm), and then every
     * queued message goes in one pass, in order, and the bytes are let go.
     * Until 2026-09-30 only those DMs waited for their bytes, so a text
     * queued after a photo was sent, and stamped, before it. One whose bytes
     * are gone (kept for an earlier session only) is not sent without them:
     * it fails, saying why.
     */
    _dispatchQueued() {
        // LXMF_BEHAVIOUR.md §11.1: a DM whose stamp was still being made when
        // the session stopped (its last tab closed, its page reloaded) never
        // went. It carries on, its stamp started again, as a DM queued before
        // initialization does (below): no message fails because its tab
        // closed, and nothing is lost by starting the work again, as each try
        // is a fresh draw (§8.5). A yes to a stamp above the setting stays
        // with it (stampAllowed, §8.4). It goes as the same message
        // (_dispatchMessage, resumed): the Distro's sent copy, owed when it
        // was first handed on, already names it.
        for (const contact of ContactStore.getAll()) {
            for (const msg of MsgStore.get(contact.destHash)) {
                const waiting = (msg.status === "queued" && msg.waitFor === "stamp") || (msg.status === "sending" && msg.stamping);
                // One that had gone out is never sent again by itself (§11.1, _decideStoppedSends).
                if (msg.dir !== "out" || !waiting || msg.wentOut === true || this._stampingSends.has(msg.id)) continue;
                MsgStore.update(contact.destHash, msg.id, { status: "queued", waitFor: "init", stamping: false, resumed: true });
                console.log(`[retichat] ⛏️ ${msg.id.slice(0,8)} to ${contact.destHash.slice(0,8)}: its stamp was being made when the session stopped — it carries on, its stamp started again`);
                this._onMsg.forEach(fn => fn(null, contact.destHash));
            }
        }
        const queued = [];
        const isQueued = (m) => m?.dir === "out" && m.status === "queued" && m.waitFor === "init";
        for (const contact of ContactStore.getAll()) {
            for (const msg of MsgStore.get(contact.destHash).filter(isQueued)) {
                queued.push({ msg, keys: (msg.attachments ?? []).map(a => a.key), dispatch: (missing) => {
                    if (!contact.publicKey) {
                        console.warn(`[retichat] ⏳ Queued message ${msg.id.slice(0,8)} to ${contact.destHash.slice(0,8)} stays queued: no public key for this contact yet`);
                        return;
                    }
                    // Re-read: another run may have claimed it while this
                    // one read the attachments.
                    if (!isQueued(MsgStore.get(contact.destHash).find(m => m.id === msg.id))) return;
                    const gone = (msg.attachments ?? []).filter(a => missing.has(a.key)).length;
                    if (gone) {
                        const why = `${gone === 1 ? "an attachment was" : "attachments were"} kept for an earlier session only and ${gone === 1 ? "is" : "are"} gone`;
                        console.warn(`[retichat] ✗ Queued message ${msg.id.slice(0,8)} to ${contact.destHash.slice(0,8)} not sent: ${why}`);
                        MsgStore.update(contact.destHash, msg.id, { status: "failed", waitFor: null, sendError: why });
                        this._onMsg.forEach(fn => fn(null, contact.destHash));
                        return;
                    }
                    MsgStore.update(contact.destHash, msg.id, { waitFor: null });
                    this._dispatchMessage(contact, msg).catch(error =>
                        console.warn(`[retichat] ✗ Queued ${msg.id.slice(0,8)} to ${contact.destHash.slice(0,8)} did not go: ${error.message}`));
                }});
            }
        }
        for (const group of GroupStore.getAll()) {
            for (const msg of GroupMsgStore.get(group.groupId).filter(isQueued)) {
                queued.push({ msg, keys: [], dispatch: () => {
                    const stored = GroupMsgStore.get(group.groupId).find(m => m.id === msg.id);
                    if (!isQueued(stored)) return;
                    GroupMsgStore.update(group.groupId, msg.id, { waitFor: null });
                    this._dispatchGroupMessage(group.groupId, stored).catch(error =>
                        console.warn(`[retichat] 👥 Queued group send to ${group.groupId.slice(0,8)} failed:`, error.message));
                }});
            }
        }
        // §11.1: a channel post that had not gone out when its session
        // stopped (_decideStoppedSends) carries on, as the post it was.
        for (const channel of ChannelStore.getAll()) {
            for (const msg of ChannelMsgStore.get(channel.channelName).filter(isQueued)) {
                queued.push({ msg, keys: [], dispatch: () => {
                    const stored = ChannelMsgStore.get(channel.channelName).find(m => m.id === msg.id);
                    if (!isQueued(stored)) return;
                    const poster = this._signerFor(stored.srcHash);
                    if (!poster) {
                        ChannelMsgStore.update(channel.channelName, msg.id, { waitFor: null, sendError: "the identity it was to be posted as is not this device's any more" });
                        this._setChannelPostStatus(channel.channelName, msg.id, "failed");
                        return;
                    }
                    ChannelMsgStore.update(channel.channelName, msg.id, { waitFor: null });
                    this._setChannelPostStatus(channel.channelName, msg.id, "sending");
                    this._publishChannelPost(channel.channelName, stored, poster).catch(error =>
                        console.warn(`[retichat] 📡 Post to #${channel.channelName}, carried on, failed:`, error.message));
                }});
            }
        }
        if (!queued.length) return;
        console.log(`[retichat] ⏳ Initialization finished — dispatching ${queued.length} queued message(s)`);
        queued.sort((a, b) => a.msg.timestamp - b.msg.timestamp);
        const dispatchAll = (missing) => {
            for (const { msg, dispatch } of queued) {
                try {
                    dispatch(missing);
                } catch (error) {
                    console.warn(`[retichat] ⚠️ Queued message ${msg.id.slice(0,8)} failed to dispatch:`, error.message);
                    Harness.error("queued-dispatch", error);
                }
            }
        };
        const keys = queued.flatMap(q => q.keys);
        if (!keys.length) { dispatchAll(new Set()); return; }
        return Attachments.warm(keys)
            .then((missing) => dispatchAll(new Set(missing)))
            .finally(() => Attachments.cool(keys));
    },

    /**
     * The RFed SPEC §17.11 sent-copy of a message this device just sent as
     * the distro D to `recipientHex`: destination D, source D, signed with
     * D's key, title and content identical to the original, and
     *   0xFB FIELD_CUSTOM_TYPE = "rfed.distro.sent"
     *   0xFC FIELD_CUSTOM_DATA = the recipient's address (32 lowercase hex)
     *   0xFD FIELD_CUSTOM_META = this device's own lxmf.delivery address.
     * It goes as Distro Sync, `/distro/sync` on rfed.link (RFed.md §5.5):
     * the node hands it to D's other devices and wakes none of them, and
     * not back to this one (an echo all the same _handleDistroBlob drops by
     * 0xFD). No ticket, so no delivery notification comes back, and no
     * bubble is created here. Mirrors the Android and iOS send paths.
     *
     * Packed once, here, and owed to the distro until the node's `[true]`
     * proves it (_oweDistro, lib/distro_outbox.js). Until 2026-10-03 it
     * waited in memory for the propagation link and was lost, without a
     * word, when the node's key was not known yet or the tab stopped or
     * closed before the link came up, and siblings never showed the message.
     * The entry keeps D's public key, so the copy is still uploaded to D,
     * the same bytes, if this device gives D up before the node proves it
     * (James, 2026-10-03; _dropMembershipOwedToOtherDistros).
     *
     * `sent` (REACTIONS-DESIGN.md §5.2) is what the copy says of M: `hash`,
     * M's LXMF hash (64 hex), goes in key 12 of the copy's Retichat field,
     * so the other devices file M under it and a reaction to M finds it
     * there; `reaction`, M's own { to, content } when M is a reaction, goes
     * in the copy's 0x40 unchanged, and the other devices apply it as the
     * distro's reaction instead of filing a bubble.
     */
    async _sendDistroSentCopy(recipientHex, title, content, sent = null) {
        const distroHash = DistroManager.lxmfDeliveryHash;
        const deviceHash = this.ownHash;
        if (!DistroManager.has || !distroHash) return;
        // A message to the distro itself already reaches every device.
        if (recipientHex === distroHash) return;
        if (!deviceHash) throw new Error("own lxmf.delivery address unavailable for 0xFD");

        const to = recipientHex.toLowerCase();
        const fields = new Map();
        fields.set(Field.CUSTOM_TYPE, DISTRO_SENT_TYPE);
        fields.set(Field.CUSTOM_DATA, to);
        fields.set(Field.CUSTOM_META, deviceHash.toLowerCase());
        if (sent?.hash) setSentHash(fields, sent.hash);
        if (sent?.reaction) fields.set(Field.REACTION, reactionField(sent.reaction.to, sent.reaction.content));
        // Non-opportunistic: the propagation node reads dest_hash (D) in
        // cleartext from offset 0 — that is how RFed recognises a distro.
        await this._oweDistroMessage({
            fields, title, content,
            label: `the sent-copy for ${to.slice(0,8)} (§17.11)`,
            entry: (message, packed) => ({ id: sentCopyEntryId(toHex(sha256(packed))), kind: "sent", to }),
        });
    },

    /**
     * Packs a message from the distro D to D (destination and source D,
     * signed with D's key; `title` and `content` as given, none by default)
     * with `fields`, seals it for Distro Sync (_sealForDistroSync), and owes
     * it (_oweDistro) as `entry(message, packed)` names it. Packing and
     * sealing wait (lib/lxmf, lib/distro_sync.js); the outbox write itself
     * does not.
     */
    async _oweDistroMessage({ fields, title = "", content = "", label, entry }) {
        // The distro as it is now, read once: the entry is owed under this
        // distro's address and key whatever happens while this packs and
        // seals. A distro changed meanwhile fails only the sealing (said,
        // _sealForDistroSync), and the entry is encrypted to its own
        // distro's key when it goes (_distroSealed).
        const identity = DistroManager.identity;
        const distroHash = DistroManager.lxmfDeliveryHash;
        const distroKey = DistroManager.pubKey;
        const message = await packMessage({
            source: identity,
            destinationHash: fromHex(distroHash),
            sourceHash: fromHex(distroHash),
            timestamp: Date.now() / 1000,
            title,
            content,
            fields,
        });
        const packed = Buffer.from(message.packed);
        const sealed = await this._sealForDistroSync(packed, label);
        this._oweDistro({
            ...entry(message, packed),
            distro: distroHash, distroKey, packed: packed.toString("base64"),
            ...sealed,
            label,
        });
    },

    /**
     * Seal `packed`, the message the user's action has just packed and
     * signed as the distro D (_sendDistroSentCopy, _sendDistroChannelSync):
     * encrypted to D once, here, so every Distro Sync of it carries the same
     * bytes (RFed.md §5.5: the message as LXMF would upload it, _distroSealed),
     * and the node knows a second send by its id. Returns the entry's
     * `sealed` (base64, lib/distro_sync.js). When the
     * message cannot be sealed it says so, as an error and a
     * "distro-sync-proof" Harness error, and returns nothing: the message is
     * owed all the same, and encrypted to D when it goes. `label` is what
     * the line calls it.
     */
    async _sealForDistroSync(packed, label) {
        try {
            const { sealed } = await sealForSync(DistroManager.identity, packed);
            return { sealed: sealed.toString("base64") };
        } catch (error) {
            console.error(`[distro] ✗ ${label} could not be sealed for Distro Sync (${error.message}): it is owed all the same, and encrypted to the distro when it goes`);
            Harness.error("distro-sync-proof", error);
            return {};
        }
    },

    /**
     * Owe the distro `entry` (lib/distro_outbox.js: a §17.11 sent-copy or a
     * §17.12 membership message, packed and signed by D). It is written to
     * the outbox first, before anything can yield, then sent at once as
     * Distro Sync, `/distro/sync` on rfed.link (RFed.md §5.5), if that link
     * is up with the node's hello accepted; otherwise it goes when the link
     * next comes up (_sendDistroOutbox, after each hello on a new link, and
     * on "recovered"). So a link that is not up yet, a node not heard yet,
     * or a tab that stops or closes first does not lose it. It stays owed
     * until the node's `[true]` proves it, and one that is not proved is
     * sent again when the link next comes up after that failure: the retry
     * DESIGN_PRINCIPLES §3 allows for these messages alone (James,
     * 2026-10-03; the plan's §5: "proved by its [true]"), on that event,
     * never a timer, and never on the failure alone (_distroUnproved).
     *
     * The link is waited for, never started here: rfed.link is held while a
     * node is configured (_rfedPersistentBound), re-opened on its own
     * events, and what is owed rides its next coming-up.
     *
     * It is the user's own action, and is called only with a message packed
     * in that action (_sendDistroSentCopy, _sendDistroChannelSync), never one
     * already owed: it uploads at once, reading no failure record
     * (_uploadOwed). distro_sent_sync.test.mjs fails if anything else names
     * it (verifier of 2683ea4, RX3: owing every entry again on an announce
     * was caught only because another test's stand-in has no outbox), or if
     * anything new reaches its two callers: they begin only with the user's
     * own send, join or leave (a click or key of theirs, or the test
     * harness acting as them) and with a DM the user sent before the
     * exchange first registered (verifier of b6c7f7f, R12 to R14).
     */
    _oweDistro(entry) {
        // The message this one replaces (an earlier join or leave of the
        // channel) is owed no more: its failure record, if any, goes with
        // it, and only its own (_distroUnproved).
        const replaced = DistroOutboxStore.get(entry.id);
        if (replaced && replaced.packed !== entry.packed) this._distroUnproved.forget(replaced);
        if (!DistroOutboxStore.put(entry)) {
            // Storage refused it (a full localStorage): this page holds it,
            // and it goes when rfed.link is up while the page is open, but
            // nothing keeps it past the page. An earlier action on the
            // channel it replaced never goes (lib/distro_outbox.js put).
            // Said, never silent.
            console.error(`[distro] ✗ ${entry.label} could not be kept in storage: this page holds it, and it goes when rfed.link is up while the page is open; a reload or a closed tab loses it`);
            Harness.error(entry.kind === "channel" ? "distro-channel-sync" : entry.kind === "group" ? "distro-group-sync" : "distro-sent-copy",
                new Error(`${entry.label} could not be kept in storage`));
        }
        const link = this._rfedCarrier();
        if (link) {
            this._uploadOwed(link, entry);
            return;
        }
        console.log(`[distro] ${entry.label} is owed to the distro: it goes as Distro Sync when rfed.link is up (RFed.md §5.5)`);
    },

    /** The rfed.link that carries what is owed to the distro (RFed.md
     *  §5.5): the link that is up with the node's hello accepted, or null. */
    _rfedCarrier() {
        const link = this._rfedLinks.get("link");
        return link?.state === LinkState.ACTIVE ? link : null;
    },

    /**
     * rfed.link `link` has come up (`trigger`: "hello", the node's hello
     * accepted on a new link, run in its turn after it (_runAfterHello), or
     * "recovered" from STALE, James's two events of 2026-10-03 for the link
     * that carries what is owed): send on it, oldest first, as Distro Sync,
     * what is still owed to the distro (lib/distro_outbox.js; RFed.md
     * §5.5). Each call is one coming-up, and counts it (_propComingUps):
     * this flush's value is `comingUp`. So this is called when the link
     * comes up and never otherwise: any other caller would let a failed
     * upload go again on its own failure. distro_sent_sync.test.mjs fails if
     * anything else in the page names it.
     *
     * An entry is uploaded only when no attempt of it is open and its last
     * failure, if any, came before this coming-up:
     *   - one being built for this link is left to that build, and one whose
     *     upload has left and is not yet decided, on this link or on one it
     *     replaced, is left to its proof or to the event that decides it: at
     *     most one upload of an entry is in flight at a time
     *     (_distroAttemptOpen);
     *   - one whose upload was decided not proved at this coming-up or later
     *     (the user's own upload, made while this flush ran, reported lost
     *     while this flush built an earlier entry; a newer flush's) waits for the next
     *     coming-up (_unprovedSince). An upload is never sent again on the
     *     strength of its own failure alone (James, 2026-10-03; DESIGN_
     *     PRINCIPLES §3, what a device owes its distro), even while a flush
     *     is already running on the link that is up.
     * That second upload of an unproved entry is the retry §3 allows for
     * these two messages alone, on the link's coming up and nothing else,
     * and only the newest action per channel is owed. An entry whose last
     * upload never left the device (the exchange could not carry its packet:
     * _onPacketsLost) has no failure record, so it goes here like one never
     * uploaded; the exchange's return sends it too (_sendDistroNeverLeft;
     * James, 2026-10-06). A membership message
     * owed to a distro this device no longer holds is dropped, saying so
     * (_dropMembershipOwedToOtherDistros); a sent-copy stays owed to the
     * distro it was made for. The uploads are built one after the other (a
     * stamp yields), so each entry is checked again when its turn comes,
     * and again once it is built (_uploadOwed): one proved, replaced, given
     * up or failed meanwhile is not built or not sent. Once the link has
     * gone the rest wait for the next one, as _flushPropagation's parked
     * copies do. No timer (DESIGN_PRINCIPLES §5). Never rejects.
     *
     * Until 2026-10-03 (review of 145ca2f) an entry was checked only against
     * _stillOwed and the in-flight map, which a loss clears: a flush under
     * way uploaded again at once, with no link event after the failure, an
     * entry whose upload was made outside it and was decided while it built
     * an earlier entry (verifier probes VRF1-VRF3). 145ca2f stopped an
     * earlier flush once a newer one began (_distroFlush), which covered
     * only an upload made by a newer flush; that special case is gone, as
     * this rule covers it.
     */
    async _sendDistroOutbox(link, trigger) {
        const comingUp = ++this._propComingUps;
        try {
            // Until 2026-10-03 (review of a448e98) a flush with no distro
            // held returned here and kept what was owed, which then went if
            // D was imported again, after changes the user made without it.
            this._dropMembershipOwedToOtherDistros();
            const owed = DistroOutboxStore.list();
            if (!owed.length) return;
            console.log(`[distro] 📤 rfed.link ${trigger}: ${owed.length} Distro Sync message(s) owed to the distro (RFed.md §5.5)`);
            for (const entry of owed) {
                if (this._rfedCarrier() !== link) {
                    console.log("[distro] ⏳ rfed.link gone mid-flush — what the distro is still owed waits for the next one");
                    return;
                }
                // Read when the flush began, and every build before this one
                // yielded (a stamp can take a minute): a later action on the
                // channel may have replaced it, an upload made meanwhile (the
                // user's own action, a "recovered" flush) been proved, or the
                // distro changed. Until 2026-10-03 (review of 73a725d) it was
                // mined and sent all the same, after the newer action.
                if (!this._stillOwed(entry)) continue;
                if (this._distroAttemptOpen(entry, link)) continue;
                if (this._unprovedSince(entry, comingUp)) {
                    console.log(`[distro] ${entry.label} was not proved since this flush began: it waits for rfed.link's next coming-up (DESIGN_PRINCIPLES §3, the distro exception)`);
                    continue;
                }
                await this._uploadOwed(link, entry, comingUp);
            }
        } catch (error) {
            console.warn("[distro] ⚠️ Sending what the distro is owed failed:", error.message);
        }
    },

    /**
     * The exchange is back (`trigger`: "exchange back", from _followExchange:
     * its "up" after a "down", the web's interface up-edge): send on
     * rfed.link, if it is up, what is owed to the distro and never left the
     * device, because the exchange could not carry its packet (it refused it
     * while down, or it was still queued when an exchange failed:
     * _onPacketsLost, DistroUploads.neverLeft; _distroUnproved holds which
     * messages). Nothing was sent, so it was no failure and waits for no
     * coming-up. A short outage leaves the link up, so none would follow
     * (James, 2026-10-06, DESIGN_PRINCIPLES §3, what a device owes its
     * distro; on staging an Android phone's upload waited 35 s for an
     * unrelated close). It is an event like the others: no timer, and only
     * _followExchange calls it (distro_sent_sync.test.mjs pins that).
     *
     * It is not a coming-up and counts none (_propComingUps), so no failure
     * is released by it: it sends only what is recorded as never left, and a
     * loss after the packet left still waits for the next coming-up. With
     * rfed.link not up (down, STALE, or coming up) there is nothing to do:
     * its coming-up sends these with everything else owed
     * (_sendDistroOutbox: a never-left message has no failure record). Each is
     * checked again when its turn comes, as a flush's are (a build yields): a
     * flush at a coming-up that began meanwhile may have uploaded it, or
     * another return begun before this one ended it (_uploadOwed ends the
     * record when an upload of the message begins), so none goes twice, and
     * one with an attempt open is left to it (_distroAttemptOpen). Never
     * rejects.
     */
    async _sendDistroNeverLeft(trigger) {
        const link = this._rfedCarrier();
        if (!this._endpoint || !ActiveTab.held || !link) return;
        try {
            const owed = DistroOutboxStore.list().filter((entry) => this._distroUnproved.neverLeft(entry));
            if (!owed.length) return;
            console.log(`[distro] 📤 The exchange is back (${trigger}): ${owed.length} upload(s) that never left the device go now (§17.11, §17.12)`);
            for (const entry of owed) {
                if (this._rfedCarrier() !== link) {
                    console.log("[distro] ⏳ rfed.link gone mid-flush — what never left the device waits for the next coming-up or the exchange's next return");
                    return;
                }
                if (!this._distroUnproved.neverLeft(entry) || !this._stillOwed(entry) || this._distroAttemptOpen(entry, link)) continue;
                await this._uploadOwed(link, entry);
            }
        } catch (error) {
            console.warn("[distro] ⚠️ Sending what never left the device failed:", error.message);
        }
    },

    /**
     * Whether an attempt at the owed `entry` is open for a flush on `link`:
     * being built for `link`, or uploaded on any link and not yet decided
     * (_distroOutboxInFlight). A build for another link never leaves
     * (_uploadForDistro), so it holds nothing back.
     */
    _distroAttemptOpen(entry, link) {
        const flight = this._distroOutboxInFlight.get(entry.id);
        return flight?.packed === entry.packed && (flight.link === link || (!!flight.upload && !flight.upload.settled));
    },

    /**
     * Whether the last upload of the owed message `entry` (its build
     * included) was decided not proved at coming-up `comingUp` of rfed.link
     * or later (_distroUnproved): a flush taken at
     * `comingUp` does not upload it, and the next coming-up does. Only that
     * message's own record is read, never that of another action under
     * the same id.
     */
    _unprovedSince(entry, comingUp) {
        return this._distroUnproved.since(entry, comingUp);
    },

    /**
     * Send the owed `entry` on rfed.link `link` as Distro Sync: build its
     * `/distro/sync` data (_buildDistroSync: stamped for the node anew each
     * time; the LXMF message inside is the one packed when the user acted,
     * encrypted to the entry's distro once, when it was owed, or, for an
     * entry owed before entries were sealed, anew each time) and hand it to
     * _uploadForDistro. `comingUp` is the
     * flush's coming-up when a flush uploads it (_sendDistroOutbox), null
     * for the user's own
     * action and for the exchange's return. Resolves once it has left, or
     * could not leave; never rejects. Its proof makes it owed no more. If it
     * is not proved, or its build fails, that is recorded with the coming-up
     * it was decided at (_distroUnproved), and it is sent again on
     * rfed.link's next coming-up, never on the failure alone:
     * DESIGN_PRINCIPLES §3's decided exception for what a device owes its
     * distro (James, 2026-10-03; RFed SPEC §17.12). Each outcome is said
     * (_distroOwedOutcome).
     *
     * Its callers are today's three and no other: the coming-up pass
     * (_sendDistroOutbox), the user's own action (_oweDistro), and the
     * exchange's return, which
     * sends what never left the device (_sendDistroNeverLeft; James,
     * 2026-10-06: nothing was sent, so no failure is retried). Called without
     * a coming-up it reads no failure record, so any other caller would send
     * an upload again on its own failure; the return's reads none because it
     * sends only an entry whose last upload never left, and an upload made
     * after a failure was made only on an event that let that failure go.
     * distro_sent_sync.test.mjs fails if anything
     * else names it or the upload it makes (_uploadForDistro), or reaches
     * one of the three by a new path, up to where each begins: rfed.link's
     * coming-up; the user's own send, join or leave, and
     * a DM the user sent before the exchange first registered; and the
     * exchange's own "up"
     * after a "down", the one place _sendDistroNeverLeft is called from
     * (verifier of 2683ea4, RX1: an announce that uploaded every owed entry
     * through it passed every test; verifier of b6c7f7f: that pin stopped at
     * a DM's dispatch and the user's join and leave, and the window's
     * "online" dispatching every failed DM again, or re-uploading every owed
     * entry through a bound alias of _uploadForDistro, passed every test).
     */
    async _uploadOwed(link, entry, comingUp = null) {
        const flight = { link, packed: entry.packed };
        this._distroOutboxInFlight.set(entry.id, flight);
        // An upload of this message begins, so that its last one never left
        // the device decides nothing from now on (James, 2026-10-06): what
        // this one comes to is what is recorded then, a failure's record, its
        // proof, or the never-left record again.
        this._distroUnproved.clearNeverLeft(entry);
        const landed = () => {
            if (this._distroOutboxInFlight.get(entry.id) === flight) this._distroOutboxInFlight.delete(entry.id);
        };
        // A failure is recorded when it is decided, with the coming-up it
        // was decided at (_distroUnproved): a flush begun after it, in the
        // same task (a close, then a new link's "established"), takes it.
        // That is the coming-up current then, never the one of the flush
        // that made this upload (`comingUp`): a later flush, under way on
        // the same link when the failure is decided, must leave it for the
        // next coming-up (review of 74fbbcd, RV1). It is this message's
        // record, and only while this message is the one owed under its
        // id: a decision about it never replaces or clears the record of
        // another action on the channel. Review of 367b266 (VR4-OW): the
        // record was the channel's, so a join's upload, open on a replaced
        // link and decided after the upload of the leave that replaced it
        // was reported lost, replaced the leave's record, and a flush under
        // way uploaded the leave again at once on its own failure.
        const unproved = () => {
            if (DistroOutboxStore.get(entry.id)?.packed === entry.packed) this._distroUnproved.record(entry, this._propComingUps);
        };
        // Never left the device (the exchange's report, in `unsent`, that its
        // packet went into no request: _onPacketsLost, DistroUploads.neverLeft):
        // nothing was sent, so this is no failure and records no coming-up. The
        // exchange's return (_sendDistroNeverLeft) or the next coming-up sends
        // it, and the record only says which message that is, while it is the
        // one owed under its id, as a failure's does. James, 2026-10-06.
        const neverLeft = () => {
            if (DistroOutboxStore.get(entry.id)?.packed === entry.packed) this._distroUnproved.recordNeverLeft(entry);
        };
        // Proved (late, too): owed no more, its record goes, and only its own.
        const proved = () => this._distroUnproved.forget(entry);
        // The distro the entry was made for: a sent-copy is still owed to it
        // after this device gives it up (James, 2026-10-03), and is never
        // encrypted to another. An entry kept before entries carried the
        // key (Retichat-js 145ca2f and earlier, never released) has only the
        // distro held, when that is its own.
        const distroKey = entry.distroKey
            ?? (DistroManager.has && DistroManager.lxmfDeliveryHash === entry.distro ? DistroManager.pubKey : null);
        if (!distroKey) {
            landed();
            console.warn(`[distro] ⚠️ ${entry.label} is owed to ${entry.distro.slice(0,8)}, which this device no longer holds, and was kept without that distro's key: it is not encrypted to another, and stays owed until that distro is held again`);
            return;
        }
        let upload;
        try {
            const syncData = await this._buildDistroSync(entry, distroKey);
            // Building it yields: a later action on the same channel may
            // have replaced it meanwhile, or another upload of it been
            // proved, or the distro changed. Then it is not sent: only the
            // newest action goes, once proved it goes no more, and a
            // membership message never goes to a distro given up. (One
            // storage refused is still owed: this page holds it,
            // lib/distro_outbox.js.)
            if (!this._stillOwed(entry)) {
                landed();
                console.log(`[distro] ${entry.label} was replaced by a later action, proved, or left behind by a change of distro while it was built: not sent`);
                return;
            }
            // Nor is it sent by a flush when an upload of it was decided not
            // proved since that flush's coming-up: that waits for the next.
            if (comingUp !== null && this._unprovedSince(entry, comingUp)) {
                landed();
                console.log(`[distro] ${entry.label} was not proved since this flush began: built, not sent; it waits for rfed.link's next coming-up`);
                return;
            }
            upload = this._uploadForDistro(link, syncData, entry);
        } catch (error) {
            landed();
            unproved();
            this._distroOwedOutcome(entry, null, error);
            return;
        }
        if (!upload) {
            // Building the upload (its stamp) yields, and can take seconds:
            // the link went down meanwhile. Nothing left, so nothing is
            // decided: it stays owed and goes when the link is next up, as a
            // DM's parked copy does (_propagateMessage), never onto a closed
            // link.
            landed();
            console.log(`[distro] rfed.link went down while ${entry.label} was built: nothing left, and it goes when the link is next up`);
            return;
        }
        // It left: until it is decided, no flush uploads this entry again,
        // on this link or on one that replaces it (_distroAttemptOpen).
        flight.upload = upload;
        // Not a loss, if the exchange says nothing of it was sent: told in the
        // task of that report, as the decision below is, and it takes no part
        // in it.
        upload.onNeverLeft = neverLeft;
        // Told in the task of the event that decides it (the exchange's
        // loss report, a link's close, a Resource's failure, disconnect()),
        // before anything else runs: its failure is recorded then, and it
        // waits for the next coming-up.
        upload.onLost = unproved;
        // Lost before it left: _uploadForDistro checks the link in the same
        // task before it transmits, so this does not happen today; if it
        // ever does, the failure is recorded all the same.
        if (upload.settled === "lost") unproved();
        upload.outcome.then(() => {
            landed();
            proved();
            DistroOutboxStore.settle(entry.id, entry.packed);
            this._distroOwedOutcome(entry, upload.how, null);
        }, (error) => {
            landed();
            if (upload.settled === "never-left") {
                this._distroOwedNeverLeft(entry, error);
                return;
            }
            this._distroOwedOutcome(entry, upload.how, error);
        });
        // A proof after the upload was reported lost (_onPacketsLost: the
        // node had the packet after all) is the truth all the same: the node
        // has it, so it is owed no more, and is not sent again.
        upload.onLateProof = () => {
            proved();
            DistroOutboxStore.settle(entry.id, entry.packed);
            this._distroOwedOutcome(entry, upload.how, null);
        };
    },

    /**
     * Whether `entry` is still owed as it is: the message owed under its id
     * now (not replaced by a later action, not yet proved), and, for a
     * membership message, owed to the distro this device holds now. A
     * sent-copy is owed to the distro it was made for whatever this device
     * holds now (James, 2026-10-03; _dropMembershipOwedToOtherDistros).
     * What a flush listed, or an upload was built from, may no longer be,
     * since a build yields (_sendDistroOutbox, _uploadOwed).
     */
    _stillOwed(entry) {
        if (DistroOutboxStore.get(entry.id)?.packed !== entry.packed) return false;
        if (entry.kind !== "channel") return true;
        return DistroManager.has && DistroManager.lxmfDeliveryHash === entry.distro;
    },

    /**
     * James, 2026-10-03 (DESIGN_PRINCIPLES §3, what a device owes its
     * distro; RFed SPEC §17.12 "On the sending device"): when this device
     * forgets its distro D or replaces it, the membership messages it owed
     * D are dropped, with a log line for each. One is never kept in case D
     * comes back: it would go then, after changes the user made without D
     * that no message reported (a leave of the same channel, say), and the
     * siblings would join a channel the user had left. Nor is it ever sent
     * under another distro. Its sent-copies are not dropped: each is
     * already packed and signed as D, with D's key in its entry, and is
     * still uploaded to D, the same bytes, on later comings-up, never
     * addressed to another distro or packed again (_uploadOwed). Runs on
     * every change of the distro held, and once at load
     * (DistroManager.onChange, after RnsClient), and before each flush
     * (_sendDistroOutbox). Until 2026-10-03 (Retichat-js 3411e19, 145ca2f)
     * the sent-copies were dropped too, and the other devices never showed
     * those sent messages.
     *
     * The line says what is true: this device sends it no more. One whose
     * upload has already left and is not decided cannot be taken back, and
     * the line says that too, because the node may prove that upload and
     * fan it out, and the proof is then said as any proof is
     * (_distroOwedOutcome). Until 2026-10-03 (review of 3411e19, PROBE G)
     * every line said "never sent", and for such an entry the log then
     * said it had propagated.
     */
    _dropMembershipOwedToOtherDistros() {
        const held = DistroManager.has ? DistroManager.lxmfDeliveryHash : null;
        for (const entry of DistroOutboxStore.dropMembershipNotFor(held)) {
            this._distroUnproved.forget(entry);
            const flight = this._distroOutboxInFlight.get(entry.id);
            const onTheWire = flight?.packed === entry.packed && !!flight.upload && !flight.upload.settled;
            console.warn(`[distro] ⚠️ ${entry.label} was owed to ${entry.distro.slice(0,8)}, a distro this device no longer holds — dropped: this device sends it no more`
                + (onTheWire
                    ? "; one Distro Sync of it has already left on rfed.link and cannot be taken back: if the node takes it, the distro's devices get it (§17.12)"
                    : " (§17.12)"));
        }
    },

    /**
     * Say how the Distro Sync of the owed `entry` ended: proved by the
     * node's `[true]` (`error` null, sent as `how`, "packet" or "resource"),
     * or not (`error`). The log says it went only for a proof
     * (CHECK_THESE_THINGS_FIRST §14), and the Harness hears each:
     * "distro-channel-sync-sent" or "distro-sent-copy" for a proof, an error
     * of the entry's kind for one refused, lost or cut (the exchange lost
     * its packet, its link closed, the connection stopped) while the entry
     * is still owed. It then goes on rfed.link's next coming-up. One whose
     * entry is owed no more by then (another upload of it was proved, a
     * later action replaced it, or its membership message was dropped with
     * its distro) failed no one: a log line says so, and neither "still
     * owed" nor an error. Until 2026-10-03 (review of a448e98) those said
     * "still owed" and raised the error too, false evidence for staging and
     * the log.
     */
    _distroOwedOutcome(entry, how, error) {
        if (error && !this._stillOwed(entry)) {
            console.log(`[distro] An upload of ${entry.label} was not proved (${error.message}), but it is owed no more (proved by another upload, replaced by a later action, or dropped with its distro): nothing goes again`);
            return;
        }
        if (error) {
            console.warn(`[distro] ⚠️ ${entry.label} was not proved by the RFed node: ${error.message} — still owed: `
                + "it goes when rfed.link is next up (DESIGN_PRINCIPLES §3, the distro exception)");
            Harness.error(entry.kind === "channel" ? "distro-channel-sync" : entry.kind === "group" ? "distro-group-sync" : "distro-sent-copy", error);
            return;
        }
        if (entry.kind === "group") {
            console.log(`[distro] 📤 The ${entry.op} sync of group ${entry.groupId.slice(0,8)} went to the distro as Distro Sync (a ${how}): the RFed node's [true] proved it (§17.14)`);
            Harness.event("distro-group-sync-sent", { op: entry.op, group: entry.groupId.slice(0, 8), how });
        } else if (entry.kind === "channel") {
            console.log(`[distro] 📤 The ${entry.op} of #${entry.name} (at ${entry.at}) went to the distro as Distro Sync (a ${how}): the RFed node's [true] proved it (§17.12)`);
            Harness.event("distro-channel-sync-sent", { op: entry.op, channel: entry.name, at: entry.at, how });
        } else {
            console.log(`[distro] 📤 Sent-copy for ${entry.to.slice(0,8)} went to the distro as Distro Sync (a ${how}): the RFed node's [true] proved it (§17.11)`);
            Harness.event("distro-sent-copy", { to: entry.to.slice(0, 12), how });
        }
    },

    /**
     * Say that the upload of the owed `entry` never left the device
     * (DistroUploads.neverLeft; `error` says why): nothing was sent, so this
     * is no failure. The log says so, as a line and not a warning, and the
     * Harness hears no error: a staging stage counts those, and none is due.
     * The entry stays owed, and goes when the exchange is back
     * (_sendDistroNeverLeft) or at rfed.link's next coming-up,
     * whichever is first (James, 2026-10-06, DESIGN_PRINCIPLES §3, what a
     * device owes its distro). One owed no more by now (proved by another
     * upload, replaced by a later action, or dropped with its distro) says
     * that instead, as _distroOwedOutcome does.
     */
    _distroOwedNeverLeft(entry, error) {
        if (!this._stillOwed(entry)) {
            console.log(`[distro] ${entry.label} never left the device (${error.message}), and it is owed no more (proved by another upload, replaced by a later action, or dropped with its distro): nothing goes again`);
            return;
        }
        console.log(`[distro] ⏳ ${entry.label} never left the device (${error.message}): nothing was sent, so it is no failure — it goes when the exchange is back, or when rfed.link next comes up, whichever is first (DESIGN_PRINCIPLES §3, the distro exception)`);
    },

    /**
     * The `/distro/sync` data of the owed `entry` (RFed.md §5.5): the mark,
     * the message for the distro as LXMF would upload it (its sealed bytes,
     * _distroSealed), and LXMF's propagation stamp over both, at what the
     * RFed node's lxmf.propagation announce asks less its flexibility
     * (lib/rfed.js distroSyncMessage, propagationAsks; the stamp is
     * LXMF's, _computePropagationStamp). Rejects when LXMF's terms at the
     * node are not heard yet (then the network is asked for that announce),
     * or the stamp could not be made: the entry stays owed (_uploadOwed).
     */
    async _buildDistroSync(entry, distroKey) {
        const stored = sGet("rfedLxmfTerms");
        const terms = this._rfedLxmfTerms
            ?? (stored?.node === this._rfedNodeInUse() && Number.isInteger(stored.cost) && Number.isInteger(stored.flexibility) ? stored : null);
        if (!terms) {
            this._askRfedPropagationAnnounce("Distro Sync");
            throw new Error("LXMF's terms at the RFed node are not heard yet (its lxmf.propagation announce): the network is asked for it");
        }
        const sealed = await this._distroSealed(entry, distroKey);
        const cost = Rfed.propagationAsks(terms);
        const data = await Rfed.distroSyncMessage(sealed, cost, (material, target) => this._computePropagationStamp(material, target));
        console.log(`[retichat] 🔨 Distro Sync stamp at ${cost} made over the mark and the message (${data.length} B)`);
        return data;
    },

    /**
     * The message the owed `entry` carries for its distro, as LXMF would
     * upload it: the distro's address, then the part encrypted to the
     * distro. Sealed when it was owed (_sealForDistroSync), so every send of
     * it carries the same bytes; an entry owed before entries were sealed,
     * or one whose sealed bytes are broken (which is said), is encrypted to
     * the distro's key `distroKey` now. Gives the kept bytes, or, when they
     * are encrypted now (lib/reticulum is asynchronous), a promise of them;
     * its caller awaits either (_buildDistroSync).
     */
    _distroSealed(entry, distroKey) {
        if (typeof entry.sealed === "string" && entry.sealed !== "") {
            const sealed = Buffer.from(entry.sealed, "base64");
            if (sealed.length > 16 && sealed.toString("base64") === entry.sealed) return sealed;
            console.error(`[distro] ✗ The sealed message kept with ${entry.label} is broken: it is encrypted to the distro again from the message`);
            Harness.error("distro-sync-proof", new Error(`the sealed message kept with ${entry.label} is broken`));
        }
        const packed = Buffer.from(entry.packed, "base64");
        return Identity.fromPublicKey(Uint8Array.from(Buffer.from(distroKey, "hex")))
            .then((distro) => distro.encrypt(packed.subarray(16)))
            .then((encrypted) => Buffer.concat([packed.subarray(0, 16), Buffer.from(encrypted)]));
    },

    /** Ask the network for the RFed node's lxmf.propagation announce, whose
     *  terms a Distro Sync stamp is made at (RFed.md §5.5): they are not
     *  heard yet, or the node refused a stamp (`stamp_invalid`), whose cost
     *  may have changed. */
    _askRfedPropagationAnnounce(why) {
        if (!this._endpoint || !this._cfg?.rfedNodeHash) return;
        const hash = Rfed.propagationAddress(this._rfedNodeInUse());
        try {
            this._requestPath(hash);
            console.log(`[retichat] Path request sent for the RFed node's lxmf.propagation ${hash.slice(0,12)}... (${why})`);
        } catch (e) {
            console.warn(`[retichat] Path request for the RFed node's lxmf.propagation failed: ${e.message}`);
        }
    },

    /**
     * Send `syncData`, the Distro Sync message of the owed `entry`
     * (_uploadOwed, _buildDistroSync), on rfed.link `link` as
     * `/distro/sync` (RFed.md §5.5), never started here. Returns null when
     * `link` is no longer the link that is up: nothing left. Otherwise the
     * upload (lib/distro_upload.js, `how` "packet" when the request goes as
     * one packet, "resource" when it goes as a request Resource), whose
     * `outcome` resolves once the node answers `[true]`, its proof, and
     * rejects when it never will: the node refused it (said with its
     * reason, and acted on, _onDistroSyncRefused), the request failed by
     * its own events, the exchange lost its packet (_onPacketsLost), or the
     * link closed or the connection stopped first (DistroUploads.cut). It
     * also rejects, as no failure, when nothing of it left the device: the
     * exchange put its packet into no request (_onPacketsLost,
     * DistroUploads.neverLeft). The answer has a §1 watch from the moment
     * the node holds the request (lib/distro_upload.js left()), so a
     * request Resource's transfer is never counted.
     *
     * Its one caller is _uploadOwed, which reads the failure record when a
     * coming-up asks it to: distro_sent_sync.test.mjs fails if anything
     * else names it (verifier of b6c7f7f, R17: a bound alias of it,
     * uploading every owed entry on the window's "online", passed every
     * test).
     */
    _uploadForDistro(link, syncData, entry) {
        if (this._rfedCarrier() !== link) return null;
        const label = entry.label;
        const data = Rfed.distroSync(syncData);
        // One packet or a request Resource: the link decides, on the whole
        // request (RETICULUM_BEHAVIOUR.md §9.1).
        const upload = this._distroUploads.track(label, link, "packet");
        // Its §1 watch is lib/distro_upload.js's, which starts when the node
        // holds it: the packet handed on, or the request Resource proved
        // ("delivered"). The link keeps none of its own for it.
        // Kept waiting when the exchange reports its packet lost: the node's
        // [true], should it still come, proves it after all (_onPacketsLost).
        const request = this._requestKeptWhenLost(link, Rfed.PATH.DISTRO_SYNC, msgpack.raw(data), { watch: false }, ({ unsent, reason }) => {
            if (unsent) this._distroUploads.neverLeft(upload, `its packet never left: ${reason}`);
            else this._distroUploads.lost(upload, `its packet was lost (${reason})`);
        });
        request.once("delivered", () => {
            upload.how = request.sentAs ?? upload.how;
            this._distroUploads.left(upload);
        });
        console.log(`[distro] 📤 ${label}: sent as Distro Sync (/distro/sync, ${data.length} B); the node's [true] proves it`);
        request.response.then(({ data: answer }) => {
            this._heardOn(link);
            const read = Rfed.readAccepted(answer);
            if (read.ok) {
                this._distroUploads.proved(upload);
                return;
            }
            // Decided first: a refusal that closes the link would otherwise
            // cut this upload as "closed before the node answered it".
            this._distroUploads.lost(upload, `the node did not take it (${Rfed.describe(read)})`);
            this._onDistroSyncRefused(entry, read);
        }, async (error) => {
            // Never left the device (the interface refused it): no failure;
            // it goes when the exchange is back (_sendDistroNeverLeft) or at
            // the next coming-up. Failed on the way (no answer, the link
            // closed): a loss, and it waits for the next coming-up. The node
            // knows a second send by its id (RFed.md §5.5). A request sent as
            // a Resource fails "failed" whatever stopped it: its Resource's
            // own failure says which (`request.upload`, as for one whose first
            // advertisement the interface refused).
            let cause = error?.code;
            if (cause === "failed" && request.upload?.done) cause = await request.upload.done.then(() => cause, (e) => e?.code ?? cause);
            if (cause === "no-interface" || (cause === "lost" && error.unsent)) {
                this._distroUploads.neverLeft(upload, `its request never left: ${error.message}`);
            } else {
                this._distroUploads.lost(upload, `its request failed (${error?.message ?? error})`);
            }
        });
        return upload;
    },

    /**
     * What a Distro Sync the node did not take (`read`, lib/rfed.js) asks
     * of this device, besides waiting for rfed.link's next coming-up like
     * any message not proved (RFed.md §5.5): `stamp_invalid`, the network
     * is asked for the node's lxmf.propagation announce (LXMF's cost there
     * may have changed); `not_registered` under the distro held here, the
     * registration goes again (_registerDistro); `no_identity` or
     * `no_hello`, the link is closed, so the next one identifies and says
     * hello (_rfedRefusalClosesLink). Any other reason is said.
     */
    _onDistroSyncRefused(entry, read) {
        if (Rfed.isRefused(read, Rfed.REASON.STAMP_INVALID)) {
            this._askRfedPropagationAnnounce("Distro Sync refused stamp_invalid");
        } else if (Rfed.isRefused(read, Rfed.REASON.NOT_REGISTERED)) {
            if (DistroManager.has && DistroManager.lxmfDeliveryHash === entry.distro) {
                console.warn(`[distro] The node does not hold this device's registration under the distro: registering again`);
                this._registerDistro();
            } else {
                console.warn(`[distro] ${entry.label} is owed to ${entry.distro.slice(0,8)}, a distro this device is not registered under at the node (not_registered): it stays owed`);
            }
        } else {
            this._rfedRefusalClosesLink(read, `Distro Sync of ${entry.label}`);
        }
    },

    /**
     * RFed SPEC §17.12, "Who sends it": the user's own join of a channel not
     * in the list, or leave of one that is (joinChannel, leaveChannel; never
     * a change made by applying a sibling's message, the start's
     * re-subscription or a stamp refresh). The action is recorded for rule 5
     * whether or not this device holds a distro, stamped after any record
     * it holds (ChannelMembership.stampLocal); with a distro it is owed to D
     * as one membership message, kept until the node's `[true]` proves it
     * (_oweDistro). The list here changed when the user acted, whatever
     * becomes of the message.
     */
    _syncChannelMembership(op, ch) {
        const atMs = ChannelMembershipStore.stampLocal(ch.channelHash, op, Date.now());
        if (!DistroManager.has) return;
        try {
            this._sendDistroChannelSync(op, ch, atMs);
        } catch (error) {
            console.warn(`[distro] ⚠️ The ${op} of #${ch.channelName} was not sent to the distro (§17.12):`, error.message);
            Harness.error("distro-channel-sync", error);
        }
    },

    /**
     * The RFed SPEC §17.12 membership message C for the user's `op` ("join"
     * or "leave") of the channel `ch` at `atMs`: destination D, source D,
     * signed with D's key, no title, no content, and the fields of
     * lib/channel_sync.js channelSyncFields (an empty 0x0C, 0xFB
     * "rfed.distro.channel", 0xFC [op, name, at_ms] as a native array, 0xFD
     * this device's own lxmf.delivery address), with no 0xD1: a message to
     * one's own devices carries no name (DISPLAY_NAMES.md §4.1). Owed to the
     * distro as the §17.11 sent-copy is (_oweDistro): as Distro Sync at once
     * when rfed.link is up, otherwise when it next comes up, and kept until
     * the node's `[true]` proves it. It is owed under the channel's id, so it
     * replaces a C for the same channel still owed: only the newest action
     * goes. The node hands it to D's other devices (RFed.md §5.5), and
     * _handleDistroBlob drops an echo of it by 0xFD.
     */
    _sendDistroChannelSync(op, ch, atMs) {
        const distroHash = DistroManager.lxmfDeliveryHash;
        if (!DistroManager.has || !distroHash) return;
        const deviceHash = this.ownHash ?? ownLxmfDestinationHash();
        if (!deviceHash) throw new Error("own lxmf.delivery address unavailable for 0xFD");

        const fields = channelSyncFields(op, ch.channelName, atMs, deviceHash);
        this._oweDistroMessage({
            fields,
            label: `the ${op} of #${ch.channelName} (§17.12)`,
            entry: () => ({ id: channelSyncEntryId(ch.channelHash), kind: "channel", op, name: ch.channelName, at: atMs }),
        }).catch((error) => {
            console.warn(`[distro] ⚠️ The ${op} of #${ch.channelName} was not sent to the distro (§17.12):`, error.message);
            Harness.error("distro-channel-sync", error);
        });
    },

    /**
     * GROUPS-DISTRO-DESIGN.md §10.6: the user's `op` ("create", "accept",
     * "leave" or "post") in group `groupId` is owed to D's other devices as
     * one group sync G (_sendDistroGroupSync), in a D-group only: its own
     * address the D this device holds now. Nothing for a group whose own
     * address is the device, on a device without D, or in a D-group whose D
     * this device no longer holds (§8.7: such an action is refused before
     * this). A leave goes on this device's own `left` list for D first
     * (§10.2), so it travels on every later G too. A G that cannot be built
     * is a failure said and recorded (a "distro-group-sync" Harness error),
     * never thrown at the user's action: the action stands. `extra` is a
     * post's { text, atMs }. Returns whether a G was owed.
     */
    _syncGroupAction(op, groupId, extra = null) {
        const group = GroupStore.get(groupId);
        const d = DistroManager.has ? DistroManager.lxmfDeliveryHash : null;
        if (!group || !group.ownMember || !d || group.ownMember !== d) return false;
        if (op === "leave") DistroLeftStore.record(d, groupId);
        try {
            this._sendDistroGroupSync(op, group, extra);
            return true;
        } catch (error) {
            console.warn(`[distro] ⚠️ The ${op} sync of group ${groupId.slice(0,8)} was not owed to the distro (§17.14): ${error.message}`);
            Harness.error("distro-group-sync", error);
            return false;
        }
    },

    /**
     * The RFed SPEC §17.14 group sync G for the user's `op` in the D-group
     * `group`: destination D, source D, signed with D's key, no title, no
     * content, and the fields of lib/group_sync.js groupSyncFields (an empty
     * 0x0C, 0xFB "rfed.distro.group", 0xFC [op, group_id, at_ms, ..., left]
     * as a native array, 0xFD this device's own lxmf.delivery address), with
     * no 0xD1. Owed to the distro as the §17.11 sent-copy is (_oweDistro),
     * sealed for the §17.13 proof in the same write; each G is owed on its
     * own, under its LXMF hash (§10.5), and is kept when this device gives D
     * up. RFed fans it out to every device of D, this one included, and the
     * echo is dropped by its 0xFD.
     *   create, accept: the group's name, its members csv as the invites
     *     carried it (GroupStore `membersCsv`), the keys of the listed
     *     members this device holds; accept: the invite's source, the
     *     recorded creator;
     *   post: `extra.text`, at `extra.atMs` (the post's stored time), and
     *     its post id `extra.postId` after left (REACTIONS-DESIGN.md §5.3);
     *   react: the reaction `extra.content` ("" takes it back) to the post
     *     with id `extra.postId`, at `extra.atMs` (when it was applied).
     */
    _sendDistroGroupSync(op, group, extra = null) {
        const distroHash = DistroManager.lxmfDeliveryHash;
        if (!DistroManager.has || !distroHash) return;
        const deviceHash = this.ownHash ?? ownLxmfDestinationHash();
        if (!deviceHash) throw new Error("own lxmf.delivery address unavailable for 0xFD");
        const timed = op === "post" || op === "react";
        const sync = { op, group_id: group.groupId, at_ms: timed ? extra?.atMs : Date.now(), left: DistroLeftStore.of(distroHash) };
        if (op === "create" || op === "accept") {
            const members = group.membersCsv ?? [...group.members.keys()].join(",");
            sync.name = group.groupName ?? "";
            sync.members = members;
            sync.keys = this._groupSyncKeys(inviteMembers(members), distroHash, deviceHash);
            if (op === "accept") sync.creator = group.creator;
        } else if (op === "post") {
            sync.text = extra?.text ?? "";
            if (extra?.postId) sync.post_id = extra.postId;
        } else if (op === "react") {
            sync.content = extra?.content ?? "";
            sync.post_id = extra?.postId;
        }
        // Built (and checked, lib/group_sync.js) at once: a G its receivers
        // would refuse throws here, and is never owed.
        const fields = groupSyncFields(sync, distroHash, deviceHash);
        this._oweDistroMessage({
            fields,
            label: `the ${op} sync of group ${group.groupId.slice(0,8)} (§17.14)`,
            // Its id is its LXMF message hash (§10.5): dest | src | payload.
            entry: (message) => ({ id: groupSyncEntryId(message.hashHex), kind: "group", op, groupId: group.groupId }),
        }).catch((error) => {
            console.warn(`[distro] ⚠️ The ${op} sync of group ${group.groupId.slice(0,8)} was not owed to the distro (§17.14): ${error.message}`);
            Harness.error("distro-group-sync", error);
        });
    },

    /** The GROUP_MEMBER_KEYS entries a create or accept sync carries
     *  (§10.2): one per listed member whose key this device holds (D's own
     *  from the distro, the device's own, a member's from its row), any
     *  order, possibly none. */
    _groupSyncKeys(listed, distroHash, deviceHash) {
        const keys = [];
        for (const hash of [...listed].sort()) {
            const publicKey = hash === distroHash ? DistroManager.pubKey
                : hash === deviceHash ? IdMgr.pubKey : ContactStore.get(hash)?.publicKey;
            if (publicKey && /^[0-9a-f]{128}$/i.test(publicKey)) keys.push(`${hash}:${Buffer.from(publicKey, "hex").toString("base64")}`);
        }
        return keys;
    },

    /**
     * A group sync G unwrapped from the distro (GROUPS-DISTRO-DESIGN.md §11,
     * SPEC §17.14): `read` is group_sync.js readGroupSync's; `facts`
     * { hash (its LXMF hash), fromDistro, signedByDistro() (rule 2's check),
     * signature (hex), blob (as received) }. Rule 0, the repeat, on
     * gsync:<hash>; rules 1-4 (lib/group_sync.js groupSyncDisposition); the
     * 0xFD of one that passes is a known sibling (§9.1); rule 5; the apply
     * table (_applyGroupSync); then its `left` (_applyGroupSyncLeft).
     * Applying sends nothing to anyone and owes no G. Returns true when it
     * is kept (applied, ignored by rule 5, this device's own echo: each
     * recorded as seen) or held (§6.5: not recorded, so its replay is judged
     * anew), false when it is dropped (with a log line, not recorded).
     */
    _handleDistroGroupSync(read, facts) {
        const key = `gsync:${facts.hash}`;
        if (DistroSeen.check(key)) {
            Harness.event("distro-dup", { group: (read.group_id ?? "?").slice(0, 8), sync: true });
            return true;
        }
        const device = this.ownHash ?? ownLxmfDestinationHash();
        const disposition = groupSyncDisposition(read, {
            fromDistro: facts.fromDistro,
            signedByDistro: facts.fromDistro && facts.signedByDistro(),
            ownDeviceHex: device,
        });
        const tag = `${read.op ?? "?"} sync of group ${(read.group_id ?? "?").slice(0,8)} from device ${read.by ? read.by.slice(0,12) : "?"}`;
        if (disposition.verdict === "drop") {
            // Rule 3 comes before rule 4: the device a G from D, signed by
            // D, names is a known sibling even when rule 4 refuses its form
            // (§9.1), as on the phones. Until the review of 96fffd9 only a G
            // that passed rule 4 taught it here.
            if (disposition.rule === 4) this._learnDistroSibling(DistroManager.lxmfDeliveryHash, disposition.by, "a group sync its form refused");
            console.warn(`[distro] ⚠️ The ${tag} dropped: ${disposition.reason} (§17.14 rule ${disposition.rule})`);
            Harness.event("distro-group-sync", { result: "dropped", rule: disposition.rule, reason: disposition.reason });
            DistroSeen.forget(key);
            return false;
        }
        // Rule 3: this device's own G, back from the fan-out: silently.
        if (disposition.verdict === "echo") return true;
        const { sync } = disposition;
        const d = DistroManager.lxmfDeliveryHash;
        this._learnDistroSibling(d, disposition.by, "a group sync");
        const group = GroupStore.get(sync.group_id);
        let verdict;
        if (group && group.ownMember !== d) {
            // Rule 5: held here as the device (§8.1): the user acts as the device there.
            console.log(`[distro] 👥 The ${tag} ignored: this device holds that group under its own device address, and acts as the device there (§17.14 rule 5)`);
            verdict = "kept";
        } else {
            verdict = this._applyGroupSync(sync, group, facts);
        }
        this._applyGroupSyncLeft(sync);
        Harness.event("distro-group-sync", { result: verdict, op: sync.op, group: sync.group_id.slice(0, 8) });
        if (verdict === "kept") return true;
        DistroSeen.forget(key);
        return verdict === "held";
    },

    /**
     * §11.2, the apply table, for `sync` (rules 0-5 passed) and the group
     * held here for its id (`group`, null when none). Returns "kept",
     * "held" (a post for a group not joined here, §6.5) or "dropped" (a post
     * for a group closed here, or one the held store refused; a reaction
     * for a group not joined here, or whose post is not here), each with a
     * log line. Asks nothing of the user and sends nothing.
     */
    _applyGroupSync(sync, group, facts) {
        const d = DistroManager.lxmfDeliveryHash;
        const id = sync.group_id;
        const tag = `The ${sync.op} sync of group ${id.slice(0,8)}`;
        const closed = GroupStore.isClosed(id);
        if (sync.op === "create" || sync.op === "accept") {
            if (closed) {
                console.log(`[distro] 👥 ${tag}: the group is closed here, for good; nothing changes (§11.2)`);
                return "kept";
            }
            if (group?.groupStatus === "active") {
                console.log(`[distro] 👥 ${tag}: the group is joined here already; nothing changes (§11.2)`);
                return "kept";
            }
            const listed = inviteMembers(sync.members);
            const creator = sync.op === "create" ? d : sync.creator;
            if (group) {
                // Pending here: an accept that describes this very invite
                // joins it as is; anything else replaces it (§11.2: the
                // user's own sync outranks anyone else's invite for its id).
                const same = sync.op === "accept" && group.creator === creator
                    && group.members.size === listed.length && listed.every(h => group.members.has(h));
                if (same) {
                    this._joinedFromSync(group, sync, `accepted on device ${sync.by?.slice(0,12) ?? "?"}`);
                    return "kept";
                }
                console.log(`[distro] 👥 ${tag}: the invite pending here, from ${group.creator ? group.creator.slice(0,12) : "?"}, is discarded without sending anything, and the group is held as the sync gives it (§11.2)`);
                GroupMsgStore.remove(id);
                GroupStore.remove(id);
            }
            const held = GroupStore.holdFromSync(id, sync.name || "Group", listed, creator, d, sync.members);
            this._joinedFromSync(held, sync, sync.op === "create" ? `created on device ${sync.by?.slice(0,12) ?? "?"}` : `accepted on device ${sync.by?.slice(0,12) ?? "?"}`);
            return "kept";
        }
        if (sync.op === "leave") {
            if (closed) {
                console.log(`[distro] 👥 ${tag}: the group is closed here already; nothing changes (§11.2)`);
                return "kept";
            }
            this._closeGroupFromSync(id, group, `left on device ${sync.by?.slice(0,12) ?? "?"}`);
            return "kept";
        }
        if (sync.op === "react") {
            // REACTIONS-DESIGN.md §5.3: the user's reaction from another
            // device of D, applied as §3 with the reactor the address the
            // user takes part in the group as, to the post with its id in
            // this group only. Never held: a reaction for a group not
            // joined here has no post to land on.
            if (closed || !group || group.groupStatus !== "active") {
                console.log(`[distro] 👥 ${tag} dropped: the group is not joined here (REACTIONS-DESIGN.md §5.3)`);
                return "dropped";
            }
            const reaction = new TextEncoder().encode(sync.content).length > REACTION_CONTENT_MAX
                ? { problem: `its content is over ${REACTION_CONTENT_MAX} bytes` }
                : { to: Buffer.from(sync.post_id, "hex"), content: sync.content };
            return this._takeReaction(reaction, { store: GroupMsgStore, convHash: id, reactor: group.ownMember ?? d,
                at: sync.at_ms, where: `the react sync of group ${id.slice(0,8)}`, byPostId: true }) ? "kept" : "dropped";
        }
        // post
        if (closed) {
            console.log(`[distro] 👥 ${tag} dropped: the group is closed here (§11.2)`);
            return "dropped";
        }
        if (!group || group.groupStatus !== "active") {
            // §6.5: held until the group is joined here.
            if (FilteredInvitesStore.has(id)) {
                console.log(`[distro] 👥 ${tag} dropped, not held: this device's privacy filter dropped the group's invite (§6.5)`);
                return "dropped";
            }
            const result = HeldGroupArrivalsStore.hold({ blob: facts.blob, groupId: id, src: d, hash: facts.hash,
                signature: facts.signature, validated: true, pending: !!group }, d);
            for (const e of result.evicted) {
                console.log(`[distro] 👥 Held blob of group ${e.groupId.slice(0,8)} from ${e.src.slice(0,12)} pushed out: the bound of ${e.bound}`);
            }
            if (!result.held) {
                console.log(`[distro] 👥 ${tag} dropped, not held: ${result.why}`);
                return "dropped";
            }
            console.log(`[distro] 👥 ${tag} held until the group is joined here (${group ? "pending here" : "not held here"}${result.stored === false ? "; held for this page only: storage refused it" : ""}; §6.5)`);
            return "held";
        }
        // The user's own post, from another device of D: outgoing, SENT
        // (never delivered: nothing here saw it delivered), at its own time,
        // under the sync's hash, and no notification (§17.11 rule 5).
        const stored = GroupMsgStore.add(id, { id: facts.hash, dir: "out", content: sync.text || DISTRO_ATTACHMENT_PLACEHOLDER,
            status: "sent", srcHash: d, lxmfHash: facts.hash, via: "distro", timestamp: sync.at_ms,
            ...(sync.post_id ? { postId: sync.post_id } : {}) });
        group.lastActivity = Date.now();
        GroupStore._save();
        console.log(`[distro] 📤 Synced the user's post in group ${id.slice(0,8)} from device ${sync.by?.slice(0,12) ?? "?"} (§17.14)`);
        this._onMsg.forEach(fn => fn(stored, id));
        return "kept";
    },

    /** §11.2: group `group` is joined here from a sync (held from it, or a
     *  pending invite the accept describes): joined as the user's own
     *  accept on this device makes it, without sending: the sync's keys
     *  bound and remembered (never a self address's), held accepts and
     *  leaves decided, D accepted, every other member passing the filter by
     *  association, the id out of the filtered-invite set, and what is
     *  held for it replayed (§6.5). `how` is for the log. */
    _joinedFromSync(group, sync, how) {
        const id = group.groupId;
        const listed = inviteMembers(sync.members);
        const mine = this._groupSelf(group);
        const keys = new Map();
        for (const entry of sync.keys ?? []) {
            const at = entry.indexOf(":");
            if (at < 0) continue;
            const hash = entry.slice(0, at).toLowerCase();
            const publicKey = entry.slice(at + 1);
            if (/^[0-9a-f]{32}$/.test(hash) && listed.includes(hash) && /^[A-Za-z0-9+/]{86}==$/.test(publicKey)) keys.set(hash, publicKey);
        }
        this._rememberGroupMemberKeys(keys, mine);
        this._decideHeldGroupChanges();
        if (group.groupStatus !== "active") GroupStore.accept(id);
        for (const hash of group.members.keys()) if (!mine.has(hash)) ContactStore.allow(hash);
        if (FilteredInvitesStore.remove(id)) console.log(`[distro] 👥 Group ${id.slice(0,8)} left the filtered-invite set: the user joined it on another device (§6.5)`);
        GroupMsgStore.addSystem(id, sync.op === "create" ? `Group "${group.groupName}" created` : `You joined "${group.groupName}"`);
        console.log(`[distro] 👥 Group ${id.slice(0,8)} joined here: ${how} (§11.2); nothing is sent`);
        this._onMsg.forEach(fn => fn(null, id));
        this._replayHeldGroupArrivals(id);
    },

    /** §11.2, "closed as the local decline or leave closes it", minus the
     *  send and the G: group `id` (held here as `group`, or null) is
     *  recorded closed and its conversation removed; what is held for it
     *  goes; the id goes on this device's own `left` list for D. */
    _closeGroupFromSync(id, group, why) {
        const d = DistroManager.lxmfDeliveryHash;
        GroupMsgStore.remove(id);
        GroupStore.close(id, group?.groupStatus === "pending" ? "rejected" : "left");
        this._forgetHeldGroupArrivals(id, why);
        if (d) DistroLeftStore.record(d, id);
        console.log(`[distro] 👥 Group ${id.slice(0,8)} ${group ? "closed and removed here" : "recorded closed here (not held)"}: ${why}; nothing is sent (§11.2)`);
        if (group) this._onMsg.forEach(fn => fn({ kind: "group-left", synced: true }, id));
    },

    /** §11.2: a sync's `left`, after its op: each id but its own, of a
     *  group held here as D or not held here, is closed as a leave sync
     *  closes it; one held here as the device is not touched. Each applied,
     *  or closed already, is on this device's own `left` list for D after. */
    _applyGroupSyncLeft(sync) {
        const d = DistroManager.lxmfDeliveryHash;
        const changed = [];
        for (const id of sync.left ?? []) {
            if (id === sync.group_id) continue;
            const group = GroupStore.get(id);
            if (group && group.ownMember !== d) continue;
            if (GroupStore.isClosed(id)) {
                if (!DistroLeftStore.of(d).includes(id)) DistroLeftStore.record(d, id);
                continue;
            }
            this._closeGroupFromSync(id, group, "left on another device of the user's (a sync's left list)");
            changed.push(id);
        }
        if (changed.length) console.log(`[distro] 👥 A ${sync.op} sync's left list closed ${changed.length} group(s) here: ${changed.map(id => id.slice(0,8)).join(", ")} (§11.2)`);
    },

    /** §9.1: `by`, the 0xFD of a D-signed sync this device accepted (a
     *  §17.11 copy, a §17.12 message, a §17.14 group sync), is a known
     *  sibling of D unless it is this device. `what` is for the log. */
    _learnDistroSibling(d, by, what) {
        if (!d || !by || by === (this.ownHash ?? ownLxmfDestinationHash())) return;
        if (KnownSiblingsStore.add(d, by)) console.log(`[distro] Learned a device of distro ${d.slice(0,8)}: ${by.slice(0,12)}, from ${what} (§9.1)`);
    },

    /** The distro this device holds changed (given up, replaced, or once
     *  at load): blobs held for a distro it no longer holds are forgotten
     *  (§6.5), with one log line giving the count, and the known siblings
     *  of a distro neither held nor any group's own address (§9.1). Owed
     *  group syncs are not touched: they stay owed (§10.5). */
    _onDistroChangedForGroups() {
        const d = DistroManager.has ? DistroManager.lxmfDeliveryHash : null;
        let forgot = 0;
        for (const row of HeldGroupArrivalsStore.list()) {
            if (d && Buffer.from(row.blob, "base64").subarray(0, 16).toString("hex") === d) continue;
            if (HeldGroupArrivalsStore.release(row)) forgot++;
        }
        if (forgot) console.log(`[distro] 👥 Forgot ${forgot} held group arrival(s): they reached a distro this device no longer holds (§6.5)`);
        const keep = [d, ...GroupStore.getAll().map(g => g.ownMember)].filter(Boolean);
        for (const gone of KnownSiblingsStore.keepOnly(keep)) {
            console.log(`[distro] The known devices of distro ${gone.slice(0,8)} are forgotten: this device no longer holds it, and no group here uses it (§9.1)`);
        }
    },

    /**
     * A membership message C unwrapped from the distro (§17.12 "Receiving"):
     * `marker` is channel_sync.js readChannelSync's; `facts` holds
     * `fromDistro` and `signedByDistro`, rules 1 and 2's facts. Rules 1-5
     * (lib/channel_sync.js channelSyncDisposition), then rule 6
     * (_applyDistroChannelSync). Returns true when C is held (applied, this
     * device's own echo, or stale: each recorded as seen), false when it is
     * dropped (rules 1, 2 and 4, each with a log line).
     */
    async _handleDistroChannelSync(marker, facts) {
        // The rules ask for the channel hash at once, and the Channel
        // identity is worked out asynchronously (rfed_channel.js): worked
        // out first, only for a message D signed (rules 1 and 2) that names
        // a channel, so nobody else's message makes this device work one out.
        const named = facts.fromDistro && facts.signedByDistro ? marker.sync?.name ?? null : null;
        const namedHash = named ? toHex(await channelHash(named)) : null;
        const disposition = channelSyncDisposition(marker, {
            fromDistro: facts.fromDistro, signedByDistro: facts.signedByDistro,
            ownDeviceHex: this.ownHash ?? ownLxmfDestinationHash(),
            channelHashOf: (name) => {
                if (name !== named) throw new Error(`the channel hash of #${name} was not worked out`);
                return namedHash;
            },
            recordOf: (channelHash) => ChannelMembershipStore.get(channelHash),
        });
        const { verdict } = disposition;
        const name = marker.sync?.name ?? "?";
        if (verdict === "drop") {
            console.warn(`[distro] ⚠️ Channel membership message for #${name} from device ${marker.byHex.slice(0,12) || "?"} dropped: ${disposition.reason} (§17.12 rule ${disposition.rule})`);
            Harness.event("distro-channel-sync", { result: "dropped", rule: disposition.rule, reason: disposition.reason });
            return false;
        }
        if (verdict === "echo") {
            console.log(`[distro] ↩︎ own channel ${marker.sync?.op ?? "membership"} echo for #${name} — dropped (§17.12 rule 3)`);
            Harness.event("distro-channel-sync", { result: "echo", op: marker.sync?.op ?? null, channel: name });
            return true;
        }
        // §9.1: a device of D that sent a message this device accepts.
        this._learnDistroSibling(DistroManager.lxmfDeliveryHash, marker.byHex, "a channel membership message");
        if (verdict === "stale") {
            const r = disposition.recorded;
            console.log(`[distro] ↩︎ channel ${disposition.op} of #${name} at ${disposition.atMs} is older than the ${r.op} at ${r.at} held here — dropped (§17.12 rule 5)`);
            Harness.event("distro-channel-sync", { result: "stale", op: disposition.op, channel: name, at: disposition.atMs });
            return true;
        }
        this._applyDistroChannelSync(disposition, marker.byHex);
        return true;
    },

    /**
     * §17.12 rule 6: apply a sibling's join or leave on this device, with
     * this device's own key and its own configured RFed node, as the user's
     * own join or leave here would, then record it. No membership message
     * is sent (nothing loops), and nothing asks the user anything: the
     * channel list simply changes.
     *   join of a channel not in the list: stored, then subscribed: at once
     *     when rfed.link is up with the node's hello accepted, else by the
     *     next hello's run, which finds it here and not at the node (RFed.md
     *     §3.2; never by a retry, DESIGN_PRINCIPLES §3, §5). Not opened:
     *     its posts wait at RFed until the user opens it, as for any stored
     *     channel;
     *   leave of a channel in the list: _leaveChannelHere;
     *   otherwise nothing but the record.
     */
    _applyDistroChannelSync(change, byHex) {
        const { op, name, atMs, channelHash } = change;
        const held = ChannelStore.getByHash(channelHash);
        let applied = "recorded";
        if (op === "join" && !held) {
            if (!this._cfg.rfedNodeHash) {
                // Not this device's to join without a node; the record still
                // orders a later message.
                console.warn(`[distro] ⚠️ Channel join of #${name} from device ${byHex.slice(0,12)}: no RFed node configured here — recorded, not joined`);
            } else {
                const ch = ChannelStore.join(name, this._cfg.rfedNodeHash, channelHash);
                applied = "joined";
                // Subscribed now when the link is up with the node's hello
                // accepted; otherwise the next hello's run finds it in the
                // list and not at the node, and subscribes it (RFed.md §3.2).
                // The run after a hello reckons its channels after the
                // distro's queue, so one joined while it runs is taken too.
                if (this._rfedCarrier()) {
                    this._ensureChannelSubscribed(ch).catch(
                        (e) => console.warn(`[distro] ⚠️ Subscribing to #${name}, joined on another device, failed:`, e.message),
                    );
                }
            }
        } else if (op === "leave" && held) {
            this._leaveChannelHere(held, true);
            applied = "left";
        }
        ChannelMembershipStore.record(channelHash, op, atMs);
        console.log(`[distro] 📡 Channel ${op} of #${name} at ${atMs} from device ${byHex.slice(0,12) || "?"}: ${applied} (§17.12)`);
        Harness.event("distro-channel-sync", { result: applied, op, channel: name, at: atMs });
    },

    /** Core packet send: packs, sends, tracks proof, calls back. */
    async _sendPacket(contactHash, publicKeyHex, content, messageId, onProof, onError, same = null) {
        // `same`: the message as it was first packed (a DM carried on,
        // _dispatchMessage): its signer, time and ticket, and the hash they
        // made.
        const ticket = same?.ticket ?? newNotificationTicket();
        // Sign and address as the distro when one is loaded, so the recipient's
        // reply reaches every device rather than just this one.
        const sender = same?.sender ?? this.sendingIdentity();
        // DISPLAY_NAMES.md §4.1: the 0xD1 decided once for this message and
        // kept on its record (_dispatchMessage). None on a record without a
        // decision.
        const record = MsgStore.get(contactHash).find(m => m.id === messageId);
        let message;
        try {
            // Its attachments at their original size (setAttachmentFields: a
            // photo as FIELD_IMAGE, the rest as FIELD_FILE_ATTACHMENTS), from
            // the bytes this tab holds now (the send put them there;
            // _dispatchQueued warms a queued one's).
            message = await this._packDM(contactHash, sender, {
                content, timestamp: same?.timestamp ?? Date.now() / 1000, ticket, name: record?.lxmfName, attachments: this._attachmentFieldNow(record),
            });
            if (same && message.hashHex !== same.hash) {
                console.warn(`[retichat] ⚠️ ${messageId.slice(0,8)} to ${contactHash.slice(0,8)}, carried on, packed as a different message (${message.hashHex.slice(0,12)}, was ${same.hash.slice(0,12)}): the Distro's sent copy names the earlier one`);
            }
        } catch (e) {
            MsgStore.update(contactHash, messageId, { sendError: e.message });
            if (onError) onError(messageId);
            throw e;
        }
        // LXMF's delivery limit, on the message as built (the composer
        // checked an estimate): no recipient takes more, on any path.
        if (record?.attachments?.length && message.packed.length > DELIVERY_LIMIT_BYTES) {
            const why = `This message is ${formatSize(message.packed.length)}; an LXMF message can be at most ${formatSize(DELIVERY_LIMIT_BYTES)}.`;
            MsgStore.update(contactHash, messageId, { sendError: why });
            if (onError) onError(messageId);
            throw new Error(why);
        }
        // Kept on the record, so the propagated copy (_propagateMessage) —
        // one parked across a reload too — is rebuilt as this same message
        // with this same hash, and a recipient that gets both keeps one.
        // Its LXMF hash too: a reaction to it names it by that hash
        // (REACTIONS-DESIGN.md §2), and so does the Distro Sync of a send.
        MsgStore.update(contactHash, messageId, { lxmfTimestamp: Number(message.timestamp), lxmfTicket: ticket, lxmfHash: message.hashHex });
        // Its delivery notification, if the recipient sends one, marks it
        // delivered (_onDeliveryNotification).
        this._pendingTickets.set(ticket, { contactHash, messageId, onProof });

        // How it goes (LXMF_BEHAVIOUR.md §6.4): up to 287 bytes of content
        // as one packet; over a link to the peer above that, as a link packet
        // up to 319 bytes of content, a Resource beyond.
        const method = message.representation === "opportunistic" ? "opportunistic" : "direct";
        if (method === "direct") {
            console.log(`[retichat] ✉️ Direct message of ${message.packed.length} B to ${contactHash.slice(0,8)} — ${message.representation === "resource" ? "a Resource" : "a link packet"} over a link`);
        }
        try {
            await this._rememberLxmfKey(fromHex(publicKeyHex));
        } catch (e) {
            if (onError) onError(messageId);
            throw e;
        }
        // Above the max stamp setting only with the user's yes (stampAllowed).
        const outgoing = this._lxmf.send(message, { method, ...(record?.stampAllowed ? { maxStampCost: record.stampAllowed } : {}) });
        // §11.1: from the moment it is handed to the network it may have
        // left, and a session that stops before its answer leaves it
        // unconfirmed rather than sending it again (_decideStoppedSends).
        outgoing.once("going", () => MsgStore.update(contactHash, messageId, { wentOut: true }));
        this._followStamp(outgoing, contactHash, messageId);
        this._showStamping?.(outgoing, contactHash, messageId);
        this._followTransfer(outgoing, contactHash, messageId, "direct");
        outgoing.once("delivered", (how) => {
            // A delivery notification is _onDeliveryNotification's; a proof
            // of the packet or the Resource is the direct attempt's.
            if (how !== "notification" && onProof) onProof(messageId);
        });
        outgoing.once("failed", (error) => {
            if (error?.code === "lost") {
                this._dmPacketLost(contactHash, messageId, error);
                return;
            }
            console.warn(`[retichat] ⚠️ Direct ${method} message to ${contactHash.slice(0,8)} failed:`, error?.message ?? error);
            if (onError) onError(messageId);
        });
        // LXMF_BEHAVIOUR.md §8.4: the message goes once its stamp is made,
        // and its waits (the propagated copy's, the 30 s ceiling) start
        // then, so _dispatchMessage goes on only from here. A stamp that was
        // cancelled has failed the message above (onError): it never went.
        await outgoing.ready;
        if (method === "opportunistic" && outgoing.message.representation !== "opportunistic") {
            console.log(`[retichat] ✉️ Its stamp takes the message to ${contactHash.slice(0,8)} past the opportunistic limit: it goes directly (${outgoing.message.packed.length} B)`);
        }
    },

    // =========================================================================
    //  GROUP PROTOCOL — handle incoming group messages + send group operations
    // =========================================================================

    /** Sends this device's Distro identity to `destHash`, one of the
     *  user's devices (App._sendDistroViaLxmf). Throws, saying why, when it
     *  cannot go.
     *
     *  Deliberately signed as this DEVICE, not as the distro: the recipient
     *  is being handed the distro key and can only judge the offer by which
     *  of their known contacts sent it. Signing as the distro would have the
     *  key vouch for itself. RFed SPEC §17.9: upstream's custom-field pair,
     *  never 0x0D (FIELD_EVENT). One packet, as before (LXMF encrypts the
     *  whole message). */
    async sendDistroIdentity(destHash) {
        const contact = ContactStore.get(destHash);
        if (!contact?.publicKey) throw new Error("Contact not found or public key not yet received. Add the contact first and wait for their announce.");
        if (!DistroManager.has) throw new Error("No distro identity to send");
        const privateKeyHex = DistroManager.exportHex();
        const fields = new Map([[Field.CUSTOM_TYPE, DISTRO_TRANSFER_TYPE], [Field.CUSTOM_DATA, privateKeyHex]]);
        await this._rememberLxmfKey(fromHex(contact.publicKey));
        const message = await packMessage({
            source: IdMgr.id,
            destinationHash: fromHex(destHash),
            sourceHash: fromHex(this.ownHash),
            timestamp: Date.now() / 1000,
            title: "Distro Identity",
            content: "Import this distro identity to receive messages on all your devices.",
            fields,
        });
        const outgoing = this._lxmf.send(message, { method: "opportunistic" });
        outgoing.once("failed", (e) => console.warn(`[distro] The identity sent to ${destHash.slice(0,12)} was not delivered: ${e?.message ?? e}`));
        console.log(`[distro] Sent identity to ${destHash.slice(0,12)}...`);
    },

    /** Handle incoming distro identity transfer (FIELD_CUSTOM_TYPE "rfed.distro.transfer"). */
    _handleDistroIdentityTransfer(lxmfMsg, srcHash, privateKeyHex) {
        console.log(`[distro] 📥 Received distro identity transfer from ${srcHash.slice(0,12)}...`);
        try {
            if (!privateKeyHex || privateKeyHex.length !== 128) {
                console.warn(`[distro] Private key has wrong length: ${privateKeyHex?.length ?? 0}`);
                return;
            }
            // Named through the resolver (DISPLAY_NAMES.md §5.3): the user's
            // own name for the sender when there is one, and a 0xD1 only as
            // accepted under §5.2 — never the raw field, which anyone can
            // set to a known contact's name (audit M14).
            const senderName = ContactStore.name(srcHash);

            // Show custom modal instead of confirm() (which gets suppressed in background tabs)
            this._showDistroImportPrompt(senderName, privateKeyHex);
        } catch(e) {
            console.error(`[distro] Failed to import identity:`, e);
            this._showDistroImportError(e.message);
        }
    },

    /** Show a custom modal prompting the user to import a distro identity. */
    _showDistroImportPrompt(senderName, privateKeyHex) {
        const overlay = h("div", { className: "modal-overlay", style: { zIndex: 10000 } });
        const sheet = h("div", { className: "modal-sheet" });

        sheet.appendChild(
            h("div", { className: "modal-header" },
                h("h2", {}, "📥 Import Distro Identity"),
            ),
        );

        const body = h("div", { className: "modal-body" });
        body.appendChild(
            h("div", { className: "settings-section" },
                h("p", { style: { fontSize: "15px", lineHeight: "1.5" } },
                    `${senderName} sent you a distro identity.`),
                h("p", { style: { fontSize: "14px", color: "var(--text-muted)", lineHeight: "1.5" } },
                    "Importing it will allow this device to receive all messages sent to that identity."),
            ),
        );

        const doImport = async () => {
            try {
                const hash = await DistroManager.importHex(privateKeyHex);
                console.log(`[distro] ✅ Imported identity: ${hash}`);
                RnsClient._registerDistro();
                document.body.removeChild(overlay);
                this._showDistroImportSuccess(hash);
                this._onMsg.forEach(fn => fn(null, null));
            } catch(e) {
                document.body.removeChild(overlay);
                this._showDistroImportError(e.message);
            }
        };

        const doDecline = () => {
            console.log(`[distro] User declined import`);
            document.body.removeChild(overlay);
        };

        body.appendChild(
            h("div", { className: "btn-row", style: { marginTop: "20px" } },
                h("button", { className: "btn btn-primary", onClick: doImport }, "Import"),
                h("button", { className: "btn btn-secondary", onClick: doDecline }, "Decline"),
            ),
        );

        sheet.appendChild(body);
        overlay.appendChild(sheet);
        document.body.appendChild(overlay);
    },

    _showDistroImportSuccess(hash) {
        const overlay = h("div", { className: "modal-overlay", style: { zIndex: 10000 },
            onClick: (e) => { if (e.target === overlay) document.body.removeChild(overlay); },
        });
        const sheet = h("div", { className: "modal-sheet" });
        sheet.appendChild(
            h("div", { className: "modal-header" },
                h("h2", {}, "✅ Distro Identity Imported"),
            ),
        );
        const body = h("div", { className: "modal-body" });
        body.appendChild(
            h("div", { className: "settings-section" },
                h("div", { className: "mono-value", style: { fontSize: "13px" } }, hash),
                h("p", { style: { fontSize: "14px", color: "var(--text-muted)", marginTop: "12px" } },
                    "You can now receive distro messages on this device."),
            ),
        );
        body.appendChild(
            h("div", { className: "btn-row", style: { marginTop: "20px" } },
                h("button", { className: "btn btn-primary",
                    onClick: () => document.body.removeChild(overlay) }, "OK"),
            ),
        );
        sheet.appendChild(body);
        overlay.appendChild(sheet);
        document.body.appendChild(overlay);
    },

    _showDistroImportError(msg) {
        const overlay = h("div", { className: "modal-overlay", style: { zIndex: 10000 },
            onClick: (e) => { if (e.target === overlay) document.body.removeChild(overlay); },
        });
        const sheet = h("div", { className: "modal-sheet" });
        sheet.appendChild(
            h("div", { className: "modal-header" },
                h("h2", {}, "❌ Import Failed"),
            ),
        );
        const body = h("div", { className: "modal-body" });
        body.appendChild(
            h("p", { style: { fontSize: "14px" } }, msg),
        );
        body.appendChild(
            h("div", { className: "btn-row", style: { marginTop: "20px" } },
                h("button", { className: "btn btn-primary",
                    onClick: () => document.body.removeChild(overlay) }, "OK"),
            ),
        );
        sheet.appendChild(body);
        overlay.appendChild(sheet);
        document.body.appendChild(overlay);
    },

    /** Handle an incoming group message (detected by its group id, key 1 of
     *  0xD1 or the old 0xA0: lib/retichat_message.js groupInfoOf), from
     *  lib/lxmf's client (the direct path, `arrival` null) or from the distro path
     *  (_handleDistroBlob: `arrival` { via: "distro", blob }, the fan-out
     *  blob as received, held as it came when its group is not joined here,
     *  GROUPS-DISTRO-DESIGN.md §6.5). Returns "kept" (processed), "dropped"
     *  (said) or "held"; the distro path records the message as seen only
     *  when it was kept (§6.2). */
    _handleGroupMessage(lxmfMsg, srcHash, content, groupInfo, arrival = null) {
        const { groupId, groupName, groupAction, groupSender, members, relaySeen, memberKeys } = groupInfo;
        const viaDistro = arrival?.via === "distro";
        console.log(`[retichat] 👥 Group message: groupId=${groupId.slice(0,8)} action=${groupAction || "message"} from=${srcHash.slice(0,12)}${viaDistro ? " via the distro" : ""}`);

        const group = GroupStore.get(groupId);
        // The group rule (shouldProcessGroupMessage: iOS groupMessagePolicy
        // under James's group model, 2026-10-01): an invite only from a
        // source the privacy filter allows (an allowlisted contact while it
        // is on, anyone while it is off; iOS handleGroupInvite,
        // ChatRepository.swift:2166-2171), and never for a group the user
        // declined or left; a plain message only for a group this client
        // holds; an accept or leave only from a member on the group's list
        // that has not left, about itself (the packet's own source, never
        // GROUP_SENDER); a relay request only from a member that accepted a
        // group the user has joined; any other action only from a current
        // member of a group the user has joined. The router has already
        // asked the same (PrivacyFilter.acceptsMessage); asked again here so
        // this handler holds the rule on its own. Until 2026-09-30 any row
        // but a name-only one could invite, channel posters and every
        // auto-added stranger included; until 2026-10-01 anyone could
        // accept, leave or ask for a relay in a group held here, and then
        // any source the filter passed could, in any member's name. Each
        // rule needs the source to be the one that signed the message
        // (shouldProcessGroupMessage's `signature`): a group action whose
        // signature fails is not its source's.
        const signature = lxmfMsg.signatureState ?? "invalid";
        const dropped = (why) => {
            console.log(`[retichat] 👥 Dropped ${groupAction || "message"} for group ${groupId.slice(0,8)} from ${srcHash.slice(0,12)}${viaDistro ? " via the distro" : ""}: ${why}`);
            return "dropped";
        };
        // GROUPS-DISTRO-DESIGN.md §6.3: three rules first, on both paths and
        // in every group. The user's addresses here are the group's self set
        // (§9.1); on the distro path the D this device holds and its known
        // siblings are the user's too, whatever the group.
        const mine = this._groupSelf(group);
        if (viaDistro) for (const hash of this._distroSelf()) mine.add(hash);
        // A forged group message is never shown, held or acted on. Until
        // 2026-10-10 a plain post whose signature failed was kept and shown
        // as the member it claimed to come from, and through D anyone can
        // reach every device of the user with one.
        if (signature === "invalid") return dropped("its signature does not verify: it is not its source's, and a forged group message is never kept");
        // A post naming the user as its sender is the user's own only from
        // the user's own address: one from anyone else is dropped, never
        // stored as the user's outgoing post.
        const named = groupSender ? String(groupSender).toLowerCase() : null;
        if (named && mine.has(named) && !mine.has(srcHash)) return dropped("it names the user as its sender, and its source is not the user's");
        // From the user's own address: an echo (sends never target a self
        // address), unless it is a known sibling acting as its own listed
        // entry (an older device of the user, §9.2).
        const fromSibling = mine.has(srcHash) && this._isKnownSibling(group, srcHash);
        if (mine.has(srcHash) && !fromSibling) return dropped("its source is the user's own address: an echo of the user's own message");
        // RFed SPEC §17.14: a device of D is never another member, and only
        // a validly signed message from it is the user's own. One whose
        // signature is not validated (its key not held and none carried:
        // SOURCE_UNKNOWN; an invalid one is dropped above) is dropped, on
        // both paths, in every group, whatever its action, as iOS
        // (GroupFirstRules .selfSourceUnproven) and Android drop it. Until
        // 2026-10-11 such a post was kept here as a member's incoming post,
        // and such an accept or leave counted as the user's own.
        if (fromSibling && signature !== "validated") {
            return dropped("its source is a device of the user's distro (a known sibling) and its signature is not validated: a device of the distro is never another member, and only a validly signed message from it is the user's own");
        }
        // §12.3: no device of D acts on a relay request reaching D.
        if (viaDistro && groupAction === "relay_req") return dropped("a relay request reaching the distro is acted on by no device of it, and no relay_done is sent");
        // §6.3, §9.3: an invite reaching D must list D.
        if (viaDistro && groupAction === "invite" && !(members || []).includes(this._distroSelf()[0])) {
            return dropped("an invite reaching the distro whose list does not name the distro is not for this user");
        }
        if (!PrivacyFilter.groupAccepts(groupInfo, srcHash, signature)) {
            if (viaDistro) {
                // §6.3: an invite to D the privacy filter drops: its group's
                // traffic is never held from now on (§6.5).
                if (groupAction === "invite" && !group && !GroupStore.isClosed(groupId)) {
                    FilteredInvitesStore.add(groupId);
                    return dropped("a source the privacy filter does not allow; its group's traffic is not held from now on");
                }
                // §6.5: never held from a self address (here only a known
                // sibling reaches this: every other is dropped above as an
                // echo). Until the review of 96fffd9 a sibling's message
                // for a group not joined here was held, on its quota.
                if (mine.has(srcHash)) return dropped("its source is the user's own address (a known sibling of the distro), and a message from a self address is never held for a group not joined here (§6.5)");
                // §6.5: held, not dropped, when the group not being joined
                // here is the sole reason.
                if (this._holdGroupArrival(lxmfMsg, groupInfo, srcHash, group, arrival)) return "held";
            }
            const why = !group && groupAction !== "invite" ? "a group not held here"
                : groupAction && signature === "invalid" ? "its signature does not verify: it is not the source's"
                : groupAction === "invite" ? (GroupStore.isClosed(groupId) ? "a group closed here (the user declined or left it, or deleted it from this device)" : "a source the privacy filter does not allow")
                : "a source that is not a member of the group (or left it), a member speaking for another, or a relay request from a member that has not accepted, or for a group the user has not joined, or not signed by a key held here";
            return dropped(why);
        }
        // GROUP_SENDER only from a source the group trusts, signed by it,
        // naming a member; anyone else's message is its own
        // (PrivacyFilter.groupMember). Until 2026-10-01 a stranger's post for
        // a held group was shown as written by whichever member it named, as
        // iOS still shows it.
        const actualSender = PrivacyFilter.groupMember(groupInfo, srcHash, signature);
        if (!this._groupSeenIds) this._groupSeenIds = new Set();
        const dedupKey = lxmfMsg.hash?.toString("hex") ||
            `${groupId}:${actualSender}:${lxmfMsg.timestamp}:${groupAction || "message"}`;
        if (this._groupSeenIds.has(dedupKey)) {
            console.log(`[retichat] 👥 Group dedup ${dedupKey.slice(0,32)}...`);
            return "kept";
        }
        this._groupSeenIds.add(dedupKey);
        if (this._groupSeenIds.size > 2000) {
            this._groupSeenIds = new Set([...this._groupSeenIds].slice(-1000));
        }
        // REACTIONS-DESIGN.md §4: a reaction is an envelope with no action
        // whose FIELD_REACTION names a post of this Group by its post id.
        // Attributed as a post is, under the same rules above: to
        // GROUP_SENDER when the group trusts the source (a relayed copy),
        // else to its source; a known sibling's is the user's own. Applied
        // to the post of this Group with that id, or dropped with one line;
        // never a bubble, a row or a notice, and the Group's order in the
        // chat list stays. A 0x40 that is no map is no reaction.
        const reaction = groupAction ? null : (lxmfMsg.reaction ?? null);
        if (reaction?.notAMap) {
            console.log(`[retichat] 👥 Message for group ${groupId.slice(0,8)} from ${srcHash.slice(0,12)}: ${reaction.problem}; read as a post, not a reaction`);
        } else if (reaction) {
            if (!group) return dropped("a reaction for a group not held here");
            const own = fromSibling && signature === "validated";
            const applied = this._takeReaction(reaction, { store: GroupMsgStore, convHash: groupId, reactor: own ? srcHash : actualSender,
                at: sentTimeMs(lxmfMsg.timestamp), where: `group ${groupId.slice(0,8)}`, byPostId: true });
            return applied ? "kept" : "dropped";
        }
        // An accept or leave carries its sender's own key (RFed-spec Group.md,
        // "Member statuses and keys"; messageRecord bound it, and _recordOf
        // checked the signature under it when no key was held). It is
        // remembered as an invite chunk's key is, before anything below looks
        // for the key: an accept or leave of this member's held for it is
        // decided by it, next.
        if ((groupAction === "accept" || groupAction === "leave") && lxmfMsg.senderKey) {
            this._rememberGroupMemberKeys(new Map([[srcHash, Buffer.from(lxmfMsg.senderKey).toString("base64")]]), this._groupSelf(group));
        }
        // A message its source signed (validated) shows that source's key is
        // here, however it came (a channel post's prelude, a contact added
        // with its key): an accept or leave of that source's held for the
        // key (_holdGroupStatusChange) is decided now, before this message,
        // so they count in the order they came.
        if (signature === "validated" && GroupStore.heldChanges().some(e => e.src === srcHash)) this._decideHeldGroupChanges();

        // DISPLAY_NAMES.md §5.2 for a sender this client holds no row for (a
        // member who joined after the invite, an accept from someone never
        // added): the router's handler could not store its 0xD1, so a hidden
        // row is kept for it now that the message is processed, and the name
        // taken by the same table. Group labels, the member list and system
        // notices then name it; the contact list does not show it.
        // On the distro path the router never saw the message, so the name
        // of a sender held already is taken here too (GROUPS-DISTRO-DESIGN.md
        // §6.4): the name row, never a DM, a contact or an allowlisting.
        if (!ContactStore.known(srcHash) && !mine.has(srcHash)) {
            ContactStore.keep(srcHash, null, true);
            ContactStore.acceptMessageName(srcHash, lxmfMsg.displayName,
                lxmfMsg.signatureState ?? "invalid", lxmfMsg.timestamp);
        } else if (viaDistro && !mine.has(srcHash)) {
            ContactStore.acceptMessageName(srcHash, lxmfMsg.displayName, signature, lxmfMsg.timestamp);
        }

        switch (groupAction) {
            case "invite": {
                // Each member key that checks out is kept: the user's accept
                // waits for every member's (_acceptGroupInvite). Nobody is
                // allowed by the invite itself. Under James's group trust
                // rule (2026-10-01) "If the invite is accepted, the other
                // group members are considered allowed": the user's accept
                // allows every member, the inviter included, and a decline,
                // or no answer, leaves nobody allowed. Until 2026-10-01 the
                // inviter and each listed co-member whose key checked out
                // were allowlisted as the invite arrived, as iOS
                // handleGroupInvite (ChatRepository.swift:2183-2191,
                // 2220-2221) and Android handleGroupMessage
                // (ChatRepository.kt:1545-1552, 1596-1599) still do.
                // The user is on the list only as it lists the user
                // (GROUPS-DISTRO-DESIGN.md §8.1, §9.3): as D when it names
                // the D held now, else as this device; an invite naming
                // neither is not for this user, and its keys are not kept.
                const listed = members || [];
                const ownMember = group ? (group.ownMember ?? null) : this._inviteOwnMember(listed);
                if (ownMember === undefined) return dropped("its list names neither this device nor the distro it holds, so it is not for this user");
                // No self address's key is kept as a contact (§9.2).
                this._rememberGroupMemberKeys(memberKeys, group ? this._groupSelf(group) : this._selfOf(listed, ownMember));
                // A key it brought may be one an accept or leave is held for
                // (_holdGroupStatusChange): each such one is decided now.
                this._decideHeldGroupChanges();
                // A group held here (pending, or created or accepted) keeps
                // the member list its first invite, or its creation, gave
                // it (James's group model, 2026-10-01: "There are no
                // membership changes for a group"): another invite brings
                // keys only (above). Until 2026-10-01 one for a pending
                // group merged its list in and marked its sender accepted.
                if (group) {
                    if (group.groupStatus !== "active") this._onMsg.forEach(fn => fn(lxmfMsg, groupId));
                    return "kept";
                }
                // Create pending group entry. The inviter is named when the
                // notice is shown, through the contact resolver: its 0xD1
                // was already taken under §5.2 above, and the raw field is
                // never shown as it arrived (audit M14).
                GroupStore.addPending(groupId, groupName || "Group", srcHash, listed, ownMember, groupInfo.membersCsv ?? null);
                GroupMsgStore.addSystem(groupId, `invited you to "${groupName || "Group"}"`, srcHash);
                this._onMsg.forEach(fn => fn(lxmfMsg, groupId));  // trigger UI refresh with groupId
                break;
            }
            case "accept":
            case "leave": {
                if (!group) return dropped("a group not held here");
                // The source's own accept or leave (the rule took it only
                // from a member on the list that has not left, naming nobody
                // else, and not forged). Verified, it counts. From a source
                // whose key is neither held nor carried it is unverifiable:
                // it counts until the switch, as the phones count it, and
                // from then on is held until the key is here, then checked
                // (_takeGroupStatusChange, _holdGroupStatusChange).
                const take = () => {
                    const counted = this._takeGroupStatusChange(lxmfMsg, groupId, srcHash, groupAction, lxmfMsg);
                    // The creator answers every accept that counted and carries
                    // its sender's own key with one status (RFed-spec Group.md):
                    // never one that carries none, so a client from before this
                    // change is not sent an action it does not know. Once per
                    // accept received, and never again.
                    // Never to a self address (a known sibling's accept, §9.2).
                    if (counted && groupAction === "accept" && lxmfMsg.senderKey && !fromSibling) {
                        this.sendGroupStatus(groupId, srcHash).catch(e => console.warn("Group status send failed:", e.message));
                    }
                };
                // An accept or leave of this member's held for its key is
                // decided first (the key is here now, by this message or
                // before it), so they count in the order they came: a held
                // accept, then this leave. The decision checks signatures, so
                // this one waits for it.
                if (GroupStore.heldChanges().some(e => e.src === srcHash && e.groupId === groupId)) {
                    this._decideHeldGroupChanges().then(take);
                } else {
                    take();
                }
                break;
            }
            case "status": {
                // The creator's answer to the user's accept (the rule took it
                // only from the group's creator, for a group the user has
                // joined, signed by it): each element is a member's own
                // accept or leave, checked on its own.
                if (!group) return dropped("a group not held here");
                this._takeGroupStatuses(group, groupInfo.statuses).catch((e) => console.warn(`[retichat] 👥 The status for group ${group.groupId.slice(0,8)} could not be taken: ${e.message}`));
                break;
            }
            case "relay_req": {
                if (!group) return dropped("a group not held here");
                // A relay request carries what is relayed: a post's id (key
                // 11) and a reaction's 0x40 go onto each relayed copy
                // (REACTIONS-DESIGN.md §4).
                const relayed = lxmfMsg.reaction ?? null;
                if (relayed?.problem) console.log(`[retichat] 👥 Relay request for group ${groupId.slice(0,8)} from ${srcHash.slice(0,12)}: its 0x40 is not carried on: ${relayed.problem}`);
                this._performGroupRelay(
                    group,
                    content,
                    actualSender,
                    relaySeen || [],
                    srcHash,
                    { postId: groupInfo.postId ?? null, reaction: relayed && !relayed.problem ? { to: relayed.to, content: relayed.content } : null },
                );
                break;
            }
            case "relay_done": {
                console.log(`[retichat] 👥 Relay completed by ${srcHash.slice(0,8)} for ${groupId.slice(0,8)}`);
                break;
            }
            default: {
                // Regular group chat message
                if (!group) return dropped("a group not held here");

                // The author (GROUP_SENDER from a source the group trusts,
                // else the LXMF source: PrivacyFilter.groupMember) is stored
                // as a hash and named at render (groupSenderLabel), so the
                // label follows names learned later.
                // A group message's attachments are kept like a DM's (iOS
                // sends a group's attachments to each member,
                // ChatRepository.swift:1381-1432); a captionless one keeps
                // content "" and shows its attachment. Only a message with
                // neither is "(empty)".
                const found = lxmfMsg.attachments ?? [];
                const unreadable = found.skipped || lxmfMsg.fieldsUnreadable;
                const displayContent = content || (found.length || unreadable ? "" : "(empty)");
                // GROUPS-DISTRO-DESIGN.md §9.2: a validated post from a known
                // sibling (an older device of the user, posting as its own
                // listed entry) is the user's own: stored as an outgoing
                // post, SENT (nothing here saw it delivered), with no
                // notification, as a §17.11 copy is.
                const own = fromSibling && signature === "validated";
                // Its post id (key 11), which reactions to it name (§4):
                // none on a post from a client older than reactions.
                const postId = groupInfo.postId ? { postId: groupInfo.postId } : {};
                const stored = GroupMsgStore.add(groupId, own
                    ? { dir: "out", content: displayContent, status: "sent", srcHash,
                        lxmfHash: lxmfMsg.hash ? Buffer.from(lxmfMsg.hash).toString("hex") : null, timestamp: sentTimeMs(lxmfMsg.timestamp), ...postId }
                    : { dir: "in", content: displayContent, status: "delivered", srcHash: actualSender,
                        lxmfHash: lxmfMsg.hash ? Buffer.from(lxmfMsg.hash).toString("hex") : null,
                        timestamp: sentTimeMs(lxmfMsg.timestamp), ...postId });
                if (own) console.log(`[retichat] 👥 Post in group ${groupId.slice(0,8)} from ${srcHash.slice(0,12)}, a device of the user's: stored as the user's own`);
                if (found.length || unreadable) this._keepAttachments(GroupMsgStore, groupId, stored, found, lxmfMsg.fieldsUnreadable);
                // Update group last activity
                group.lastActivity = Date.now();
                GroupStore._save();
                this._onMsg.forEach(fn => fn(own ? stored : lxmfMsg, groupId));
                break;
            }
        }
        return "kept";
    },

    /** Member `src`'s own accept or leave (`action`) of group `groupId`,
     *  whose signature shows `src` sent it. In a group the user has
     *  accepted, the member's accept also passes the privacy filter (iOS
     *  handleGroupAccept, ChatRepository.swift:2260-2264, Android
     *  ChatRepository.kt:1643-1646), as _acceptGroupInvite made every
     *  member; in one still pending nobody is allowed by membership (the
     *  user's accept allows every member then, and a decline no one). A
     *  leave is for good: the member's later accept is dropped
     *  (shouldProcessGroupMessage), and updateMember never moves a member
     *  back from left. A member's decline arrives as its leave (the same
     *  message, from the web since 2026-10-02) while it is still
     *  "invited", and is counted, said ("left the group") and shown as
     *  any leave is. A member already accepted, or one not on the list,
     *  changes nothing and gets no notice. Until 2026-10-01 an accept naming
     *  another hash (GROUP_SENDER) from an allowed source made that hash a
     *  member, allowlisted. The open chat is told with `event`: the message
     *  itself when it is counted as it arrives, as before, or a "group-status"
     *  event when a held one or an element of a `status` is. Returns whether
     *  anything changed.
     *
     *  Every accept or leave that counts comes through here (arriving, held
     *  and decided later, or an element of a `status`), so this is where the
     *  creator keeps its copy (James, 2026-10-06): `packed`, the message
     *  exactly as received (lib/group_status.js packedMessage), is kept as
     *  the member's newest (GroupStore.keepStatus) when this device created
     *  the group, before the member's status moves, so a repeated accept,
     *  which changes nothing, is the newest too. */
    _applyGroupStatusChange(groupId, src, action, event = null, packed = null) {
        const group = GroupStore.get(groupId);
        if (!group) return false;
        // The creator test is "the creator is self" (GROUPS-DISTRO-DESIGN.md
        // §9.2, §12.2): every device of a creator D keeps its own copies.
        const mine = this._groupSelf(group);
        if (packed && mine.has(group.creator)) {
            const refused = GroupStore.keepStatus(groupId, src, action, packed);
            if (refused) console.log(`[retichat] 👥 No copy kept of the ${action} of ${src.slice(0,12)} for group ${groupId.slice(0,8)}: ${refused}`);
        }
        if (!GroupStore.updateMember(groupId, src, action === "leave" ? "left" : "accepted")) return false;
        if (action === "accept" && group.groupStatus === "active" && !mine.has(src)) ContactStore.allow(src);
        // §9.2: a known sibling acting as its own listed entry (§14) is
        // the user's other device: "Your other device joined the group" /
        // "... left the group", the same text on every client (2026-10-11).
        // "You left the group" read as if the user had left, and until the
        // review of 96fffd9 it read "<its own name> joined the group". Any
        // other self address is "You"; anyone else is named when shown.
        if (mine.has(src) && this._isKnownSibling(group, src)) {
            GroupMsgStore.addSystem(groupId, action === "leave" ? "Your other device left the group" : "Your other device joined the group");
        } else if (mine.has(src)) GroupMsgStore.addSystem(groupId, action === "leave" ? "You left the group" : "You joined the group");
        else GroupMsgStore.addSystem(groupId, action === "leave" ? "left the group" : "joined the group", src);
        this._onMsg.forEach(fn => fn(event ?? { kind: "group-status", groupId }, groupId));
        return true;
    },

    /** An accept or leave of member `src` that passed the group rule (a
     *  listed member that has not left, about itself, not forged), decided by
     *  its signature (lib/group_status.js statusChangeVerdict): verified, it
     *  counts; unverifiable (no key held, none carried that binds), it counts
     *  until the switch (GROUP_ENTRIES_IN_RETICHAT_FIELD, around 2026-10-26),
     *  as the phones count it, and from the switch is held until its sender's
     *  key is here (_holdGroupStatusChange). James, 2026-10-06. The one place
     *  that decides it, for the message arriving directly and for each
     *  element of a `status` (_takeGroupStatusElement), so the two cannot
     *  differ. `event` is what the open chat is told on a count
     *  (_applyGroupStatusChange). Returns whether it counted. */
    _takeGroupStatusChange(lxmfMsg, groupId, src, action, event = null) {
        const verdict = statusChangeVerdict(lxmfMsg.signatureState ?? "invalid", GROUP_ENTRIES_IN_RETICHAT_FIELD);
        if (verdict === "hold") {
            this._holdGroupStatusChange(lxmfMsg, groupId, src, action);
            return false;
        }
        if (verdict === "ignore") return false;
        this._applyGroupStatusChange(groupId, src, action, event, packedMessage(lxmfMsg));
        return true;
    },

    /** A `status` the group rule took (PrivacyFilter.groupAccepts: only from
     *  the group's creator, for a group the user has joined, signed by it):
     *  the creator's answer to the user's accept, `statuses` its
     *  GROUP_STATUSES, the members' own accepts and leaves as the creator
     *  received them (RFed-spec Group.md, "Receiving a status"). Each element
     *  is checked on its own, as if it had arrived directly
     *  (_takeGroupStatusElement), and one that fails is skipped, so the
     *  creator can only pass on what the members signed. An element that
     *  passes counts under the rules of the message arriving directly, so
     *  order does not matter and a leave stays final. An honest creator sends
     *  at most one element for each member but the two it leaves out (itself
     *  and the recipient), so no more than the member list's length are read:
     *  each costs a signature check. Returns {counted, held, skipped}. */
    async _takeGroupStatuses(group, statuses) {
        const groupId = group.groupId;
        const mine = this._groupSelf(group);
        const elements = Array.isArray(statuses) ? statuses : [];
        const read = elements.slice(0, group.members.size);
        const tally = { counted: 0, held: 0, skipped: elements.length - read.length };
        for (const [index, element] of read.entries()) {
            const result = await this._takeGroupStatusElement(groupId, element, mine);
            if (result === "counted") tally.counted++;
            else if (result === "held") tally.held++;
            else {
                tally.skipped++;
                console.log(`[retichat] 👥 Skipped element ${index} of the status for group ${groupId.slice(0,8)}: ${result}`);
            }
        }
        console.log(`[retichat] 👥 Status for group ${groupId.slice(0,8)}: ${elements.length} element(s), ${tally.counted} counted, ${tally.held} held, ${tally.skipped} skipped`);
        Harness.event("group-status-received", { group: groupId.slice(0, 8), elements: elements.length, ...tally });
        return tally;
    },

    /** One element of a `status`, checked as if it had arrived directly: it
     *  must be a packed LXMF message (destination, source, signature,
     *  payload) that unpacks, about this group (`groupId`), an accept or a
     *  leave, from a source that is a member listed for the group and has
     *  not left, naming nobody else, and not about the user (`mine`, the
     *  group's self set, GROUPS-DISTRO-DESIGN.md §9.2). Its
     *  signature is checked as any message's is (_recordOfRead: under a
     *  key held here, or the one it carries once bound), and the group rule
     *  and the verdict are those of the message arriving directly
     *  (PrivacyFilter.groupAccepts, _takeGroupStatusChange). Its destination
     *  is the creator, not this device: it is the member's own statement to
     *  the creator, and is not asked. Returns "counted", "held" (unverifiable
     *  from the switch), or why it was skipped. */
    async _takeGroupStatusElement(groupId, element, mine) {
        if (!(element instanceof Uint8Array)) return "not a bin";
        if (element.length <= 96 || element.length > GroupStore.STATUS_PACKED_LIMIT) return `${element.length} bytes is not the size of an accept or leave`;
        // A payload Python refuses for its msgpack (a key repeated, a key it
        // cannot hash, nesting past depth 493: lib/lxmf/payload.js) is
        // refused whole, as Android and iOS skip it.
        let read;
        try {
            read = await readMessage(Uint8Array.from(element));
        } catch (e) {
            if (e instanceof PayloadRefused) return "refused whole";
            console.log("failed to parse lxmf message from bytes", e);
            read = null;
        }
        if (!read) return "not an LXMF message";
        const message = await this._recordOfRead(read, "status");
        const info = message.groupInfo;
        if (!info) return "no group id";
        if (info.groupId !== groupId) return "about another group";
        const action = info.groupAction;
        if (action !== "accept" && action !== "leave") return `the action is ${action || "none"}, not an accept or a leave`;
        const src = message.sourceHash.toString("hex");
        if (mine.has(src)) return "about the user";
        const signature = message.signatureState ?? "invalid";
        if (!PrivacyFilter.groupAccepts(info, src, signature)) {
            return signature === "invalid" ? "its signature does not verify: it is not its source's"
                : "its source is not a member listed for the group that has not left, or it names another";
        }
        // The key it carries is remembered as the one an accept arriving
        // directly brings (_handleGroupMessage).
        if (message.senderKey) this._rememberGroupMemberKeys(new Map([[src, Buffer.from(message.senderKey).toString("base64")]]), mine);
        return this._takeGroupStatusChange(message, groupId, src, action) ? "counted" : "held";
    },

    /** An accept or leave from member `src` whose signature could not be
     *  checked: no key for `src` is here yet (lib/lxmf's "source unknown").
     *  The LXMF source field alone is anyone's to write, so it does not
     *  count yet: it is held (GroupStore.hold, persisted and bounded) with
     *  what its signature covers, and decided once the key is here
     *  (_decideHeldGroupChanges): when an invite message brings it, when
     *  the user accepts the group (which waits for every member's key),
     *  when the member announces, or when a message of the member's that
     *  verifies arrives. A pending group's members' keys come one per
     *  invite message, so a member's accept arriving before its key (both
     *  fetched in one batch from the propagation node) is the usual case,
     *  not an attack. Until 2026-10-01 (the review of 1fdfca8) the source
     *  field was believed as it came, signature or not. */
    _holdGroupStatusChange(lxmfMsg, groupId, src, action) {
        const hex = (b) => Buffer.from(b).toString("hex");
        const signed = lxmfMsg.destinationHash && lxmfMsg.signature && lxmfMsg.packedPayload;
        const refused = !signed ? "what its signature covers was not kept"
            : GroupStore.hold({ groupId, src, action,
                lxmfHash: lxmfMsg.hash ? hex(lxmfMsg.hash) : null,
                dest: hex(lxmfMsg.destinationHash),
                signature: hex(lxmfMsg.signature),
                payload: Buffer.from(lxmfMsg.message?.hashedPayload ?? lxmfMsg.packedPayload).toString("base64") });
        if (refused) {
            console.log(`[retichat] 👥 Dropped ${action} for group ${groupId.slice(0,8)} from ${src.slice(0,12)}: no key for it here to check its signature, and it cannot be held (${refused})`);
            Harness.event("group-change-dropped", { group: groupId.slice(0, 8), src: src.slice(0, 12), action, why: refused });
            return;
        }
        console.log(`[retichat] 👥 Holding ${action} for group ${groupId.slice(0,8)} from ${src.slice(0,12)} until its key is here to check its signature`);
        Harness.event("group-change-held", { group: groupId.slice(0, 8), src: src.slice(0, 12), action });
    },

    /** Decide every held accept or leave (_holdGroupStatusChange) whose
     *  source's key is now here: counted when its signature verifies
     *  (_applyGroupStatusChange), dropped when it does not (it was not that
     *  member's). One whose key is still missing stays held; one whose group
     *  is gone was released with it (GroupStore.remove). In the order they
     *  came. */
    _decideHeldGroupChanges() {
        this._heldDecisions = this._heldDecisions.then(() => this._decideHeldGroupChangesNow())
            .catch((e) => console.warn(`[retichat] 👥 Deciding the held group changes failed: ${e.message}`));
        return this._heldDecisions;
    },

    async _decideHeldGroupChangesNow() {
        for (const entry of GroupStore.heldChanges()) {
            const identity = await this._identityFor(entry.src);
            const check = await this._checkSigned(fromHex(entry.dest), fromHex(entry.src), fromHex(entry.signature), Uint8Array.from(Buffer.from(entry.payload, "base64")), identity);
            if (check === "unknown") continue;
            if (!GroupStore.heldChanges().includes(entry)) continue; // decided meanwhile
            GroupStore.release(entry);
            if (check !== "validated") {
                console.log(`[retichat] 👥 Dropped held ${entry.action} for group ${entry.groupId.slice(0,8)} from ${entry.src.slice(0,12)}: its signature does not verify with that member's key, so it is not the member's`);
                Harness.event("group-change-dropped", { group: entry.groupId.slice(0, 8), src: entry.src.slice(0, 12), action: entry.action, why: "invalid signature" });
                continue;
            }
            console.log(`[retichat] 👥 Held ${entry.action} for group ${entry.groupId.slice(0,8)} from ${entry.src.slice(0,12)} verifies: counted`);
            this._applyGroupStatusChange(entry.groupId, entry.src, entry.action, null, packedHeld(entry));
        }
    },

    /** Send a group chat message (fanout to all accepted members). Before
     *  initialization has finished it is stored "queued" (waitFor "init"),
     *  like a DM, and _dispatchQueued() fans it out when the signal fires. */
    async sendGroupMessage(groupId, content) {
        const group = GroupStore.get(groupId);
        if (!group) throw new Error("Group not found");
        // GROUPS-DISTRO-DESIGN.md §8.1, §8.7: a D-group's post is D's, and
        // with D given up or replaced nothing is stored, queued or sent.
        const signer = this._groupSigner(group);
        if (!signer) throw new Error(this.groupFormerDistroText(group) ?? "This device's identity is not loaded");

        // Add outgoing message to group store
        const queued = !this._initialized;
        // D3: outside the initialization hold, a send with the exchange down
        // fails now and is never sent (see sendMessage).
        const down = !queued && this._exchangeIsDown();
        // Its post id (REACTIONS-DESIGN.md §4): 16 random bytes, the name
        // every member's copy gives it, for a reaction to reach it.
        const postId = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
        const outMsg = GroupMsgStore.add(groupId, queued
            ? { dir: "out", content, status: "queued", waitFor: "init", srcHash: signer.hash, postId }
            : { dir: "out", content, status: down ? "failed" : "sending", srcHash: signer.hash, postId });
        group.lastActivity = Date.now();
        GroupStore._save();
        if (queued) {
            if (!GroupMsgStore.get(groupId).some(m => m.id === outMsg.id)) {
                throw new Error("Could not store the group message to send when connected (storage full?)");
            }
            console.log(`[retichat] ⏳ Group message for ${groupId.slice(0,8)} queued until initialization finishes`);
            return outMsg;
        }
        if (down) {
            console.warn(`[retichat] ✗ Group message for ${groupId.slice(0,8)} not sent: the exchange is down`);
            return outMsg;
        }
        return this._dispatchGroupMessage(groupId, outMsg);
    },

    /** Fan a stored outgoing group message out to every accepted member
     *  that is not the user (§9.2), signed by the group signer resolved now
     *  (§8.1): in a D-group as D. One whose signer is gone (D given up while
     *  it was queued) fails here, said, and nothing is sent. */
    async _dispatchGroupMessage(groupId, outMsg) {
        const group = GroupStore.get(groupId);
        if (!group) return outMsg;
        const signer = this._groupSigner(group);
        if (!signer) {
            console.warn(`[retichat] ✗ Group message for ${groupId.slice(0,8)} not sent: ${this.groupFormerDistroText(group) ?? "no identity to sign it"}`);
            GroupMsgStore.updateStatus(groupId, outMsg.id, "failed");
            this._onMsg.forEach(fn => fn(null, groupId));
            return outMsg;
        }
        // A send of this session's (§11.1: never decided as a stopped one's).
        this._liveSends.add(outMsg.id);
        const ownHash = signer.hash;
        // A post queued by an app.js older than reactions has no id: it
        // gets one now, before any copy goes (REACTIONS-DESIGN.md §4).
        const postId = outMsg.postId ?? Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");

        // LXMF_BEHAVIOUR.md §11.1: the members the post is for (`targets`,
        // decided at its first send) and what each one's envelope came to
        // (`sends`: its time and name, then "packed", "out" once handed to
        // the network, "confirmed" or "failed"; lib/unconfirmed.js) are kept
        // on the post. A session that stops leaves its "out" members
        // unconfirmed and its others to the next; a post sent again or
        // carried on goes only to the members it has not reached, each the
        // envelope it had (the same time, name and group name, so the same
        // hash).
        const mine = this._groupSelf(group);
        const fresh = !Array.isArray(outMsg.targets);
        const targets = fresh
            ? [...group.members.entries()].filter(([hash, status]) => !mine.has(hash) && status === "accepted").map(([hash]) => hash)
            : outMsg.targets;
        const sends = { ...(outMsg.sends ?? {}) };
        const toGo = targets.filter(member => !sends[member] || sends[member].state === "packed");
        const groupName = (fresh ? null : outMsg.groupName) ?? group.groupName;
        GroupMsgStore.update(groupId, outMsg.id, { status: "sending", waitFor: null, srcHash: ownHash, postId, targets, sends, groupName });
        if (outMsg.status !== "sending") this._onMsg.forEach(fn => fn(null, groupId));
        const setSend = (member, change) => {
            const record = GroupMsgStore.get(groupId).find(m => m.id === outMsg.id);
            if (record) GroupMsgStore.update(groupId, outMsg.id, { sends: { ...(record.sends ?? {}), [member]: { ...(record.sends?.[member] ?? {}), ...change } } });
        };
        // GROUPS-DISTRO-DESIGN.md §10.6: a post in a D-group is owed to D's
        // other devices as one post sync, once, when its fan-out has handed
        // its first member envelope on (_fanoutGroupEnvelope's
        // `onSubmitted`), as a §17.11 copy is owed once its message's
        // dispatch returned without throwing; with no accepted member,
        // nothing to submit: now. Never for a post no envelope of which was
        // built (every member's key missing): it never left, so the
        // siblings must not show it. Until the review of 96fffd9 it was
        // owed once the fan-out was called, which never throws, so a post
        // this device showed failed showed as sent on every sibling. Once
        // per post (`postSynced`), however many times it goes.
        const owePost = outMsg.postSynced ? null : () => {
            GroupMsgStore.update(groupId, outMsg.id, { postSynced: true });
            this._syncGroupAction("post", groupId, { text: outMsg.content, atMs: outMsg.timestamp, postId });
        };
        const fanout = this._fanoutGroupEnvelope(toGo, outMsg.content, {
            groupId,
            groupName,
            groupSender: ownHash,
            groupPostId: postId,
        }, signer, owePost, (member) => ({
            at: sends[member]?.at,
            name: sends[member]?.name,
            onPacked: ({ at, name }) => setSend(member, { at, name, state: "packed" }),
            onGoing: () => setSend(member, { state: "out" }),
        }));
        if (targets.length === 0 && owePost) owePost();
        const delivery = await fanout;
        for (const { target, ok } of delivery.outcomes) setSend(target, { state: ok ? "confirmed" : "failed" });

        const record = GroupMsgStore.get(groupId).find(m => m.id === outMsg.id);
        GroupMsgStore.updateStatus(groupId, outMsg.id, groupPostStatus(targets, record?.sends ?? {}));
        group.lastActivity = Date.now();
        GroupStore._save();
        this._onMsg.forEach(fn => fn(null, groupId));
        return outMsg;
    },

    /** A new group of the user's (the group form, App._renderGroupForm):
     *  created as D on a device that holds D (GROUPS-DISTRO-DESIGN.md §8.5:
     *  D the creator and the user's own entry), else as the device; its
     *  members pass the privacy filter (iOS createGroupChat,
     *  ChatRepository.swift:2532-2536, Android ChatRepository.kt:404-405),
     *  never a self address; and its invites go out. Returns { group,
     *  sending } (the invites' promise).
     *  GROUPS-DISTRO-DESIGN.md §10.6: a group created as D is owed to D's
     *  other devices as a create sync once its invite chunks are built, and
     *  only then, as Android owes it (createGroupChat, `built`). Chunks that
     *  cannot be built (a selected member whose key is not held, or no
     *  signer) send no invite to anyone, and owe nothing: `sending` is
     *  rejected with why, said here. Until the review of 96fffd9 the create
     *  sync was owed whatever the build did, so every sibling held, as
     *  created by the user, a group none of whose members was invited. */
    createGroup(groupName, memberHashes) {
        const ownMember = DistroManager.has ? DistroManager.lxmfDeliveryHash : null;
        const group = GroupStore.create(groupName, memberHashes, ownMember);
        const mine = this._groupSelf(group);
        for (const hash of memberHashes) if (!mine.has(hash)) ContactStore.allow(hash);
        GroupMsgStore.addSystem(group.groupId, `Group "${groupName}" created`);
        let invites;
        try {
            invites = this._buildGroupInvites(group.groupId, groupName, memberHashes);
        } catch (error) {
            console.warn(`[retichat] 👥 The invites of group ${group.groupId.slice(0,8)} could not be built, so none is sent and no create sync is owed: ${error.message}`);
            return { group, sending: Promise.reject(error) };
        }
        const sending = this._sendGroupInviteChunks(invites);
        this._syncGroupAction("create", group.groupId);
        return { group, sending };
    },

    /** The invite chunks of group `groupId`, built now: one per member key,
     *  each for every member that is not the user, signed by the group
     *  signer (§8.2: in a D-group as D, the list naming D and D's chunk
     *  carrying D's key). Returns { signer, targets, chunks } (the fields
     *  of each chunk). Throws, building nothing, when the group signer is
     *  gone or a listed member's key is not held (_groupMemberKeys). */
    _buildGroupInvites(groupId, groupName, memberHashes) {
        const group = GroupStore.get(groupId);
        const signer = this._groupSigner(group);
        if (!signer) throw new Error(this.groupFormerDistroText(group) ?? "Group not found");
        const ownHash = signer.hash;
        const mine = this._groupSelf(group);
        const allMembers = [...new Set([...memberHashes, ownHash])];
        const membersStr = allMembers.join(",");
        const targets = allMembers.filter(hash => !mine.has(hash));
        const chunks = this._groupMemberKeys(allMembers, signer).map(groupMemberKey => ({
            groupId,
            groupName,
            groupMembers: membersStr,
            groupMemberKey,
            groupAction: "invite",
            groupSender: ownHash,
        }));
        return { signer, targets, chunks };
    },

    /** Send invite chunks _buildGroupInvites built: each to every target. */
    async _sendGroupInviteChunks(invites) {
        const { signer, targets, chunks } = invites;
        await Promise.all(chunks.map(fields => this._fanoutGroupEnvelope(targets, "", fields, signer)));
    },

    /** Send group invites to all selected members (_buildGroupInvites,
     *  _sendGroupInviteChunks). */
    async sendGroupInvites(groupId, groupName, memberHashes) {
        await this._sendGroupInviteChunks(this._buildGroupInvites(groupId, groupName, memberHashes));
    },

    /** The user's own GROUP_MEMBER_KEYS entry (RFed-spec Group.md, "The
     *  sender's key", James 2026-10-06): `hash:base64-public-key`, the form an
     *  invite chunk uses (_groupMemberKeys). Every accept and every leave (a
     *  decline is a leave) carries exactly this one entry, in the old field
     *  0xA8 until the switch like every group entry
     *  (GROUP_ENTRIES_IN_RETICHAT_FIELD, applyGroupFields). Read from the
     *  identity, not the router, so a leave sent with no connection carries
     *  it too. In a D-group (`signer` D, GROUPS-DISTRO-DESIGN.md §8.2) it is
     *  D's: `<D>:` and D's own key, which binds at every member whichever
     *  device of D sent it. */
    _ownGroupMemberKey(signer = null) {
        if (signer?.isDistro) {
            const publicKey = signer.identity?.publicKey ? toHex(signer.identity.publicKey) : null;
            if (!publicKey || !/^[0-9a-f]{128}$/i.test(publicKey)) throw new Error("The distro's own key is not available");
            return senderKeyEntry(signer.hash, publicKey);
        }
        const ownHash = ownLxmfDestinationHash();
        const publicKey = IdMgr.pubKey;
        if (!ownHash || !publicKey || !/^[0-9a-f]{128}$/i.test(publicKey)) throw new Error("This device's own key is not available");
        return senderKeyEntry(ownHash, publicKey);
    },

    /** Send accept to all group members but the user (§9.2), carrying the
     *  user's own key (_ownGroupMemberKey), signed by the group signer
     *  (§8.1: in a D-group as D). Refused with the §8.7 text when it is
     *  gone; nothing is sent then. */
    async sendGroupAccept(groupId) {
        const group = GroupStore.get(groupId);
        if (!group) return;
        const signer = this._groupSigner(group);
        if (!signer) throw new Error(this.groupFormerDistroText(group) ?? "No identity to sign the accept");
        const ownHash = signer.hash;
        const mine = this._groupSelf(group);

        const targets = [...group.members.keys()].filter(hash => !mine.has(hash));
        await this._fanoutGroupEnvelope(targets, "", {
            groupId,
            groupAction: "accept",
            groupSender: ownHash,
            groupMemberKey: this._ownGroupMemberKey(signer),
        }, signer);
    },

    /** The creator's answer to an accept (RFed-spec Group.md, "The creator's
     *  answer: status", James 2026-10-06): one `status` to member
     *  `memberHash` alone, whose accept just counted and carried its own key.
     *  GROUP_ID, GROUP_ACTION "status", GROUP_SENDER this device, and
     *  GROUP_STATUSES: the copy this device keeps of each other listed
     *  member's newest accept or leave that counted (GroupStore.keepStatus),
     *  exactly as it was received, neither this device's nor the recipient's,
     *  by member hash. A member that has not answered is absent: still
     *  invited. An empty array is a valid answer (nobody else has).
     *  Sent as every group envelope is (_fanoutGroupEnvelope: directly, one
     *  propagated copy as the fallback; a Resource when it is too large for
     *  a packet), once per accept received and never again: nothing here
     *  retries. The key is carried in the Retichat field only, even before
     *  the switch (applyGroupFields). Only the creator answers: any other
     *  device returns null, and a creator who left holds no group.
     *  The creator test is "the creator is self" (GROUPS-DISTRO-DESIGN.md
     *  §9.2, §12.1): a group whose creator is D is answered by every device
     *  of D that holds it, each as D (the group signer), with what that
     *  device kept. One whose signer is gone, or is not the creator, answers
     *  nothing, said. */
    async sendGroupStatus(groupId, memberHash) {
        const group = GroupStore.get(groupId);
        if (!group || !group.creator || !this._groupSelf(group).has(group.creator)) return null;
        const signer = this._groupSigner(group);
        if (!signer || signer.hash !== group.creator) {
            console.warn(`[retichat] 👥 No status for group ${groupId.slice(0,8)} to ${memberHash.slice(0,12)}: ${signer ? "the group's own address is not its creator here" : this.groupFormerDistroText(group) ?? "no identity to sign it"}`);
            return null;
        }
        const ownHash = signer.hash;
        const mine = this._groupSelf(group);
        // Never to a self address (GROUPS-DISTRO-DESIGN.md §9: sends exclude
        // every one): the user's own device needs no status from the user.
        if (mine.has(memberHash)) {
            console.log(`[retichat] 👥 No status for group ${groupId.slice(0,8)} to ${memberHash.slice(0,12)}: an address of the user's own`);
            return null;
        }
        const statuses = GroupStore.statusMessages(groupId)
            .filter(copy => !mine.has(copy.member) && copy.member !== memberHash && group.members.has(copy.member))
            .map(copy => copy.packed);
        const delivery = await this._fanoutGroupEnvelope([memberHash], "", {
            groupId,
            groupAction: "status",
            groupSender: ownHash,
            groupStatuses: statuses,
        }, signer);
        console.log(`[retichat] 👥 Status for group ${groupId.slice(0,8)} with ${statuses.length} element(s) to ${memberHash.slice(0,12)}: delivered to ${delivery.fulfilled} of ${delivery.total}`);
        Harness.event("group-status-sent", { group: groupId.slice(0, 8), to: memberHash.slice(0, 12), elements: statuses.length });
        return delivery;
    },

    /** The user's leave of group `groupId`, sent when the user leaves a
     *  joined group and when the user declines an invite (James,
     *  2026-10-02: "Make the decline message the same as the leave
     *  message"; App._quitGroup is the one caller for both). One message:
     *  GROUP_ID, GROUP_ACTION "leave" and GROUP_SENDER this device, no
     *  content, signed and delivered as every group message is
     *  (_fanoutGroupEnvelope: directly, else through the propagation node),
     *  to every member on the list but this device and the members that
     *  left. A member still "invited" here is sent it too: in a pending
     *  group nearly every member is (only the inviter starts accepted,
     *  GroupStore.addPending), and in a joined one an invited member may
     *  have accepted already (its accept still on its way) or accept later,
     *  and either way must not go on counting this device as a member. A
     *  member that left has closed the group and drops anything for it. A
     *  member whose key is not here yet (a pending group's keys come one
     *  per invite message) is asked for, and sent the leave once its
     *  announce brings the key (_sendGroupEnvelope). The list is read
     *  before the first await, so the caller closes the group at once and
     *  the leave does not depend on it. It carries the user's own key
     *  (_ownGroupMemberKey), as an accept does, so a member that never heard
     *  of this device can verify it (James, 2026-10-06). Returns the
     *  fan-out's delivery.
     *  Until 2026-10-02 a leave went to the members marked accepted only,
     *  and a decline sent nothing. */
    async sendGroupLeave(groupId) {
        const group = GroupStore.get(groupId);
        if (!group) return null;
        // As the group signer (§8.1: in a D-group as D); refused with the
        // §8.7 text when it is gone, nothing sent.
        const signer = this._groupSigner(group);
        if (!signer) throw new Error(this.groupFormerDistroText(group) ?? "No identity to sign the leave");
        // The user (this device, and in a D-group D and its siblings, §9.2):
        // never a target, so never kept as a contact (audit L4), also with
        // no router (offline, ownHash null).
        const ownHash = signer.hash;
        const mine = this._groupSelf(group);
        const targets = [...group.members.entries()]
            .filter(([hash, status]) => !mine.has(hash) && status !== "left")
            .map(([hash]) => hash);
        const memberKey = this._ownGroupMemberKey(signer);
        const delivery = await this._fanoutGroupEnvelope(targets, "", {
            groupId,
            groupAction: "leave",
            groupSender: ownHash,
            groupMemberKey: memberKey,
        }, signer);
        console.log(`[retichat] 👥 Leave for group ${groupId.slice(0,8)} delivered to ${delivery.fulfilled} of ${delivery.total} member(s)`);
        return delivery;
    },

    /** A relay request to `relayerHash` for `content` from `originalSender`.
     *  It carries what is relayed (REACTIONS-DESIGN.md §4): `carried`, when
     *  given, { postId, reaction } — the post's id (key 11) and a reaction's
     *  0x40 — which the relayer copies onto each relayed copy. */
    async sendGroupRelayRequest(groupId, content, originalSender, alreadySeen, relayerHash, carried = null) {
        return this._sendGroupEnvelope(relayerHash, content, {
            groupId,
            groupAction: "relay_req",
            groupSender: originalSender,
            groupRelayFor: originalSender,
            groupRelaySeen: [...new Set(alreadySeen)].join(","),
            groupPostId: carried?.postId ?? null,
            reaction: carried?.reaction ?? null,
        });
    },

    /** The relay for `requester` (a relay_req): `content` from
     *  `originalSender` to each accepted member not yet reached, then
     *  relay_done to the requester. `carried` { postId, reaction }, from
     *  the request, goes onto each relayed copy (REACTIONS-DESIGN.md §4). */
    async _performGroupRelay(group, content, originalSender, alreadySeen, requester, carried = null) {
        // Never for a group the user has not joined, and only for a member
        // that accepted it (GROUP_ACTIONS_THAT_RELAY): the group rule
        // already drops any other request, and this send path holds the
        // rule on its own.
        if (group?.groupStatus !== "active") {
            console.warn(`[retichat] 👥 Refused to relay for group ${String(group?.groupId).slice(0,8)} from ${String(requester).slice(0,12)}: the user has not joined it`);
            return;
        }
        if (group.members?.get(requester) !== "accepted") {
            console.warn(`[retichat] 👥 Refused to relay for group ${String(group.groupId).slice(0,8)} from ${String(requester).slice(0,12)}: no member that accepted it`);
            return;
        }
        // As the group signer, never to the user (§9.2).
        const signer = this._groupSigner(group);
        if (!signer) {
            console.warn(`[retichat] 👥 Refused to relay for group ${String(group.groupId).slice(0,8)} from ${String(requester).slice(0,12)}: ${this.groupFormerDistroText(group) ?? "no identity to sign it"}`);
            return;
        }
        const ownHash = signer.hash;
        const seen = new Set([...alreadySeen, requester, ...this._groupSelf(group), originalSender]);
        const targets = [...group.members.entries()]
            .filter(([hash, status]) => status === "accepted" && !seen.has(hash))
            .map(([hash]) => hash);
        targets.forEach(hash => seen.add(hash));
        await this._fanoutGroupEnvelope(targets, content, {
            groupId: group.groupId,
            groupName: group.groupName,
            groupSender: originalSender,
            groupRelayFor: originalSender,
            groupRelaySeen: [...seen].join(","),
            groupPostId: carried?.postId ?? null,
            reaction: carried?.reaction ?? null,
        }, signer);
        await this._sendGroupEnvelope(requester, "", {
            groupId: group.groupId,
            groupAction: "relay_done",
            groupSender: ownHash,
            groupRelayDone: true,
        }, signer);
    },

    /** Send one envelope to each of `targets`, signed by `signer` (the
     *  group signer, _groupSigner; the device when null). `onSubmitted`,
     *  when given, is called once, when the first envelope was built and
     *  handed on for delivery (_sendGroupEnvelope), never when none was. */
    async _fanoutGroupEnvelope(targets, content, fields, signer = null, onSubmitted = null, perMember = null) {
        let submitted = false;
        const first = onSubmitted ? () => {
            if (submitted) return;
            submitted = true;
            onSubmitted();
        } : null;
        const results = await Promise.allSettled(
            targets.map(target => this._sendGroupEnvelope(target, content, fields, signer, first, perMember?.(target) ?? {}))
        );
        results.forEach((result, index) => {
            if (result.status === "rejected") {
                console.warn(`[retichat] 👥 Group send to ${targets[index].slice(0,8)} failed:`, result.reason?.message || result.reason);
            }
        });
        const fulfilled = results.filter(result => result.status === "fulfilled").length;
        return {
            fulfilled,
            total: targets.length,
            methods: results
                .filter(result => result.status === "fulfilled")
                .map(result => result.value.method),
            outcomes: results.map((result, index) => ({ target: targets[index], ok: result.status === "fulfilled" })),
        };
    },

    /** One group envelope to member `memberHash`, from and signed by
     *  `signer` (GROUPS-DISTRO-DESIGN.md §8.2: the group signer; the device
     *  when null, as every envelope was before 2026-10-10). `onSubmitted`
     *  is called once the envelope is built and handed to delivery, never
     *  when this throws before that (no key for the member, say). A post's
     *  envelope (_dispatchGroupMessage, LXMF_BEHAVIOUR.md §11.1) may give
     *  `at` and `name`, the time and name state it had, to be the same
     *  envelope again, and hears `onPacked({ at, name })` once it is built
     *  and `onGoing()` once it is handed to the network. */
    async _sendGroupEnvelope(memberHash, content, fields, signer = null, onSubmitted = null, { at = null, name = null, onPacked = null, onGoing = null } = {}) {
        let contact = ContactStore.keep(memberHash);
        if (!contact.publicKey) {
            this._requestGroupPeer(memberHash);
            await this._waitForGroupPeer(memberHash);
            contact = ContactStore.get(memberHash);
            if (!contact?.publicKey) {
                throw new Error(`No public key for group member ${memberHash.slice(0,8)}`);
            }
        }
        const by = signer ?? { identity: IdMgr.id, hash: this._lxmf.addressHex };
        const msgFields = new Map();
        // DISPLAY_NAMES.md §4.1: group messages and group control (invites
        // included) carry the Message Display Name under the same ledger as
        // DMs, per member: under (source, member), the source being the
        // signer, so in a D-group under (D, member) (GROUPS-DISTRO-DESIGN.md
        // §8.3). Recorded once this member's copy is delivered directly; a
        // propagated copy is never confirmed.
        const sourceHex = by.hash;
        const nameState = name ?? this._decideMessageName(sourceHex, memberHash);
        applyDisplayName(msgFields, nameState);
        // DISPLAY_NAMES.md §10: the group entries, in the old top-level
        // fields 0xA0-0xA8 or in the Retichat field 0xD1 beside the name, as
        // GROUP_ENTRIES_IN_RETICHAT_FIELD selects (false until the switch).
        applyGroupFields(msgFields, fields);
        // A reaction (REACTIONS-DESIGN.md §4): its 0x40, whose REACTION_TO is
        // the 16 bytes of the post's id.
        if (fields.reaction) msgFields.set(Field.REACTION, reactionField(fields.reaction.to, fields.reaction.content));
        await this._rememberLxmfKey(fromHex(contact.publicKey));
        const timestamp = typeof at === "number" ? at : Date.now() / 1000;
        const message = await packMessage({
            source: by.identity,
            destinationHash: fromHex(memberHash),
            sourceHash: fromHex(sourceHex),
            timestamp,
            title: "",
            content: String(content ?? ""),
            fields: msgFields,
        });
        onPacked?.({ at: timestamp, name: nameState });
        // A post's envelope: the stamps made for it show on the post.
        if (fields.groupPostId) this._postEnvelopes?.set(message.hashHex, { groupId: fields.groupId, postId: fields.groupPostId });
        const delivery = this._deliverGroupEnvelope(
            memberHash,
            message,
            () => NameLedgerStore.recordDelivered(sourceHex, memberHash, nameState, Math.floor(Date.now() / 1000)),
            onGoing,
        );
        onSubmitted?.();
        return delivery;
    },

    /** Deliver one envelope (`message`, lib/lxmf) to member `memberHash`:
     *  directly over a link (lib/lxmf: a link packet, or a Resource beyond
     *  the link MDU), a propagated copy, the same message, after 5 s as the
     *  fallback; and to a member that is a distro (its announce, ContactStore
     *  isDistro) propagated at once, as a DM to one is
     *  (ContactStore.propagationDelay), with no link and no fallback timer
     *  (GROUPS-DISTRO-DESIGN.md §8.4): a distro is reached only through the
     *  propagation node. Resolves on the first proof of it, as
     *  GroupDeliveryEvidence says. */
    _deliverGroupEnvelope(memberHash, message, onDelivered = null, onGoing = null) {
        const deliveryKey = `${memberHash}:${crypto.randomUUID()}`;
        const evidence = new GroupDeliveryEvidence(memberHash);
        // The post this envelope carries, if it is one of the user's posts
        // (_sendGroupEnvelope): the stamps made for its sends show on the
        // post's bubble (LXMF_BEHAVIOUR.md §8.3, §8.4). Its record is looked
        // up when the first of them is asked for: most sends make none.
        const post = this._postEnvelopes?.get(message.hashHex);
        this._postEnvelopes?.delete(message.hashHex);
        const showStamping = (outgoing) => {
            if (!post) return;
            const follow = () => {
                const record = GroupMsgStore.get(post.groupId).find(m => m.dir === "out" && m.postId === post.postId);
                if (record) this._showStamping?.(outgoing, post.groupId, record.id);
            };
            if (outgoing.stamping) follow();
            else outgoing.once("stamping", follow);
        };
        const fulfill = method => {
            if (!evidence.fulfill(method)) return;
            if (method === "direct" && onDelivered) onDelivered();
            this._groupFallbacks.prove(deliveryKey);
            console.log(`[retichat] 👥 Group delivery fulfilled for ${memberHash.slice(0,8)} via ${method}`);
        };
        // `sent`: the direct message as it went (LXMF_BEHAVIOUR.md §8.4: the
        // copy carries its stamp, or none when it went with none); null when
        // there is none to follow, and lib/lxmf stamps the copy itself.
        const propagate = (sent = null) => {
            if (evidence.settled || !this._lxmf) return;
            const copy = this._lxmf.send(sent ?? message, { method: "propagated", ...(sent && !sent.stamp ? { stamp: null } : {}) });
            if (onGoing) copy.once("going", onGoing);
            showStamping(copy);
            copy.once("sent", () => fulfill("propagation"));
            copy.once("failed", (error) => {
                console.warn(`[retichat] 👥 Group propagation fallback failed for ${memberHash.slice(0,8)}:`, error?.message ?? error);
                if (error?.code === "stamp-cost" || (error?.code === "cancelled" && error.message === STAMP_CANCELLED)) evidence.refuse?.(error);
            });
        };
        if (ContactStore.get(memberHash)?.isDistro) {
            console.log(`[retichat] 👥 Group envelope for ${memberHash.slice(0,8)}, a distro: propagated at once`);
            propagate();
            return evidence.promise;
        }
        const direct = this._lxmf.send(message, { method: "direct" });
        // §11.1: handed to the network, it may have left.
        if (onGoing) direct.once("going", onGoing);
        showStamping(direct);
        // LXMF_BEHAVIOUR.md §8.4: the fallback's wait starts once the
        // envelope's stamp, if it takes one, is made. A stamp that could not
        // be made leaves the copy to make its own, as the fallback always
        // went whatever became of the direct send; a cancelled one sends
        // nothing.
        direct.ready.then(
            (sent) => this._groupFallbacks.schedule(deliveryKey, 5_000, () => propagate(sent)), // AppLinks Timer P parity — see DESIGN_PRINCIPLES.md §1
            (error) => {
                // Above the max stamp setting: not made, so this member is not
                // sent it, and nothing else will deliver it. So too when the
                // user cancelled the post's stamps (§8.5).
                if (error?.code === "stamp-cost") {
                    console.warn(`[retichat] 👥 ${memberHash.slice(0,8)} asks for a stamp above the max stamp setting: the envelope is not sent to them`);
                    evidence.refuse?.(error);
                    return;
                }
                if (error?.code === "cancelled" && error.message === STAMP_CANCELLED) {
                    console.warn(`[retichat] 👥 The stamp of the envelope for ${memberHash.slice(0,8)} was cancelled: it is not sent to them`);
                    evidence.refuse?.(error);
                    return;
                }
                if (error?.code !== "cancelled") this._groupFallbacks.schedule(deliveryKey, 5_000, () => propagate());
            },
        );
        direct.once("delivered", () => fulfill("direct"));
        direct.once("failed", (error) => console.warn(`[retichat] 👥 Direct group delivery to ${memberHash.slice(0,8)} failed:`, error?.message ?? error));
        return evidence.promise;
    },

    /** The invite chunks' key entries, `hash:base64-key` by member hash:
     *  the device's own from the identity, D's from the distro identity
     *  (`signer` D in a D-group, GROUPS-DISTRO-DESIGN.md §8.5: D is never a
     *  contact), every other member's from its contact row. */
    _groupMemberKeys(memberHashes, signer = null) {
        return [...memberHashes].sort().map(hash => {
            const publicKey = signer?.isDistro && hash === signer.hash ? (signer.identity ? toHex(signer.identity.publicKey) : null)
                : hash === this.ownHash ? IdMgr.pubKey : ContactStore.get(hash)?.publicKey;
            if (!publicKey || !/^[0-9a-f]{128}$/i.test(publicKey)) {
                throw new Error(`Missing public key for group member ${hash.slice(0,8)}`);
            }
            return `${hash}:${Buffer.from(publicKey, "hex").toString("base64")}`;
        });
    },

    /** Keep each member key that produces its hash as an lxmf.delivery
     *  destination. Returns the hashes whose keys checked out. */
    _rememberGroupMemberKeys(memberKeys, mine = null) {
        // The member list includes the user. A self address (this device;
        // in a group that lists the user's D, D and its known siblings too:
        // `mine`, the group's self set, GROUPS-DISTRO-DESIGN.md §9.2) is never
        // a contact: it would show as a "yourself" row in the chat list, the
        // contacts and the group picker (audit L4).
        const ownHash = this.ownHash ?? ownLxmfDestinationHash();
        const verified = [];
        for (const [hash, encodedPublicKey] of memberKeys || []) {
            if (hash === ownHash || mine?.has(hash)) continue;
            try {
                const publicKey = Buffer.from(encodedPublicKey, "base64");
                if (publicKey.length !== 64) continue;
                const derived = addressHexOf(publicKey, "lxmf.delivery");
                if (derived !== hash) {
                    console.warn(`[retichat] 👥 Ignored mismatched member key for ${hash.slice(0,8)}`);
                    continue;
                }
                const contact = ContactStore.keep(hash);
                contact.publicKey = publicKey.toString("hex");
                // Its signatures are checked with it from now on.
                this._rememberLxmfKey(Uint8Array.from(publicKey)).catch(() => {});
                verified.push(hash);
            } catch (error) {
                console.warn(`[retichat] 👥 Ignored invalid member key for ${hash.slice(0,8)}:`, error.message);
            }
        }
        ContactStore._save();
        return verified;
    },

    _markGroupPeerReady(memberHash, { fresh = true } = {}) {
        // A fresh announce: a link held to the member from before may be to a
        // node that has since restarted; the next message opens a new one.
        // An answer to a path request is no such sign (lib/reticulum's
        // `pathResponse`): it is the member's announce kept on the way, and
        // most often answers this client's own request, made while a message
        // to the member may already be on its link.
        if (fresh && this._lxmf && this._groupPeerReady.has(memberHash)) {
            this._lxmf.closeLinkTo(fromHex(memberHash)).catch(() => {});
        }
        this._groupPeerReady.add(memberHash);
        const waiters = this._groupPeerWaiters.get(memberHash) || [];
        this._groupPeerWaiters.delete(memberHash);
        waiters.forEach(waiter => waiter.resolve());
    },

    _waitForGroupPeer(memberHash) {
        if (this._groupPeerReady.has(memberHash)) return Promise.resolve();
        return new Promise((resolve, reject) => {
            const waiters = this._groupPeerWaiters.get(memberHash) || [];
            waiters.push({resolve, reject});
            this._groupPeerWaiters.set(memberHash, waiters);
        });
    },

    _requestGroupPeer(memberHash) {
        if (this._groupPathsRequested.has(memberHash)) return;
        this._groupPathsRequested.add(memberHash);
        this._requestPath(memberHash);
        console.log(`[retichat] 👥 Path request sent for group member ${memberHash.slice(0,12)}...`);
    },

    /** The delivery link to group member `memberHash` (lib/lxmf), opened
     *  once its key is known, so the first post goes at once. */
    async _ensureGroupLink(memberHash, publicKeyHex) {
        if (!this._groupPeerReady.has(memberHash)) {
            this._requestGroupPeer(memberHash);
            await this._waitForGroupPeer(memberHash);
        }
        await this._rememberLxmfKey(fromHex(publicKeyHex));
        return this._lxmf.linkTo(fromHex(memberHash));
    },

    /** The chat of group `groupId` was opened (App.openChat): for a group
     *  the user has joined, ask for the path of each member whose key is not
     *  held and open a link to each member, so the first post goes at once.
     *  Nothing for a group the user has not joined (pending), not even a
     *  row: under James's group trust rule (2026-10-01) the members an
     *  invite lists are allowed only once the user accepts it, and until
     *  then this client sends nothing to them, nor asks the network for
     *  them. The accept itself asks for their paths (_acceptGroupInvite)
     *  and sends to each (sendGroupAccept). Until 2026-10-01 opening a
     *  pending group's chat asked for every listed member's path and opened
     *  a link to each before the user answered.
     *  Never for a self address (GROUPS-DISTRO-DESIGN.md §9.2: the group's
     *  self set, in a group listing the user's D also D and its known
     *  siblings): no row is kept for one, no path asked of it, no link
     *  opened to it. Until the review of 96fffd9 only the device was left
     *  out here, so opening a D-group's chat kept a hidden row for D, asked
     *  for D's path and linked to a listed sibling. */
    async openGroupConversation(groupId) {
        const group = GroupStore.get(groupId);
        if (!group) return;
        if (group.groupStatus !== "active") {
            console.log(`[retichat] 👥 Opened group ${groupId.slice(0,8)} the user has not joined: nothing asked of its members until the invite is accepted`);
            return;
        }
        const mine = this._groupSelf(group);
        const links = [...group.members.keys()]
            .filter(hash => !mine.has(hash))
            .map(async hash => {
                let contact = ContactStore.keep(hash);
                if (!contact.publicKey) {
                    this._requestGroupPeer(hash);
                    await this._waitForGroupPeer(hash);
                    contact = ContactStore.get(hash);
                }
                return contact?.publicKey ? this._ensureGroupLink(hash, contact.publicKey) : null;
            });
        await Promise.allSettled(links);
    },

    // =========================================================================
    //  CHANNEL PROTOCOL — RFed channel join/leave/send/receive
    // =========================================================================

    /** The held link's destination: the node in use's (_rfedNodeInUse). */
    _getRfedDest() {
        return this._rfedDestOf(this._rfedNodeInUse());
    },

    /**
     * The rfed.link destination of the node `node` (its identity hash, hex),
     * outbound, under the node's identity: the held link's at the node in
     * use (_getRfedDest), and a link of its own's at another (_rfedVisit).
     * The key is the node's announce's (_rfedKeyOf). Throws when none is
     * known, or when it is not the node's.
     */
    _rfedDestOf(node) {
        const pubKeyHex = this._rfedKeyOf(node);
        if (!pubKeyHex || pubKeyHex.length !== 128) {
            throw new Error("RFed node identity is not known yet");
        }
        const publicKey = fromHex(pubKeyHex);
        const nodeHash = identityHash(publicKey);
        if (toHex(nodeHash) !== node) {
            throw new Error("RFed node public key does not match configured identity hash");
        }
        const known = this._endpoint.known(destinationHash(["rfed", Rfed.LINK_ASPECT], nodeHash));
        if (!known) throw new Error("the RFed node's key has not reached the endpoint yet");
        return known;
    },

    /** Gives the endpoint the keys kept for the RFed nodes this device uses
     *  (home's, and the backup's: _rfedKeyOf), so a link can open to one
     *  before its next announce. An announce gives the endpoint the key
     *  itself. */
    async _knowRfedNodes() {
        for (const node of [this._cfg?.rfedNodeHash, this._backupNode()].filter(Boolean)) {
            const pubKeyHex = this._rfedKeyOf(node);
            if (!pubKeyHex || pubKeyHex.length !== 128) continue;
            try {
                await this._endpoint?.remember({ publicKey: fromHex(pubKeyHex), name: "rfed.link" });
            } catch (e) {
                console.warn(`[retichat] The kept key of the RFed node ${node.slice(0,8)} was not taken: ${e.message}`);
            }
        }
    },

    /** A path request (lib/reticulum) for `hex`, an address, sent once its
     *  stamp is found; its failure said, unless disconnect() stopped it. */
    _requestPath(hex, what = hex.slice(0, 12)) {
        this._pathAskedAt.set(hex, Date.now());
        this._endpoint?.requestPath(fromHex(hex)).catch((e) => {
            if (e?.code !== "cancelled") console.warn(`[retichat] Path request for ${what} failed: ${e.message}`);
        });
    },

    /** Whether the propagation node's key is known. When not, its announce,
     *  which brings the key (_onPropagationAnnounce), is asked for. */
    _needPropagationNode() {
        if (!this._cfg?.propagationNodeHash) return false;
        if (this._cfg.propagationNodePubKey) return true;
        this._requestPathAgain(this._cfg.propagationNodeHash, "the propagation node");
        return false;
    },

    /**
     * _requestPath for a node whose announce something here waits for. The
     * connection asked for it when it came up, and that request or its answer
     * can be lost on the way, after which nothing else brings the announce: a
     * gateway passes none on to the exchange unasked. What needs the node
     * asks, so no timer does, and not while an answer may still be on its
     * way. With the exchange down its return asks (_onPageResume).
     */
    _requestPathAgain(hex, what) {
        if (this._exchangeIsDown() || Date.now() - (this._pathAskedAt.get(hex) ?? 0) < PATH_ANSWER_MS) return;
        this._requestPath(hex, what);
        console.log(`[retichat] Path request sent again for ${what} ${hex.slice(0,12)}...: not heard yet, and needed`);
    },

    /** The public key (hex) of the RFed node `node`, from its announce
     *  (RFed.md §2): the home node's as kept since it was last heard
     *  (_catchRfedNodeAnnounce); another node's as this connection heard it
     *  (NodesHeard), or, for the backup, as kept since it was last heard
     *  (BackupState.publicKey). Null when none is known. */
    _rfedKeyOf(node) {
        if (node && node === this._cfg?.rfedNodeHash) return this._cfg.rfedNodePubKey || null;
        return this._nodesHeard.get(node)?.key ?? this._backup.publicKey(node);
    },

    _onExchangeRegistered() {
        this._announce();
        this._requestPropagationPath();
        // The first registration after connect() finishes initialization
        // (§5): messages sent before it were stored "queued" and go now. A
        // 401 re-registration fires "registered" again; the flag keeps that
        // from re-running the queue.
        if (!this._initialized) {
            this._initialized = true;
            this._dispatchQueued();
        }
        if (!this._cfg.rfedNodeHash) return;
        // The node's rfed.link announce brings its key, its version and the
        // cost of a post; it is the event the link opens on
        // (_onRfedLinkAnnounce). The Distro's registration is the hello's to
        // decide (RFed.md §3.2, _runAfterHello), not a start's.
        this._requestRfedServicePaths();
    },

    _requestRfedServicePaths() {
        if (this._rfedServicePathsRequested) return;
        if (!this._cfg.rfedNodeHash) return;
        this._rfedServicePathsRequested = true;
        // Derive the node's addresses from the configured IDENTITY HASH
        // alone — do NOT gate this on rfedNodePubKey.
        //
        // NEVER REMOVE. An RNS destination hash is
        // sha256(sha256("rfed.<aspect>")[:10] + identity_hash)[:16]; the public
        // key is not part of it, and a path request only needs the hash. Gating
        // these requests on rfedNodePubKey created a deadlock in the bootstrap
        // graph: the pub key is only ever learned from an inbound rfed.*
        // announce, and a path request is the only thing that makes RFed emit
        // one on demand. A browser that started up between announces therefore
        // had no way to make progress and simply sat there — observed
        // 2026-08-09 01:12, where RFed had announced at 01:11 (restart) and the
        // client, opened at 01:12:12, waited out the whole service refresh
        // interval (then 15 minutes, now 65) with every
        // distro call unusable.
        //
        // A node of RFed version 3 has one RFed address, rfed.link (RFed.md
        // §2). Its lxmf.propagation is asked for too when an override makes
        // another node this device's propagation node: LXMF's terms there
        // are what a Distro Sync is stamped at (§5.5).
        const link = Rfed.linkAddress(this._cfg.rfedNodeHash);
        this._requestPath(link, "rfed.link");
        console.log(`[retichat] Path request sent for rfed.link ${link.slice(0,12)}...`);
        // The backup node's rfed.link too (§7.3): its announce brings its key
        // and says it is of version 3 and takes backups, for the links to it
        // (_backupInStep, the switch over) and, while it is the node in use,
        // for the held link, which opens on it.
        const backup = this._backupNode();
        if (backup) {
            const backupLink = Rfed.linkAddress(backup);
            this._requestPath(backupLink, "the backup's rfed.link");
            console.log(`[retichat] Path request sent for the backup node's rfed.link ${backupLink.slice(0,12)}...`);
        }
        const propagation = Rfed.propagationAddress(this._rfedNodeInUse());
        if (propagation !== this._cfg.propagationNodeHash) this._askRfedPropagationAnnounce("its terms for Distro Sync");
    },

    _requestPropagationPath() {
        if (this._propagationPathRequested || !this._cfg.propagationNodeHash) return;
        this._propagationPathRequested = true;
        this._requestPath(this._cfg.propagationNodeHash, "the propagation node");
        console.log(`[retichat] Path request sent for propagation node ${this._cfg.propagationNodeHash.slice(0,12)}...`);
    },

    /**
     * The `rfed.link` announce of a node (RFed.md §2): its app_data says its
     * version, the cost of a post and whether it takes backups (lib/rfed.js
     * readNodeAnnounce). Every node's is kept for the backup (_onNodeHeard:
     * the automatic choice, the key of a node linked beside the held link,
     * home heard again while the backup is in use). The node in use's
     * (_rfedNodeInUse: home, or the backup while activated) is the held
     * link's: of version 3 it is used, its key is taken, and the announce is
     * the event its link opens on (_markRfedServiceReady). A home node that
     * announces another version is not used (§11.1, _rfedOldVersion), and
     * nothing is sent to it; a backup node of another version is left for
     * home (_rfedRetarget). One whose announce cannot be read is not used
     * either, and the log says so.
     */
    _onRfedLinkAnnounce(event) {
        const identityHash = event.announce.identity?.hashHex ?? "";
        if (!this._cfg.rfedNodeHash || !identityHash) return;
        const announce = Rfed.readNodeAnnounce(event.announce.appData);
        if (announce) this._onNodeHeard(identityHash, announce, event);
        if (identityHash !== this._rfedNodeInUse()) return;
        if (!announce) {
            console.warn(`[retichat] 📡 The RFed node ${identityHash.slice(0,8)} announced rfed.link with app_data that is not RFed's form: not used`);
            return;
        }
        if (!Rfed.nodeUsable(announce)) {
            if (identityHash === this._cfg.rfedNodeHash) {
                this._rfedOldVersion(announce);
                return;
            }
            console.warn(`[retichat] 🛟 The backup node ${identityHash.slice(0,8)} announces version ${announce.version}: not used (RFed.md §11.1); the held link goes back to the home node`);
            this._rfedRetarget(null, "the backup node is of another version", { redrive: false })?.close();
            return;
        }
        const first = !this._rfedNode;
        this._rfedNode = announce;
        if (first) {
            console.log(`[retichat] 📡 RFed node "${announce.name}" ${identityHash.slice(0,8)}: version ${announce.version}, a post's cost ${announce.cost ?? "none"}${announce.backup ? ", takes backups" : ""}`);
        }
        this._markRfedServiceReady(["link"], event);
    },

    /**
     * The configured node announces an old version (RFed.md §11.1), which
     * this client does not use: its link, if one is up, is closed, and
     * nothing is sent to it. The node chosen in Settings gives way to the
     * default node, the user is told (RFED_OLD_VERSION_NOTICE, shown under
     * the status dot), and the connection starts again on the default
     * (James, 2026-11-24: "Use the default"; iOS and Android RfedLink). The
     * default node itself of an old version is said and not used. Once per
     * node in this page.
     */
    _rfedOldVersion(announce) {
        const node = this._cfg.rfedNodeHash;
        if (this._rfedOldNodes.has(node)) return;
        this._rfedOldNodes.add(node);
        console.warn(`[retichat] 📡 The RFed node ${node.slice(0,8)} announces version ${announce.version}: an old-version node, not used (RFed.md §11.1)`);
        const link = this._rfedLinks.get("link");
        if (link) {
            this._rfedReopenArmed.delete("link");
            link.close();
        }
        if (node === DEFAULT_CONFIG.rfedNodeHash) {
            console.error(`[retichat] 📡 The default RFed node ${node.slice(0,8)} is of an old version: no RFed node is used`);
            return;
        }
        console.warn(`[retichat] 📡 The chosen RFed node ${node.slice(0,8)} is of an old version: the default node ${DEFAULT_CONFIG.rfedNodeHash.slice(0,8)} is used`);
        sSet("rfedNodeHash", null);
        sSet("rfedNodePubKey", null);
        this._cfg.rfedNodeHash = DEFAULT_CONFIG.rfedNodeHash;
        this._cfg.rfedNodePubKey = "";
        this._tellUser(RFED_OLD_VERSION_NOTICE);
        // After the announce's own task: this connection is stopped from
        // outside the handler that heard it.
        Promise.resolve()
            .then(() => this.reconnect("reconnect() for the default RFed node (the chosen one is of an old version)"))
            .catch(e => console.error(`[retichat] Reconnecting to the default RFed node failed: ${e.message}`));
    },

    /** Tell the user `notice` where the page shows the connection status
     *  (App._applyStatusDot), until they dismiss it. */
    _tellUser(notice) {
        this.rfedNotice = notice;
        this._onStatus.forEach(fn => fn(this._status));
    },

    _markRfedServiceReady(aspects, event) {
        const identityHash = event.announce.identity?.hashHex ?? "";
        if (identityHash !== this._rfedNodeInUse()) return;
        // Harvest the RFed public key from the announce.
        //
        // NEVER REMOVE. The identityHash check above has already proven it is
        // the node we were configured to trust (the announce signature was
        // verified by the RNS layer before we got here). The key is learned
        // from the node's announce or nowhere: a browser that started up with
        // no rfedNodePubKey failed every RFed call with "RFed node identity
        // is not known yet" until one came (the startup path request is what
        // brings it in practice; the node announces every 65 minutes).
        this._catchRfedNodeAnnounce(event);
        const key = aspects.join(".");
        // An explicit event for the persistent links: the next close of one
        // that is up re-opens it once (app-links announce_received arms,
        // RFED_PERSISTENT_KEYS). A re-open that failed is parked below.
        for (const persistent of RFED_PERSISTENT_KEYS) this._rfedReopenArmed.add(persistent);
        this._rfedServiceReady.add(key);
        const waiters = this._rfedServiceWaiters.get(key) || [];
        this._rfedServiceWaiters.delete(key);
        waiters.forEach(waiter => waiter.resolve());
        // This announce is our proof the service is reachable again — the
        // reference's "path is available" moment. Anything that failed on a
        // dead link gets one shot at running now. Nothing is scheduled: no
        // announce, no re-drive.
        this._rfedRunPending(key);
        // The device's one link at its node (RFed.md §3): held while a node
        // is configured, brought up on its announce if it is down. Its hello
        // lists what waits for the device there.
        if (key === "link") this._redriveRfedLink("link", "announce");
    },

    _waitForRfedService(aspects) {
        const key = aspects.join(".");
        if (this._rfedServiceReady.has(key)) return Promise.resolve();
        if (this._cfg?.rfedNodeHash) this._requestPathAgain(Rfed.linkAddress(this._rfedNodeInUse()), "rfed.link");
        return new Promise((resolve, reject) => {
            const waiters = this._rfedServiceWaiters.get(key) || [];
            waiters.push({resolve, reject});
            this._rfedServiceWaiters.set(key, waiters);
        });
    },

    /**
     * Record an operation that could not run because its RFed link failed,
     * so the next announce for that service can re-drive it.
     *
     * LXMF's own propagation client parks what it wanted in the same way,
     * and does it once a path exists. Same shape, different event: an
     * announce is our proof of reachability. The node announces every 65
     * minutes, so before RFED_PENDING_TIMEOUT_MS only an early announce or
     * the answer to a path request comes; the persistent links are re-driven
     * by the exchange and the page coming back as well (_onPageResume).
     *
     * One pending operation per aspect — re-driving the same intent twice is
     * duplicate work, not resilience (see the _registerDistro coalescing note).
     */
    _rfedDeferUntilAnnounce(key, label, run) {
        if (this._rfedPending.has(key)) return;
        this._rfedPending.set(key, {
            label,
            run,
            expiresAt: Date.now() + RFED_PENDING_TIMEOUT_MS,
        });
        console.warn(`[retichat] ⏳ ${label} deferred — waiting for the next `
            + `rfed.${key} announce to re-drive it (state=${this._rfedLinkState.get(key)})`);
    },

    /**
     * Re-drive whatever was waiting on this service, now that it has announced.
     * The reference's __request_messages_path_job tail: path available →
     * re-call; timed out → give up with a named failure state.
     */
    _rfedRunPending(key) {
        const pending = this._rfedPending.get(key);
        if (!pending) return;
        this._rfedPending.delete(key);
        // Never give up on home's link (James, 2026-12-01: "Yes, fix it"):
        // its own parked re-open has no expiry. The announce that brought us
        // here links it again itself, whatever the re-open's age
        // (_markRfedServiceReady), so it is done by that, once.
        if (RFED_PERSISTENT_KEYS.includes(key)) {
            console.log(`[retichat] 🔁 rfed.${key} announced: ${pending.label}, parked ${Math.round((Date.now() - (pending.expiresAt - RFED_PENDING_TIMEOUT_MS)) / 60000)} min ago, is done by this announce`);
            return;
        }
        if (Date.now() > pending.expiresAt) {
            console.warn(`[retichat] ⌛ ${pending.label} expired before rfed.${key} `
                + `announced again — not re-driving (reference: PR_NO_PATH)`);
            return;
        }
        console.log(`[retichat] 🔁 rfed.${key} announced — re-driving ${pending.label}`);
        Promise.resolve()
            .then(() => pending.run())
            .catch(e => console.warn(`[retichat] ${pending.label} failed again: ${e.message}`));
    },

    /**
     * The device's link to its node's `rfed.link` (RFed.md §3.1), the node in
     * use (_rfedNodeInUse: home, or the backup while it is activated): on
     * each new link, Reticulum's identify as this device, then `/hello
     * [true, since]`, `since` only with the hello that activates the backup
     * (_rfedOpening), and nothing else until it is answered. The link counts
     * as up — in _rfedLinks, ESTABLISHED, its promise resolved — only once
     * the node answers `[true, ...]`; so no request can go before the hello,
     * by construction. A refused hello (`no_identity`, `is_distro`,
     * `invalid`, ...), an answer of no form the standard gives, or none
     * closes the link (ours, INITIATOR_CLOSED: it does not re-open) and
     * rejects, saying why: that attempt has failed (§3.1 item 3), and its
     * opening says what that means for the backup (home down, §7.3). The
     * accepted hello's answer goes to _onRfedLinkEstablished. The node's
     * pushes come on the same link (_onRfedLinkPush).
     */
    _ensureRfedLink() {
        const key = "link";
        const active = this._rfedLinks.get(key);
        if (active?.state === LinkState.ACTIVE) return Promise.resolve(active);
        const pending = this._rfedLinkPromises.get(key);
        if (pending) return pending;
        if (!this._rfedServiceReady.has(key)) {
            return this._waitForRfedService([key]).then(() => this._ensureRfedLink());
        }

        let destination;
        try {
            destination = this._getRfedDest();
        } catch (e) {
            return Promise.reject(e);
        }
        // A request Resource from the node (a push over the link MDU) is
        // taken by the link; it is bounded before the link exists: one over
        // RFED_LINK_MAX_REQUEST_SIZE is refused at its advertisement.
        const link = this._endpoint.openLink(destination.hash, { resources: "all", maxRequestSize: RFED_LINK_MAX_REQUEST_SIZE });
        // Linked again after home went quiet: marked (_rfedRelinkIfQuiet).
        if (this._rfedRelinkNext) {
            this._rfedRelinkNext = false;
            this._rfedRelinked.add(link);
        }
        // Its hello, and what its outcome means for the backup (RFed.md §7.3).
        const opening = this._rfedOpening(link);
        const startedAt = Date.now();
        let established = false;
        // The node accepted this link's hello: the link is up for requests.
        let ready = false;
        // The hello's answer when it was not accepted (an answer, or none).
        let said = null;
        this._rfedLinkState.set(key, RFED_LINK_ESTABLISHING);
        const promise = new Promise((resolve, reject) => {
            link.on("up", () => {
                if (established) return;
                established = true;
                // An established link is never rejected for being slow. The
                // deadline that matters is the link's own establishment wait
                // (RETICULUM_BEHAVIOUR.md §8.2, per hop); if that expires the
                // link closes itself and the close handler below rejects.
                console.log(`[retichat] RFed ${key} link established after ${Date.now() - startedAt}ms (rtt=${rttMs(link)}ms): identify, then hello`);
                // The connection's speed, which DESIGN_PRINCIPLES §1 goes by:
                // lib/reticulum's §1 watches log only on a fast connection,
                // and know it from this round trip (API.md, §2.7).
                if (Number.isFinite(link.rtt)) this._endpoint?.setConnectionRoundTrip?.(link.rtt);
                // §3.1 item 4: Reticulum takes in the identify before the
                // request sent behind it, so the hello finds the caller known.
                link.identify(IdMgr.id).then(() => this._sayHello(link)).then((hello) => {
                    if (link.state !== LinkState.ACTIVE) return;
                    if (!hello.ok) {
                        console.warn(`[retichat] RFed ${key} link: the hello was not accepted (${Rfed.describe(hello)}) — the link is closed; the next event opens the next`);
                        said = hello;
                        this._rfedReopenArmed.delete(key);
                        link.close();
                        return;
                    }
                    ready = true;
                    this._rfedLinks.set(key, link);
                    this._rfedLinkState.set(key, RFED_LINK_ESTABLISHED);
                    console.log(`[retichat] RFed ${key} link active: hello accepted after ${Date.now() - startedAt}ms`);
                    resolve(link);
                    opening.accepted();
                    this._onRfedLinkEstablished(key, link, hello);
                });
            });
            // The node's pushes arrive as REQUESTS on the device's link
            // (§3.4): /channel/delivery and /lxmf/delivery. The answer is
            // the node's proof of delivery, so it says what actually
            // happened (_onRfedLinkPush).
            this._servePushes(link);
            // A STALE link that hears from the node again is ACTIVE without
            // being established again (RETICULUM_BEHAVIOUR.md §8.7): the link
            // that carries what the distro is owed has come up (James,
            // 2026-10-03; _sendDistroOutbox).
            link.on("active", () => {
                if (this._rfedCarrier() !== link) return;
                console.log(`[retichat] RFed ${key} link recovered from STALE`);
                this._sendDistroOutbox(link, "recovered");
            });
            link.on("closed", () => {
                // A CLOSED link is cleared so the next attempt starts from
                // scratch, and the outcome is recorded as a state rather
                // than vanishing.
                const current = this._rfedLinks.get(key) === link;
                if (current) this._rfedLinks.delete(key);
                if (this._rfedHello?.link === link) this._rfedHello = null;
                // No answer to a Distro Sync sent on this link can come now:
                // each one still open is decided lost, and what it carried
                // stays owed (lib/distro_upload.js cut(); _uploadOwed). It
                // goes on the next coming-up.
                this._distroUploads.cut("rfed.link closed before the node answered it", link);
                // Only this link's own attempt: a late close of a link
                // disconnect() dropped (one still establishing is not closed
                // by it, and fails on its own timeout) must not touch the
                // newer attempt: forgetting it lets the next re-drive start a
                // second link beside it, and its state is not this link's.
                // disconnect() cleared all three itself.
                const own = this._rfedLinkPromises.get(key) === promise;
                if (own) {
                    // The subscriptions this connection asked or the hello
                    // listed are the next hello's to say again (§3.2).
                    this._rfedSubscriptionPromises.clear();
                    this._rfedLinkPromises.delete(key);
                    this._rfedLinkState.set(key, ready ? RFED_LINK_IDLE : RFED_LINK_FAILED);
                }
                if (!ready) {
                    reject(new Error(established
                        ? `RFed ${key} link closed before the node accepted its hello`
                        : `RFed ${key} link closed before establishment`));
                    // This connection's own attempt: what its failure means
                    // for the backup (at home, home down unless the hello
                    // was answered: RFed.md §7.3, _rfedOpening).
                    if (own) opening.failed({ established, hello: said });
                }
                // Closed because home went quiet (_rfedRelinkIfQuiet): home
                // is linked again now, once, and the new link is marked.
                else if (this._rfedRelinkAfterClose === link) {
                    this._rfedRelinkAfterClose = null;
                    this._rfedRelinkNext = true;
                    if (!this._redriveRfedLink(key, "home went quiet")) this._rfedRelinkNext = false;
                }
                // A persistent link that was up and closed under us is
                // re-opened once (RFED_PERSISTENT_KEYS). Not one that
                // disconnect() already dropped from _rfedLinks.
                else if (current && RFED_PERSISTENT_KEYS.includes(key)) this._onRfedLinkClosed(key, link);
            });
        });
        this._rfedLinkPromises.set(key, promise);
        // Background work (the status dot's pulse) until the node accepts
        // its hello or it fails.
        this.busyWith("sync", () => promise).catch(() => {});
        // The attempt's link, for a switch of the node in use while it is
        // still coming up (_rfedRetarget).
        promise.link = link;
        return promise;
    },

    /**
     * `/hello [active, since]` on `link` (RFed.md §3.2), as its opening says
     * (_rfedOpenings; app-links set_hello): `[true, nil]`, this device asks
     * the node to serve it; `[false, nil]`, its registration there is kept
     * silent, the backup registration (§7.1); `[true, since]`, the hello
     * that activates the backup registration (`sinceFrom`: the home node),
     * with the seconds since this device last heard from home (§7.3,
     * BackupState.since). Resolves, never rejects, with the answer read
     * (lib/rfed.js readHello), or unanswered when the request failed by its
     * own events or the link closed first.
     */
    async _sayHello(link) {
        const opening = this._rfedOpenings.get(link);
        const active = opening?.active ?? true;
        // Counted now, as the hello goes: the backup queues what arrived no
        // earlier than `since` seconds before it (§7.2).
        const since = opening?.sinceFrom ? this._backup.since(opening.sinceFrom) : null;
        try {
            const { data } = await link.request(Rfed.PATH.HELLO, msgpack.raw(Rfed.hello(active, since))).response;
            this._heardOn(link);
            return Rfed.readHello(data);
        } catch (e) {
            return Rfed.unanswered(e.message);
        }
    },

    /**
     * Say the hello again on the link `link` that is up (`trigger`): the
     * page came back (_onPageResume), or the last accepted hello on it is a
     * day old or more before a request (RFED_HELLO_RENEW_MS, _rfedRequest;
     * RFed.md §10). Its answer, accepted, is taken as any hello's is
     * (_takeHello); refused, or not answered, the link is closed, as a
     * refused hello closes a new link (§3.1). Resolves with the answer read.
     */
    async _rfedHelloAgain(link, trigger) {
        // One at a time on a link: a second asked while one is on its way
        // is that one.
        const pending = this._rfedHelloAgainInFlight;
        if (pending?.link === link) return pending.hello;
        const asked = { link, hello: this._sayHello(link) };
        this._rfedHelloAgainInFlight = asked;
        let hello;
        try {
            hello = await asked.hello;
        } finally {
            if (this._rfedHelloAgainInFlight === asked) this._rfedHelloAgainInFlight = null;
        }
        if (this._rfedLinks.get("link") !== link || link.state !== LinkState.ACTIVE) return hello;
        if (!hello.ok) {
            console.warn(`[retichat] RFed hello again (${trigger}) not accepted (${Rfed.describe(hello)}) — the link is closed; the next event opens the next`);
            this._rfedReopenArmed.delete("link");
            link.close();
            return hello;
        }
        console.log(`[retichat] RFed hello again (${trigger}) accepted`);
        this._takeHello(link, hello, false);
        return hello;
    },

    /** Something is bound to the persistent link `key`: rfed.link is the
     *  device's one link at its node for everything (RFed.md §3), held
     *  while a node is configured: the node pushes on it what arrives for
     *  the device's channels, its Distro and its own address (§3.4). */
    _rfedPersistentBound(key) {
        return key === "link" && !!this._cfg?.rfedNodeHash;
    },

    /**
     * The node accepted the hello on a new rfed.link (a new generation).
     * Its re-open is armed again (app-links: reconnect_armed on each
     * ACTIVE), and the hello's answer is taken (_takeHello): the run that
     * follows it brings the node and this device in step, pulls what waits,
     * and, the link having come up, sends what the distro is owed.
     */
    _onRfedLinkEstablished(key, link, hello) {
        this._rfedReopenArmed.add(key);
        ++this._rfedLinkGeneration;
        this._takeHello(link, hello, true);
    },

    /**
     * An accepted hello on `link` (RFed.md §3.2): recorded (its VIP cost,
     * its time), and what follows it run, one run at a time (a hello
     * accepted while one runs waits for it to end, the newest only: iOS
     * RfedHello). `comingUp`: it is the hello of a new link, after whose
     * Distro step what the distro is owed goes (_sendDistroOutbox).
     */
    _takeHello(link, hello, comingUp) {
        this._rfedHello = { link, answer: hello, at: Date.now() };
        if (this._rfedForgetting) {
            // Nothing is registered again at a node this device is telling
            // to forget it (_forgetAtNode).
            console.log(`[retichat] RFed hello accepted while this device tells the node to forget it (${this._rfedForgetting}): nothing follows it`);
            return;
        }
        // RFed.md §7.3 (item 25): the first hello home accepts on a
        // connection asks it for a backup node, when one is wanted.
        if (!this._rfedUsing && !this._homeAnswered) {
            this._homeAnswered = true;
            this._askHomeForBackup("the first hello home accepted").catch((e) => console.warn(`[retichat] 🛟 /backup: ${e.message}`));
        }
        if (this._rfedHelloRun) {
            const parked = this._rfedHelloParked;
            this._rfedHelloParked = { link, hello, comingUp: comingUp || !!parked?.comingUp };
            return;
        }
        const run = (async () => {
            let next = { link, hello, comingUp };
            while (next) {
                try {
                    // A hello home accepted while the backup is activated:
                    // the switch back goes first, so what waits at the
                    // backup is in before home's differences are reckoned
                    // (RFed.md §7.3; DESIGN_PRINCIPLES §5).
                    await this._backupBeforeRun(next.link);
                    await this._runAfterHello(next.link, next.hello, next.comingUp);
                } catch (e) {
                    console.error(`[retichat] The run after RFed's hello failed: ${e?.message ?? e}`);
                }
                next = this._rfedHelloParked;
                this._rfedHelloParked = null;
            }
            // The backup in step after the run that follows a hello at
            // home (the plan's §7): when what it holds differs, or the hello
            // that brought it in step is a day old.
            this._backupInStep("after the run that follows a hello at home");
        })();
        this._rfedHelloRun = run;
        run.finally(() => { if (this._rfedHelloRun === run) this._rfedHelloRun = null; });
        this.busyWith("sync", () => run).catch(() => {});
    },

    /**
     * This device's own registrations at its node, from its own stores
     * (RFed.md §3.2): its channels there, each with its wake flag, false (a
     * browser is never woken: no bridge, no wake address, the plan's §6);
     * its Distro Address, when it holds a Distro; no relays.
     */
    _rfedOwn() {
        return {
            channels: ChannelStore.getAll()
                .filter(ch => ch.isSubscribed)
                .map(ch => [ch.channelHash, false]),
            distros: DistroManager.has ? [DistroManager.lxmfDeliveryHash] : [],
            relays: [],
        };
    },

    /**
     * What follows a hello the node accepted (RFed.md §3.2): the device
     * compares the answer's lists with its own (_rfedOwn) and sends only
     * the differences, then pulls what waits that it still wants, in James's
     * order (2026-11-05: "distro and propagation should be first"; iOS and
     * Android RfedHello):
     *   1. the Distro: a registration under a Distro this device no longer
     *      holds removed; its own registered when the node lists none, and
     *      its announce handed in by §5.2's rules (_distroAtHello); then its
     *      queue (/distro/pull), so a sibling's join or leave of a channel
     *      is applied before any channel is subscribed again
     *      (DESIGN_PRINCIPLES §5); on a new link, then, what the distro is
     *      owed, as Distro Sync (_sendDistroOutbox);
     *   2. the relays: one the node lists that this device does not have
     *      (a browser has none) removed;
     *   3. LXMF: fetched with LXMF's own /get when the answer says messages
     *      are held for the Device Address (position 5);
     *   4. the channels, their differences reckoned now, after the Distro's
     *      queue: /channel/unsubscribe what this device left, then
     *      /channel/subscribe what the node lost, wake false, then
     *      /channel/pull what waits, page after page up to
     *      RFED_HELLO_PULL_PAGES.
     * Every step is said, and none waits on a clock: each request has its
     * own bound. The run ends early when its link goes.
     */
    async _runAfterHello(link, hello, comingUp) {
        const gone = () => !!this._rfedForgetting || this._rfedLinks.get("link") !== link || link.state !== LinkState.ACTIVE;
        const moved = ChannelStore.moveToNode(this._cfg.rfedNodeHash);
        if (moved) console.log(`[retichat] 📡 ${moved} channel(s) joined at another RFed node moved to ${this._cfg.rfedNodeHash.slice(0,8)}: this hello's run subscribes them here`);
        const first = Rfed.afterHello(this._rfedOwn(), hello);
        console.log(`[retichat] RFed hello: ${Rfed.afterHelloSummary(first)}`);
        // The hello is the truth of what the node holds: what it lists as
        // this device has it is subscribed for this link, not asked again
        // (_ensureChannelSubscribed); a subscription asked on this link
        // before it is the channel step's to ask again if the hello does not
        // list it.
        this._rfedSubscriptionPromises.clear();
        for (const [channel, wake] of hello.channels) {
            // Only a channel this device has: one it left is unsubscribed
            // below, and joined again it must be asked anew.
            if (wake === false && ChannelStore.getByHash(channel)) this._rfedSubscriptionPromises.set(channel, Promise.resolve());
        }

        // 1. The Distro, then its queue.
        for (const distro of first.unregisterDistros) {
            if (gone()) return;
            await this._unregisterDistroAt(distro, "the node lists a registration under it that this device no longer holds");
        }
        if (DistroManager.has && !gone()) await this._distroAtHello(hello, first);
        if (first.pullDistros && !gone()) {
            const got = await this._pullDistroMessages();
            console.log(`[retichat] RFed hello: ${got.length} Distro message(s) pulled`);
        }
        if (comingUp && !gone()) await this._sendDistroOutbox(link, "hello");

        // 2. The relays this device does not have.
        for (const [wake, bridge] of first.unregisterRelays) {
            if (gone()) return;
            const read = await this._rfedAsk(Rfed.PATH.NOTIFY_UNREGISTER, Rfed.notifyUnregister(wake, bridge));
            console.log(`[retichat] RFed hello: a relay listed for this device (${wake.slice(0,8)}), which a browser does not have: ${read.ok ? "removed" : `not removed (${Rfed.describe(read)})`}`);
        }

        // 3. LXMF, held for the Device Address at the node (§8): LXMF's own
        //    /get on the propagation link.
        if (first.fetchLxmf && !gone()) await this._fetchPropagatedMessages();

        // 4. The channels, reckoned now: the Distro's queue may have changed them.
        if (gone()) return;
        const now = Rfed.afterHello(this._rfedOwn(), hello);
        // One left during the run (a sibling's leave from the Distro's
        // queue) was unsubscribed by that leave (_leaveChannelHere).
        for (const channel of now.unsubscribe.filter((c) => first.unsubscribe.includes(c))) {
            if (gone()) return;
            const read = await this._rfedAsk(Rfed.PATH.CHANNEL_UNSUBSCRIBE, Rfed.channelUnsubscribe(channel));
            console.log(`[retichat] 📡 RFed hello: a channel ${channel.slice(0,8)} listed here, left on this device: ${read.ok ? "unsubscribed" : `not unsubscribed (${Rfed.describe(read)})`}`);
        }
        for (const [channel] of now.subscribe) {
            if (gone()) return;
            const ch = ChannelStore.getByHash(channel);
            if (!ch) continue;
            // One subscribed during the run (a sibling's join from the
            // Distro's queue, the user's open) is that subscription.
            await this._ensureChannelSubscribed(ch).catch(e =>
                console.warn(`[retichat] 📡 RFed hello: #${ch.channelName} not subscribed: ${e.message}`));
        }
        for (const channel of now.pullChannels) {
            if (gone()) return;
            const ch = ChannelStore.getByHash(channel);
            if (!ch) continue;
            await this._pullListedChannel(ch);
        }
    },

    /**
     * A persistent link that had been established closed, and it was the
     * current one. Re-open it once when the close was not ours (TIMEOUT or
     * DESTINATION_CLOSED), this tab holds the identity, something is bound
     * to it, and its re-open is armed; the flag is consumed. See
     * RFED_PERSISTENT_KEYS.
     */
    _onRfedLinkClosed(key, link) {
        const reason = link.closeReason;
        const hex = link.idHex?.slice(0, 12) ?? "?";
        if (reason?.code === "timeout") {
            // Keepalives should keep an idle link up; a TIMEOUT close is
            // the defect of 2026-09-29, which the re-open must not hide.
            console.error(`[retichat] RFed ${key} link ${hex} timed out (keepalive)`);
        }
        if (!reason || reason.byThisEnd) {
            // Ours: disconnect() (another tab took over), a hello the node
            // did not accept, or a request refused no_identity or no_hello.
            // Re-armed only by a new explicit event.
            this._rfedReopenArmed.delete(key);
            console.log(`[retichat] RFed ${key} link ${hex} closed by this client — not re-opened`);
            return;
        }
        if (!this._endpoint || !ActiveTab.held) return;
        if (!this._rfedPersistentBound(key)) {
            console.log(`[retichat] RFed ${key} link ${hex} closed; nothing is bound to it, so it is not re-opened`);
            return;
        }
        if (!this._rfedReopenArmed.has(key)) {
            console.log(`[retichat] RFed ${key} link ${hex} closed; its re-open is not armed — waiting for the next announce or page resume`);
            return;
        }
        this._rfedReopenArmed.delete(key);
        console.log(`[retichat] 🔁 RFed ${key} link ${hex} closed under us (${reason ? `${reason.code}: ${reason.reason}` : "no reason"}) — re-opening it once`);
        this._redriveRfedLink(key, "close");
    },

    /**
     * One attempt at the persistent link `key`, on an event: its close, an
     * announce that re-drives a parked re-open, or the page coming back. Not
     * while it is up, STALE (its keepalive watchdog decides) or coming up,
     * and only when this tab holds the identity and something is bound to
     * it. An attempt that closes before establishment is parked for the
     * service's next announce (_rfedDeferUntilAnnounce); nothing re-tries it
     * on a clock (DESIGN_PRINCIPLES §3). While the exchange is down nothing
     * starts (_exchangeIsDown): the exchange's return is the event then
     * (_followExchange). Returns whether it started one.
     */
    _redriveRfedLink(key, trigger) {
        // Why an announce did not link (it is the event that must, James
        // 2026-12-01): said, so a link left down says why.
        const declined = (why) => {
            if (trigger === "announce") console.log(`[retichat] 🔗 rfed.${key} announced, and its link is not opened: ${why}`);
            else if (trigger === "home went quiet") console.warn(`[retichat] 🔗 Home went quiet, and its rfed.${key} is not linked again: ${why}`);
            return false;
        };
        if (!this._endpoint) return declined("this session is not connected");
        if (!ActiveTab.held) return declined("this session does not hold the identity's lock (another tab or session is active)");
        if (!this._rfedPersistentBound(key)) return declined("no RFed node is configured");
        const held = this._rfedLinks.get(key);
        if (held?.state === LinkState.ACTIVE) return false;
        if (this._rfedLinkPromises.has(key)) return declined(held ? `the held link is ${held.state}, and its keepalive decides` : "a link to the node is being opened");
        if (this._exchangeIsDown()) {
            console.log(`[retichat] RFed ${key} link is down, and so is the exchange — its return re-drives the link (${trigger})`);
            return false;
        }
        console.log(`[retichat] 🔗 RFed ${key} link is down — re-driving it (${trigger})`);
        Promise.resolve()
            .then(() => this._ensureRfedLink())
            .catch((e) => {
                console.warn(`[retichat] RFed ${key} link re-open failed: ${e.message}`);
                if (this._rfedLinkState.get(key) === RFED_LINK_FAILED) {
                    this._rfedDeferUntilAnnounce(key, `rfed.${key} re-open`, () => this._redriveRfedLink(key, "announce"));
                }
            });
        return true;
    },

    /**
     * A refusal that ends the link's standing at the node (RFed.md §3.1):
     * `no_identity`, the node knows no caller on it; `no_hello`, it holds no
     * accepted hello for it. The link is closed (_closeRefusedRfedLink), so
     * the next one identifies and says hello; any other reading is left to
     * its caller. `what` names the request in the log. Returns whether it
     * closed the link.
     */
    _rfedRefusalClosesLink(read, what) {
        if (!Rfed.isRefused(read, Rfed.REASON.NO_IDENTITY) && !Rfed.isRefused(read, Rfed.REASON.NO_HELLO)) return false;
        this._closeRefusedRfedLink("link", `${what} refused ${read.reason}`);
        return true;
    },

    /**
     * A request refused `no_identity` or `no_hello` (_rfedRefusalClosesLink):
     * tear down the link it came on, so the next one identifies and says
     * hello afresh (RFed.md §3.1). The close is ours (INITIATOR_CLOSED), so
     * nothing re-opens it, and its re-open is disarmed: the next link comes
     * from the next request or explicit event, never from this close, or a
     * refusal that repeats would be an establish, refuse, close loop
     * (DESIGN_PRINCIPLES §3).
     */
    _closeRefusedRfedLink(key, what) {
        this._rfedReopenArmed.delete(key);
        const link = this._rfedLinks.get(key);
        if (!link) return;
        console.warn(`[retichat] ${what}: tearing down the ${key} link — the next link identifies and says hello`);
        link.close();
    },

    /**
     * A push from the node on rfed.link (RFed.md §3.4): a request on the
     * device's link, whose answer is the node's proof of delivery, so it
     * says what actually happened (lib/rfed.js answerPush): `[true]` when
     * this device now holds the item (stored, or held already: an item can
     * come twice, and is known by its hash), `[false, "failed"]` when it
     * could not keep it, `[false, "invalid"]` when the data is not the
     * standard's form, which is not handed on, or the path is no push of
     * the standard's. The two pushes:
     *   - `/channel/delivery [channel, post]`: a post, handled as the
     *     channel's wire form `channel | post` (_handleChannelPacket);
     *   - `/lxmf/delivery bin`: one LXMF message, `dest(16) | encrypted`,
     *     for this device's Distro (_handleDistroBlob) or for its own
     *     address (_onPropagatedPush, answered once the older ratchets
     *     were tried, when they had to be); one for neither is not kept.
     */
    /** Answers the node's two pushes on `link` (RFed.md §3.4): each request
     *  to /channel/delivery or /lxmf/delivery is _onRfedLinkPush's. A
     *  request on any other path gets no answer (a link answers only the
     *  paths it serves, lib/reticulum), which the node reads as not
     *  delivered (§3.4: "no answer within Reticulum's own request
     *  timeout"); a node of this standard sends no other. */
    _servePushes(link) {
        for (const path of [Rfed.PATH.CHANNEL_DELIVERY, Rfed.PATH.LXMF_DELIVERY]) {
            link.handle(path, (request) => this._onRfedLinkPush(link, path, request.data))
                .catch((e) => console.warn(`[retichat] rfed.link: ${path} could not be served: ${e.message}`));
        }
    },

    /** A push from the node on `link` (RFed.md §3.4): its answer, the node's
     *  proof of delivery, says what actually happened (lib/rfed.js
     *  answerPush). */
    _onRfedLinkPush(link, path, data) {
        this._heardOn(link);
        console.log(`[retichat] rfed.link push ${path} bytes=${data?.length ?? "?"}`);
        const answer = Rfed.answerPush(path, data, async (pushed, item) => {
            if (pushed === Rfed.PATH.CHANNEL_DELIVERY) {
                const { channel, post } = Rfed.readChannelDelivery(item);
                return (await this._handleChannelPacket(Buffer.concat([channel, post]))) === true;
            }
            const message = Rfed.readLxmfDelivery(item);
            const destHex = message.subarray(0, 16).toString("hex");
            if (DistroManager.has && destHex === DistroManager.lxmfDeliveryHash) {
                Harness.event("distro-link-push", { bytes: message.length });
                return (await this._handleDistroBlob(message.subarray(0, 16), message)) === true;
            }
            if (this._lxmf && destHex === this._lxmf.addressHex) {
                Harness.event("propagated-link-push", { bytes: message.length });
                // lib/lxmf takes it as a fetched message, and holds it so the
                // next /get purges it unread (LXMF_BEHAVIOUR.md §7.5).
                const [held] = await this._lxmf.answerPush(message);
                return held === true;
            }
            console.log(`[retichat] rfed.link /lxmf/delivery for ${destHex.slice(0, 12)}, neither this device's address nor its distro's — not kept`);
            return false;
        });
        if (answer === Rfed.PUSH_INVALID) {
            console.warn(`[retichat] rfed.link push ${path} not in the standard's form — answered invalid`);
        }
        return answer;
    },

    /** True once the node has announced `rfed.link` as a node of version 3. */
    _rfedLinkAvailable() {
        return this._rfedServiceReady.has("link");
    },

    /**
     * A request `path` with `packedValue` (one msgpack value, lib/rfed.js)
     * on the device's rfed.link (RFed.md §3.3), once the node's announce is
     * heard and its hello accepted (_ensureRfedLink): an event, not a
     * timer. When the hello on the link that is up is a day old or more,
     * it is said again first (RFED_HELLO_RENEW_MS, §10). Resolves with the
     * answer as the link decodes it, for lib/rfed.js to read; rejects when
     * the link or the request failed by its own events.
     */
    async _rfedRequest(path, packedValue) {
        const link = await this._rfedLinkFor(path);
        const startedAt = Date.now();
        // The request's own wait (RETICULUM_BEHAVIOUR.md §9.3: six round
        // trips and 11.25 s for the response to begin): it stops once a
        // response Resource starts to come (a /distro/pull page of photos
        // takes far longer), and a failed transfer or a closed link fails
        // the request at once.
        try {
            const { data } = await link.request(path, msgpack.raw(packedValue)).response;
            this._heardOn(link);
            console.log(`[retichat] ${path} answered in ${Date.now() - startedAt}ms`);
            this._rfedAnsweredOn?.(link, path);
            return data;
        } catch (e) {
            // Home gone quiet: its held link is linked again (not this request).
            if (e?.code === "timeout") this._rfedRelinkIfQuiet?.(link, path);
            throw new Error(`${path}: ${e.message} (rtt=${rttMs(link)}ms)`);
        }
    },

    /**
     * Home went quiet (the old client's rule, James 2026-11-30: "Yes, fix
     * them"): a request on home's held rfed.link got no answer within its own
     * wait (only that failure: not a closed link, a lost packet or a failed
     * transfer). Then, when `link` is home's held link (not the backup's
     * while it serves, not one the device let go of): it is closed, and home
     * is linked again at once, once, on that event, with no timer (once the
     * close is done, in the link's close handler). The request is not sent
     * again: its caller gets the failure as before, and the next event or
     * action uses the new link, which says its hello as every new link does.
     * The new link is marked (_rfedRelinked): while it is, an unanswered
     * request on it is only a failure, with no further relink, and an
     * unanswered hello on it means home is down (the backup path, RFed.md
     * §7.3, _rfedOpening). An answer to any request on it other than its
     * hello clears the mark (_rfedAnsweredOn).
     */
    _rfedRelinkIfQuiet(link, path) {
        const home = this._cfg?.rfedNodeHash ?? "";
        if (!home || this._rfedLinks.get("link") !== link || this._rfedNodeInUse() !== home) return;
        const hex = link.idHex?.slice(0, 12) ?? "?";
        if (this._rfedRelinked.has(link)) {
            console.warn(`[retichat] 🔗 ${path} got no answer on home's rfed.link ${hex}, linked again after a silence: no further relink until it answers`);
            return;
        }
        if (this._rfedRelinkAfterClose) return;
        console.warn(`[retichat] 🔁 Home went quiet: ${path} got no answer on its rfed.link ${hex} within its wait — the link is closed, and home is linked again once`);
        this._rfedRelinkAfterClose = link;
        this._rfedReopenArmed.delete("link");
        link.close();
    },

    /** An answer on `link` to a request other than its hello: a link marked
     *  after a silence (_rfedRelinkIfQuiet) is marked no more. */
    _rfedAnsweredOn(link, path) {
        if (!this._rfedRelinked.has(link)) return;
        this._rfedRelinked.delete(link);
        console.log(`[retichat] 🔗 Home answered ${path} on the rfed.link linked again after a silence: its mark is cleared`);
    },

    /**
     * The rfed.link a request on `path` goes on: once the node's announce is
     * heard (an event, not a timer), the link that is up with its hello
     * accepted, or a new one (_ensureRfedLink). When the hello on it is a
     * day old or more, it is said again first, and the request goes after
     * its answer (RFED_HELLO_RENEW_MS, RFed.md §10); a renewal not accepted
     * closed the link, and rejects.
     */
    async _rfedLinkFor(path) {
        if (!this._rfedLinkAvailable()) {
            await this._waitForRfedService(["link"]);
        }
        const link = await this._ensureRfedLink();
        if (this._rfedHello?.link === link && Date.now() - this._rfedHello.at >= RFED_HELLO_RENEW_MS) {
            const hello = await this._rfedHelloAgain(link, `the last hello is a day old, before ${path}`);
            if (!hello.ok) throw new Error(`${path}: the hello before it was not accepted (${Rfed.describe(hello)})`);
        }
        return link;
    },

    /** The stamp cost of a post at the node (RFed.md §4.2): a VIP's own,
     *  from the last accepted hello (§3.2, 0: no stamp asked), else the cost
     *  its announce gives (§2); null when neither says one. */
    _rfedPostCost() {
        return this._rfedHello?.answer?.vipCost ?? this._rfedNode?.cost ?? null;
    },

    /** Ask the network for the node's rfed.link announce (RFed.md §4.2): a
     *  post refused `stamp_invalid` may have met a cost the node has
     *  changed. The announce that answers is read as any is
     *  (_onRfedLinkAnnounce). */
    _askRfedAnnounce(why) {
        if (!this._endpoint || !this._cfg?.rfedNodeHash) return;
        const hash = Rfed.linkAddress(this._rfedNodeInUse());
        try {
            this._requestPath(hash);
            console.log(`[retichat] Path request sent for rfed.link ${hash.slice(0,12)}... (${why})`);
        } catch (e) {
            console.warn(`[retichat] Path request for rfed.link failed: ${e.message}`);
        }
    },

    /**
     * A request whose answer is `[true]` when accepted (RFed.md §3.3), read
     * (lib/rfed.js readAccepted). Never rejects: no answer reads as
     * unanswered. A refusal `no_identity` or `no_hello` closes the link
     * (_rfedRefusalClosesLink).
     */
    async _rfedAsk(path, packedValue) {
        let answer;
        try {
            answer = await this._rfedRequest(path, packedValue);
        } catch (e) {
            return Rfed.unanswered(e.message);
        }
        const read = Rfed.readAccepted(answer);
        this._rfedRefusalClosesLink(read, path);
        return read;
    },

    /** Check if an announce is from our configured RFed node and store its pub key. */
    _catchRfedNodeAnnounce(event) {
        if (!event.announce.identity || !this._cfg.rfedNodeHash) return;
        const idHash = event.announce.identity.hashHex ?? "";
        if (idHash !== this._cfg.rfedNodeHash) return;
        const pk = toHex(event.announce.publicKey);
        if (pk && pk !== this._cfg.rfedNodePubKey) {
            this._cfg.rfedNodePubKey = pk;
            sSet("rfedNodePubKey", pk);
            console.log(`[retichat] 📡 Learned RFed node pub key from announce: ${pk.slice(0,12)}...`);
        }
        this._requestRfedServicePaths();
    },

    /**
     * Tell the home node this device gives up to forget it (RFed.md §3.6,
     * §7.3): the user chose another node in Settings, or the identity is
     * removed (`why`). Given up for another node (`pull`), what waits there
     * is pulled first (the plan's §7: "Today's change of home sends /forget
     * without the pull: the pull is added"): a hello, active as it is
     * there, and the pulls of what its answer lists (_pullListedHere); then
     * `/forget`, which ends everything this device has registered there at
     * once. The identity removed pulls nothing. Sent on the held link at
     * home: the one that is up, or one opened for it when home's announce is
     * heard in this connection; with neither, nothing waits for one: the
     * node is not told, and the log says so. While the backup is the node in
     * use, home gets a link of its own (_giveUpNode). Resolves, never
     * rejects, with whether the node answered `[true]`. It takes the place
     * of today's /notify/clear (the plan's §3.6), which this client never
     * sent.
     */
    async _forgetAtNode(why, pull = true) {
        if (!this._endpoint || !this._cfg?.rfedNodeHash || !IdMgr.has) return false;
        const home = this._cfg.rfedNodeHash;
        if (this._rfedNodeInUse() !== home) return this._giveUpNode(home, why, { active: true, pull });
        if (!this._rfedCarrier() && !this._rfedLinkAvailable()) {
            console.warn(`[retichat] /forget (${why}): no link to the RFed node ${home.slice(0,8)} and its announce not heard: not told`);
            return false;
        }
        // From now on no hello's run registers anything again there
        // (_takeHello, _runAfterHello): the connection is about to stop.
        this._rfedForgetting = why;
        if (pull) {
            // The hello whose answer lists what waits: said again on the link
            // that is up; a link opened for this said its own as it came up.
            let hello = null;
            const up = this._rfedCarrier();
            if (up) {
                hello = await this._rfedHelloAgain(up, why);
            } else {
                try {
                    const link = await this._rfedLinkFor(Rfed.PATH.FORGET);
                    hello = this._rfedHello?.link === link ? this._rfedHello.answer : await this._rfedHelloAgain(link, why);
                } catch (e) {
                    console.warn(`[retichat] /forget (${why}): nothing pulled first, no link to the RFed node (${e.message})`);
                }
            }
            if (hello?.ok) await this._pullListedHere(hello);
        }
        const read = await this._rfedAsk(Rfed.PATH.FORGET, Rfed.nothing());
        console.log(`[retichat] /forget at the RFed node ${home.slice(0,8)} (${why}): ${read.ok ? "forgotten" : `not answered true (${Rfed.describe(read)})`}`);
        return read.ok;
    },

    /**
     * What `hello`, said on the held link, lists as waiting at the node in
     * use (RFed.md §3.2), pulled on that link as the run after a hello
     * pulls it, in its order: the Distros' queue (_pullDistroMessages), LXMF
     * when this device's propagation link is up (_fetchPropagatedMessages),
     * then each listed channel this device holds (_pullListedChannel). For
     * a node given up (_forgetAtNode), whose hello no run follows. Never
     * rejects: each pull says its own failure.
     */
    async _pullListedHere(hello) {
        const after = Rfed.afterHello(this._rfedOwn(), hello);
        if (after.pullDistros) await this._pullDistroMessages();
        if (after.fetchLxmf) await this._fetchPropagatedMessages();
        for (const channel of after.pullChannels) {
            const ch = ChannelStore.getByHash(channel);
            if (ch) await this._pullListedChannel(ch);
        }
    },

    // ── Backup (RFed.md §7; the plan's §7; "Backup" at the top) ────────────

    /** The node the device's held rfed.link goes to (RFed.md §7.3): its
     *  home node (Settings' RFed node), or its backup node while the backup
     *  is activated and home cannot be linked (_rfedUsing). */
    _rfedNodeInUse() {
        return this._rfedUsing ?? this._cfg?.rfedNodeHash ?? "";
    },

    /**
     * This device's backup node (RFed.md §7.3): with "Automatic backup node"
     * on (the default), the node the home node named (_askHomeForBackup),
     * kept (BackupState.auto) until the user changes the home node or the
     * backup, or it answers `no_backup`; with it off, the user's choice;
     * never home; none (null) while backup is off or none is named yet.
     */
    _backupNode() {
        return this._backup.node(this._cfg?.rfedNodeHash ?? "");
    },

    /**
     * Ask the home node which node to use as the backup (`/backup`, RFed.md
     * §7.2, §7.3, item 25; James, 2026-11-25: "Have the phone query the RFed
     * node for a backup node", which the standard reads for every device),
     * when backup and "Automatic backup node" are on, no node is named and
     * home is the node in use: at the first hello home accepts on a
     * connection (_takeHello); a change in Settings reconnects. One request
     * at a time; after one that names none or fails, home is asked again at
     * the next connection. The answer names a link address: the node is
     * taken (_takeNamedBackup) once its announce is heard, at once when it
     * was, else when the path request asked here brings it (_onNodeHeard).
     */
    async _askHomeForBackup(why) {
        if (!this._backup.on || !this._backup.automatic || this._backup.auto || this._rfedUsing || this._backupAsking) return;
        const home = this._cfg?.rfedNodeHash ?? "";
        if (!home) return;
        this._backupAsking = true;
        let read;
        try {
            read = Rfed.readBackup(await this._rfedRequest(Rfed.PATH.BACKUP, Rfed.nothing()));
        } catch (e) {
            read = Rfed.unanswered(e.message);
        } finally {
            this._backupAsking = false;
        }
        if (home !== this._cfg?.rfedNodeHash) return;
        if (!read.ok) {
            this._rfedRefusalClosesLink(read, Rfed.PATH.BACKUP);
            console.warn(`[retichat] 🛟 The home node ${home.slice(0,8)} named no backup node (${Rfed.describe(read)}; ${why}): it is asked again at the next connection`);
            return;
        }
        if (!read.link) {
            console.log(`[retichat] 🛟 The home node ${home.slice(0,8)} has no node to name as the backup (${why}): it is asked again at the next connection`);
            Harness.event("rfed-backup-named", { node: null });
            return;
        }
        this._backupNamed = read.link;
        const heard = this._nodesHeard.find((entry) => Rfed.linkAddress(entry.node) === read.link);
        if (heard) {
            this._takeNamedBackup(heard);
            return;
        }
        try {
            this._requestPath(read.link);
            console.log(`[retichat] 🛟 The home node ${home.slice(0,8)} named the backup node at rfed.link ${read.link.slice(0,12)}...: its announce is asked for`);
        } catch (e) {
            console.warn(`[retichat] Path request for the named backup node's rfed.link failed: ${e.message}`);
        }
    },

    /**
     * The node the home node named, its announce heard (a NodesHeard
     * entry): the backup from now on (BackupState.setAuto) when it is of
     * version 3, takes backups, is not home and did not answer `no_backup`
     * on this connection; then brought in step.
     */
    _takeNamedBackup(entry) {
        this._backupNamed = null;
        const home = this._cfg?.rfedNodeHash ?? "";
        const refusal = !entry.usable ? `it is of version ${entry.announce?.version}`
            : !entry.backup ? "its announce says it takes no backups"
            : entry.node === home ? "it is the home node"
            : this._backupRefused.has(entry.node) ? "it answered no_backup on this connection"
            : null;
        if (refusal) {
            console.warn(`[retichat] 🛟 The node the home node named, ${entry.node.slice(0,8)}, is not the backup: ${refusal}`);
            return;
        }
        if (!this._backup.on || !this._backup.automatic || this._backup.auto) return;
        this._backup.setAuto(entry.node);
        if (entry.key) this._backup.setPublicKey(entry.node, entry.key);
        console.log(`[retichat] 🛟 Backup node named by the home node: "${entry.name}" ${entry.node.slice(0,8)}, ${entry.hops ?? "?"} hop(s) away (RFed.md §7.3)`);
        Harness.event("rfed-backup-chosen", { node: entry.node.slice(0, 8), hops: entry.hops });
        this._tellBackupState();
        this._backupInStep("the home node named the backup node");
    },

    /** The backup node in use at a start (connect; RFed.md §7.3, the plan's
     *  §7): the backup while its registration is activated, so that a device
     *  whose home stays down keeps the backup it was using, and home is
     *  linked again once its announce is heard (_probeHome); null, home,
     *  otherwise. */
    _backupInUseAtStart() {
        const activated = this._backup.activated;
        if (!activated || activated !== this._backupNode()) return null;
        console.log(`[retichat] 🛟 The backup ${activated.slice(0,8)} is activated: it is the node in use until the home node answers again`);
        return activated;
    },

    /** What the page shows of the backup (App's Settings): backup on,
     *  "Automatic backup node", the node home named and the user's backup
     *  node, and the node in use when it is the backup. */
    backupState() {
        const home = this._cfg?.rfedNodeHash ?? "";
        return {
            on: this._backup.on,
            automatic: this._backup.automatic,
            chosen: this._backup.chosen,
            auto: this._backup.auto,
            node: this._backup.node(home),
            using: this._rfedUsing,
        };
    },

    /** The page's listeners are told the backup changed (the Settings line:
     *  which node is in use), as they are of a notice (_tellUser). */
    _tellBackupState() {
        this._onStatus.forEach(fn => fn(this._status));
    },

    /**
     * An RFed node's rfed.link announce, any node's (RFed.md §2, §7.3): kept
     * (NodesHeard) with its hops and key, for the node the home node names
     * as the backup and for the links to a node beside the held link. The home
     * node's key is kept as always (_catchRfedNodeAnnounce), and while the
     * backup is in use its announce links home again (_probeHome). The
     * backup node's key is kept across restarts (BackupState.publicKey), and
     * what waited for its announce goes on: the backup brought in step. The
     * announce of the node the home node named, while it is awaited, makes
     * it the backup (_takeNamedBackup).
     */
    _onNodeHeard(node, announce, event) {
        const usable = Rfed.nodeUsable(announce);
        const key = event.announce.publicKey ? toHex(event.announce.publicKey) : null;
        const known = this._nodesHeard.get(node);
        this._nodesHeard.hear(node, { announce, usable, hops: Number.isInteger(event.announce.hops) ? event.announce.hops : null, key, event });
        if (announce.backup) this._backupRefused.delete(node);
        if (node === this._cfg.rfedNodeHash) {
            if (!usable) return;
            if (this._rfedNodeInUse() !== node) this._catchRfedNodeAnnounce(event);
            // The plan's §7: home is linked again each time its announce is heard.
            if (this._rfedUsing) this._probeHome("the home node announced");
            return;
        }
        if (this._backupNamed && Rfed.linkAddress(node) === this._backupNamed && !this._backupNode()) {
            this._takeNamedBackup(this._nodesHeard.get(node));
        }
        if (!usable) return;
        if (!known) console.log(`[retichat] 🛟 RFed node "${announce.name}" ${node.slice(0,8)} heard, ${event.announce.hops ?? "?"} hop(s) away${announce.backup ? ", takes backups" : ""}`);
        const backup = this._backupNode();
        if (node === backup) {
            if (key) this._backup.setPublicKey(node, key);
            const waits = this._backupInStepWaits;
            this._backupInStepWaits = null;
            if (waits) this._backupInStep(`${waits}; its announce heard`);
            return;
        }
    },

    /**
     * The opening of the held link `link` at the node in use (RFed.md §3.1,
     * §7.3; app-links set_hello, LinkOpening): the hello it says, kept in
     * _rfedOpenings for _sayHello — active, with `since` only when it
     * activates the backup registration (`sinceFrom` home: the seconds
     * since this device last heard from home, counted as the hello goes) —
     * and what its outcome means for the backup. At home every answer and
     * push on it is this device hearing from home (_heardHomeOn). At the
     * backup, its hello accepted activates the backup (_backupActivated),
     * and said again there it says nil. An attempt that ends with no hello
     * accepted is, at home, home down when nothing answered
     * (lib/rfed_backup.js homeIsDown: a refused hello is an answer, and a
     * link request this device's own exchange lost says nothing of home),
     * which switches over (_backupOver); at the backup, the held link goes
     * back to home, which the next event links (nothing is tried again on
     * its own failure: DESIGN_PRINCIPLES §3).
     */
    _rfedOpening(link) {
        const home = this._cfg?.rfedNodeHash ?? "";
        const node = this._rfedNodeInUse();
        const atHome = node === home;
        const hello = { node, active: true, sinceFrom: atHome || this._backup.activated === node ? null : home };
        this._rfedOpenings.set(link, hello);
        if (atHome) this._heardHomeOn(link);
        return {
            accepted: () => {
                if (atHome) return;
                hello.sinceFrom = null;
                this._backupActivated(node);
            },
            failed: ({ established, hello: said }) => {
                const why = !established ? "its link never came up"
                    : said ? `its hello was not accepted (${Rfed.describe(said)})` : "its link closed before its hello was answered";
                if (!atHome) {
                    console.warn(`[retichat] 🛟 The backup node ${node.slice(0,8)} could not be linked either (${why}): the held link goes back to the home node, which the next event links`);
                    this._rfedRetarget(null, `the backup could not be linked: ${why}`, { redrive: false });
                    return;
                }
                const answered = !!said && said.kind !== "unanswered";
                if (!homeIsDown({ answered, lostByExchange: link.closeReason?.code === "lost", exchangeDown: this._exchangeIsDown() })) return;
                // After the close's own task: the switch over opens the next link.
                Promise.resolve().then(() => this._backupOver(why));
            },
        };
    },

    /** Every answer and every push on `link`, a link to the home node, is
     *  this device hearing from home (the plan's §7): the time the `since`
     *  of a switch over counts from (BackupState.heardHome). */
    _heardHomeOn(link) {
        this._homeLinks.add(link);
    },

    /** An answer or a push came on `link`: this device heard from home when
     *  it is a link to home (_heardHomeOn). */
    _heardOn(link) {
        if (this._homeLinks.has(link)) this._backup.heardHome(this._cfg.rfedNodeHash);
    },

    /** The backup `node` accepted the held link's active hello (RFed.md
     *  §7.3): its registration is activated, kept so across restarts, and
     *  it is the node in use until home answers again. */
    _backupActivated(node) {
        if (this._backup.activated === node) return;
        this._backup.setActivated(node);
        console.warn(`[retichat] 🛟 The backup registration at ${node.slice(0,8)} is activated: that node serves this device until the home node answers again`);
        Harness.event("rfed-backup-activated", { node: node.slice(0, 8) });
        this._tellBackupState();
    },

    /**
     * Over (the plan's §7, RFed.md §7.3): the link to home could not be made
     * (`why`: it never came up, or closed before its hello was answered:
     * _rfedOpening), and a backup is known: home is down as the app sees
     * it. The held link goes to the backup (_rfedRetarget), with an active
     * hello and `since`, the seconds since this device last heard from home
     * (nil when the backup is activated already); once the backup accepts
     * it, it is recorded activated, and the whole run after a hello follows
     * there. With no backup known, nothing: the home node names one at the
     * first hello it accepts (_askHomeForBackup). Nothing while home came
     * back meanwhile, or another attempt at it runs.
     */
    _backupOver(why) {
        if (!this._endpoint || !ActiveTab.held || this._rfedForgetting || this._rfedUsing) return;
        if (this._rfedCarrier() || this._rfedLinkPromises.has("link")) return;
        const home = this._cfg.rfedNodeHash;
        const backup = this._backupNode();
        if (!backup) {
            console.warn(`[retichat] 🛟 The home node ${home.slice(0,8)} cannot be linked (${why}), and no backup node is known${this._backup.on ? "" : " (backup is off)"}`);
            return;
        }
        const heard = this._nodesHeard.get(backup);
        if (this._backupRefused.has(backup) || (heard && !heard.usable)) {
            console.warn(`[retichat] 🛟 The home node ${home.slice(0,8)} cannot be linked (${why}), and the backup node ${backup.slice(0,8)} ${heard && !heard.usable ? `is of version ${heard.announce?.version}` : "takes no backups"}: not used`);
            return;
        }
        const since = this._backup.activated === backup ? null : this._backup.since(home);
        // No time when none is known (it never heard from home), rather than nil or the epoch.
        console.warn(`[retichat] 🛟 The home node ${home.slice(0,8)} cannot be linked (${why}): the backup node ${backup.slice(0,8)} is used, with an active hello${since === null ? "" : ` (asking for what arrived in the last ${since} s, since home was last heard)`}`);
        Harness.event("rfed-backup-over", { home: home.slice(0, 8), backup: backup.slice(0, 8), since });
        this._rfedRetarget(backup, `home is down: ${why}`);
    },

    /**
     * The held link goes to `node` from now on (null: the home node), the
     * node in use (RFed.md §7.3): the switch over (to the backup), the
     * switch back, a backup that could not be linked, is of another version
     * or is given up (to home). What this connection held of the node it
     * leaves goes with it: its announce's reading, its hello, the
     * subscriptions its hello listed, LXMF's terms there; with
     * `propagation`, LXMF follows the node in use (_usePropagationOf). The
     * held link at the node left, up or coming up, is the held link no
     * more: it is handed back to the caller, who says the rest to it and
     * closes it (null when there was none). With `redrive`, the held link
     * opens at `node` once its announce is heard in this connection, as on
     * any announce of the node in use (_markRfedServiceReady), or else its
     * path is asked for and its announce is the event; without, nothing
     * opens it now: the next event, or the next request that needs it.
     */
    _rfedRetarget(node, why, how = null) {
        const { redrive = true, propagation = true } = how ?? {};
        const leaving = this._rfedNodeInUse();
        const left = this._rfedLinks.get("link") ?? this._rfedLinkPromises.get("link")?.link ?? null;
        if (left) {
            this._rfedLinks.delete("link");
            this._rfedLinkPromises.delete("link");
            this._rfedLinkState.set("link", RFED_LINK_IDLE);
        }
        this._rfedUsing = node;
        const now = this._rfedNodeInUse();
        console.log(`[retichat] 🛟 The node in use is now ${node ? "the backup" : "home"} ${now.slice(0,8)}, no longer ${leaving.slice(0,8)} (${why})`);
        // One link to a node at a time: a hello on a second link there closes
        // the first, and a silent one after the held link's would make the
        // registration silent (RFed.md §3.2). A link of its own still open to
        // the node the held link goes to now is let go.
        for (const visit of this._rfedVisits) {
            if (this._rfedOpenings.get(visit)?.node === now) visit.close();
        }
        this._rfedServiceReady.delete("link");
        this._rfedNode = null;
        this._rfedHello = null;
        this._rfedHelloAgainInFlight = null;
        this._rfedLxmfTerms = null;
        this._rfedSubscriptionPromises.clear();
        if (propagation) this._usePropagationOf(now, why);
        const heard = this._nodesHeard.get(now);
        if (heard?.usable && heard.event) {
            this._rfedNode = heard.announce;
            if (redrive) {
                this._markRfedServiceReady(["link"], heard.event);
            } else {
                // Ready, and the requests that waited for it go now; no
                // attempt is started here.
                this._rfedServiceReady.add("link");
                const waiters = this._rfedServiceWaiters.get("link") || [];
                this._rfedServiceWaiters.delete("link");
                waiters.forEach(waiter => waiter.resolve());
            }
        } else if (redrive) {
            this._askRfedAnnounce(`the held link goes there: ${why}`);
        }
        this._tellBackupState();
        return left;
    },

    /**
     * LXMF follows the RFed node in use (the plan's §7: while the backup is
     * activated, its lxmf.propagation is this device's propagation node),
     * unless the user set an override. When it changes, the propagation link
     * to the one left is closed (superseded, so nothing re-opens it), its
     * key is let go, and the new one's path is asked for: its announce
     * brings its key and terms, and opens its link (_initPropagation), on
     * which what is parked for propagation goes (_flushPropagation).
     */
    _usePropagationOf(rfedNode, why) {
        if (!this._cfg || this._cfg.lxmfPropagationOverride || !rfedNode) return;
        const hash = Rfed.propagationAddress(rfedNode);
        if (hash === this._cfg.propagationNodeHash) return;
        console.log(`[retichat] 🛟 LXMF propagation node: ${hash.slice(0,12)}..., the RFed node in use's (${why})`);
        this._cfg.propagationNodeHash = hash;
        this._cfg.propagationNodePubKey = "";
        // lib/lxmf closes its link to the old node and uses the new one.
        this._lxmf?.setPropagationNode(fromHex(hash)).catch(e => console.warn(`[retichat] Setting the propagation node failed: ${e.message}`));
        this._propagationPathRequested = false;
        if (this._endpoint) this._requestPropagationPath();
    },

    /**
     * Before the run after a hello on the held link `link` (its _takeHello
     * loop): when it is home's hello while the backup is activated, or while
     * the switch back runs, the switch back goes first (RFed.md §7.3), so
     * what waits at the backup is in before home's run reckons its
     * differences (DESIGN_PRINCIPLES §5).
     */
    async _backupBeforeRun(link) {
        if (this._rfedOpenings.get(link)?.node !== this._cfg?.rfedNodeHash) return;
        if (this._backupBackRun || this._backup.activated) await this._backupBack("the home node accepted the held link's hello");
    },

    /**
     * Back (the plan's §7, RFed.md §7.3): home accepted a hello while the
     * backup is activated (`why`). Home is the node in use again
     * (_rfedRetarget). At the backup, a silent hello, which queues and wakes
     * nothing more for the device there (§7.2), then a pull of what that
     * answer lists as waiting (_pullWaitingOn), and the link is closed:
     * saying the silent hello first leaves nothing queued at the backup.
     * On the link that was held there when it is up (app-links: set_hello
     * false, nil, then the hello again), on a link of its own otherwise
     * (_rfedVisit). The backup is recorded silent once it accepted that
     * hello; one not accepted leaves it activated, and the next hello home
     * accepts makes it silent. LXMF follows home once that is done. Then
     * the backup is brought in step (_backupInStep). One at a time:
     * resolves, never rejects, with whether the backup is silent now.
     */
    _backupBack(why) {
        if (this._backupBackRun) return this._backupBackRun;
        const run = (async () => {
            const backup = this._backup.activated;
            const left = this._rfedUsing ? this._rfedRetarget(null, `home answered: ${why}`, { propagation: false }) : null;
            if (!backup) {
                // The backup never accepted the hello that activates it:
                // nothing to make silent there.
                left?.close();
                this._usePropagationOf(this._rfedNodeInUse(), "home answered");
                return false;
            }
            console.log(`[retichat] 🛟 Home answered (${why}): the backup ${backup.slice(0,8)} is made silent, and what waits there is pulled`);
            let silent;
            if (left?.state === LinkState.ACTIVE && this._rfedOpenings.get(left)?.node === backup) {
                this._rfedOpenings.set(left, { node: backup, active: false, sinceFrom: null });
                silent = await this._sayHello(left);
                if (silent.ok) await this._pullWaitingOn(left, silent, backup);
                left.close();
            } else {
                left?.close();
                const visit = await this._rfedVisit(backup, { active: false, why: "the switch back" }, (link, hello) =>
                    (hello.ok ? this._pullWaitingOn(link, hello, backup) : null));
                silent = visit.hello;
            }
            this._usePropagationOf(this._rfedNodeInUse(), "home answered");
            if (silent.ok) {
                this._backup.setActivated(null);
                console.log(`[retichat] 🛟 The backup ${backup.slice(0,8)} is silent again: the home node ${this._cfg.rfedNodeHash.slice(0,8)} serves this device`);
                Harness.event("rfed-backup-back", { home: this._cfg.rfedNodeHash.slice(0, 8), backup: backup.slice(0, 8) });
            } else {
                console.warn(`[retichat] 🛟 The backup ${backup.slice(0,8)} was not made silent (${Rfed.describe(silent)}): the next hello home accepts makes it silent`);
            }
            this._tellBackupState();
            return silent.ok;
        })().catch((e) => {
            console.error(`[retichat] 🛟 The switch back failed: ${e?.message ?? e}`);
            return false;
        });
        this._backupBackRun = run;
        run.finally(() => {
            if (this._backupBackRun === run) this._backupBackRun = null;
            this._backupInStep("after the switch back");
        });
        return run;
    },

    /**
     * While the backup is in use (_rfedUsing), home is linked again at each
     * start, each page resume or exchange return, and each announce of home
     * (the plan's §7; a browser is never woken, so these are the web's
     * wakes): a link of its own beside the held link at the backup, with an
     * active hello, once home's announce is heard in this connection (its
     * key, its version 3) and while the exchange is up (its return is the
     * event otherwise). The first hello home accepts is the switch back
     * (_backupBack); a refusal or none leaves the backup in use until the
     * next event. One at a time.
     */
    _probeHome(trigger) {
        if (!this._endpoint || !ActiveTab.held || !this._rfedUsing || this._rfedProbe || this._rfedForgetting) return;
        const home = this._cfg.rfedNodeHash;
        if (!this._nodesHeard.get(home)?.usable || this._exchangeIsDown()) return;
        console.log(`[retichat] 🛟 The backup is in use: linking the home node ${home.slice(0,8)} again (${trigger})`);
        const probe = this._rfedVisit(home, { active: true, why: `home again: ${trigger}` }, async (link, hello) => {
            if (!hello.ok) {
                console.log(`[retichat] 🛟 The home node ${home.slice(0,8)} refused the hello (${Rfed.describe(hello)}): the backup stays in use`);
                return false;
            }
            await this._backupBack(`home answered (${trigger})`);
            return true;
        }).then((visit) => {
            if (!visit.up || visit.hello?.kind === "unanswered") console.log(`[retichat] 🛟 The home node ${home.slice(0,8)} could not be linked (${trigger}): the backup stays in use`);
        }).finally(() => {
            if (this._rfedProbe === probe) this._rfedProbe = null;
        });
        this._rfedProbe = probe;
    },

    /**
     * The backup brought in step (the plan's §7; RFed.md §7.3: "when its
     * registrations change, and before they expire"): after the run that
     * follows a hello at home, after the switch back, and after any change
     * to this device's own registrations (a channel joined or left, the
     * Distro made, adopted or forgotten; a browser has no relays). One run at
     * a time; a change during a run asks for one more after it
     * (lib/rfed_backup.js OneRunAtATime). Resolves when the run that covers
     * this ask has ended.
     */
    _backupInStep(why) {
        this._backupInStepRuns ??= new OneRunAtATime((reason) => this._runBackupInStep(reason), { what: "Bringing the backup in step" });
        return this._backupInStepRuns.ask(why);
    },

    /**
     * One run of _backupInStep: when this device's lists differ from what
     * was last brought to the backup, or the hello that brought them is a
     * day old or more (BackupState.inStepDue), a link of its own to the
     * backup (_rfedVisit), a silent hello there, the differences
     * (_bringBackupInStep), nothing pulled, and the link closed; what was
     * brought is kept, with that hello's time. Not while the backup is the
     * node in use or activated: what changes goes to it then as to any node
     * in use, and the switch back asks again. A backup not known yet is
     * chosen when one is heard (_backupNode); one whose announce is not
     * heard yet is brought in step on it (_onNodeHeard); while the exchange
     * is down nothing goes (its return brings a hello at home, whose run
     * asks again). A silent hello refused `no_backup` gives the node up
     * (_backupRefusedAt).
     */
    async _runBackupInStep(why) {
        if (!this._endpoint || !ActiveTab.held || this._rfedForgetting || !this._cfg?.rfedNodeHash) return;
        if (this._rfedUsing || this._backup.activated) return;
        const backup = this._backupNode();
        if (!backup) return;
        if (this._backupRefused.has(backup)) return;
        const own = this._rfedOwn();
        const due = this._backup.inStepDue(backup, own);
        if (!due) return;
        if (!this._nodesHeard.get(backup)?.usable) {
            if (!this._backupInStepWaits) {
                const address = Rfed.linkAddress(backup);
                try {
                    this._requestPath(address);
                    console.log(`[retichat] 🛟 The backup node ${backup.slice(0,8)} is to be brought in step (${due}): its announce is asked for (rfed.link ${address.slice(0,12)}...)`);
                } catch (e) {
                    console.warn(`[retichat] Path request for the backup node's rfed.link failed: ${e.message}`);
                }
            }
            this._backupInStepWaits = why;
            return;
        }
        if (this._exchangeIsDown()) return;
        console.log(`[retichat] 🛟 The backup node ${backup.slice(0,8)} is brought in step (${why}: ${due})`);
        let saidAt = null;
        const visit = await this._rfedVisit(backup, { active: false, why: "the backup brought in step" }, async (link, hello) => {
            saidAt = Date.now();
            if (!hello.ok) {
                if (Rfed.isRefused(hello, Rfed.REASON.NO_BACKUP)) await this._backupRefusedAt(link, backup);
                else console.warn(`[retichat] 🛟 The backup node ${backup.slice(0,8)} did not accept the silent hello (${Rfed.describe(hello)}): the next chance brings it in step`);
                return false;
            }
            return this._bringBackupInStep(link, hello, own, backup);
        });
        if (visit.result === true) {
            this._backup.setBrought(backup, own, saidAt);
            console.log(`[retichat] 🛟 The backup node ${backup.slice(0,8)} is in step: the link to it is closed`);
            Harness.event("rfed-backup-in-step", { node: backup.slice(0, 8) });
        } else if (!visit.up || visit.hello?.kind === "unanswered") {
            console.log(`[retichat] 🛟 The backup node ${backup.slice(0,8)} could not be linked: the next chance brings it in step`);
        }
    },

    /**
     * The backup `backup` brought in step on `link`, its silent hello
     * answered `hello` (the plan's §7): the same differences as after a
     * hello at home (lib/rfed.js afterHello against this device's own lists
     * `own`, _rfedOwn), in the same order, and nothing pulled. The Distro: a
     * registration under one this device no longer holds removed; its own
     * registered when the node lists none, and its announce handed in by
     * §5.2's rules there (BackupState.distroAnnounceDue); the relays: a
     * browser has none, so one the node lists is removed; then the
     * channels, each with its wake flag (false: a browser is never woken).
     * Resolves to whether the node took every one it was sent. An announce
     * that is due before its network stamp is made is not sent, and that is
     * no failure: it is due again the next time this node is brought in step
     * (LXMF_BEHAVIOUR.md §4.1).
     */
    async _bringBackupInStep(link, hello, own, backup) {
        const after = Rfed.afterHello(own, hello);
        const at = backup.slice(0, 8);
        console.log(`[retichat] 🛟 Backup ${at}: subscribe ${after.subscribe.length}, unsubscribe ${after.unsubscribe.length}, `
            + `Distro register ${after.registerDistros.length}/unregister ${after.unregisterDistros.length}/announce ${after.announceDistros.length}, `
            + `relays -${after.unregisterRelays.length}; nothing pulled`);
        let all = true;
        const ask = async (path, data, what) => {
            const read = await this._rfedOn(link, path, data);
            if (!read.ok) {
                all = false;
                console.warn(`[retichat] 🛟 Backup ${at}: ${what}: not taken (${Rfed.describe(read)})`);
            }
            return read.ok;
        };
        for (const distro of after.unregisterDistros) {
            await ask(Rfed.PATH.DISTRO_UNREGISTER, Rfed.distroUnregister(distro), `the registration under ${distro.slice(0,8)} removed`);
        }
        if (DistroManager.has) {
            const mine = DistroManager.lxmfDeliveryHash;
            const appData = this._distroAppData();
            let due = null;
            if (after.registerDistros.includes(mine)) {
                const signature = await Rfed.distroRegistrationSignature(DistroManager.identity, IdMgr.id.publicKey);
                if (await ask(Rfed.PATH.DISTRO_REGISTER, Rfed.distroRegister(DistroManager.identity.publicKey, signature), "the Distro registered")) {
                    due = "registered: the node holds none";
                }
            } else if (after.announceDistros.includes(mine)) {
                due = "the node holds none";
            } else {
                due = this._backup.distroAnnounceDue(backup, mine, appData?.toString("hex"), RFED_DISTRO_ANNOUNCE_AGAIN_MS);
            }
            if (due && !appData) {
                console.log(`[retichat] 🛟 Backup ${at}: the Distro's announce is due (${due}) but its network stamp is not made yet: it goes the next time this node is brought in step`);
            } else if (due) {
                const announce = await Rfed.distroAnnounceData(DistroManager.identity, { appData });
                if (await ask(Rfed.PATH.DISTRO_ANNOUNCE, Rfed.distroAnnounce(announce, false), `the Distro's announce (${due})`)) {
                    this._backup.setDistroAnnounced(backup, mine, appData.toString("hex"));
                }
            }
        }
        for (const [wake, bridge] of after.unregisterRelays) {
            await ask(Rfed.PATH.NOTIFY_UNREGISTER, Rfed.notifyUnregister(wake, bridge), `a relay listed (${wake.slice(0,8)}), which a browser does not have, removed`);
        }
        for (const channel of after.unsubscribe) {
            await ask(Rfed.PATH.CHANNEL_UNSUBSCRIBE, Rfed.channelUnsubscribe(channel), `#${channel.slice(0,8)} unsubscribed`);
        }
        for (const [channel, wake] of after.subscribe) {
            await ask(Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.channelSubscribe(channel, wake), `#${channel.slice(0,8)} subscribed`);
        }
        return all;
    },

    /**
     * The backup `backup` refused the silent hello on `link` with
     * `no_backup` (RFed.md §7.1: its settings say backup = no). It is given
     * up (the plan's §7): `/forget` on the same link, which a node takes
     * before any hello is accepted (§3.1 item 5); the node the home node
     * named is let go, and the node is not taken again in this connection
     * unless its announce says it takes backups; a node the user chose
     * stays theirs, unused. The home node is asked for another at the next
     * connection (RFed.md §7.3).
     */
    async _backupRefusedAt(link, backup) {
        console.warn(`[retichat] 🛟 The backup node ${backup.slice(0,8)} takes no backups (no_backup): it is given up`);
        this._backupRefused.add(backup);
        if (this._backup.auto === backup) this._backup.setAuto(null);
        const read = await this._rfedOn(link, Rfed.PATH.FORGET, Rfed.nothing());
        console.log(`[retichat] /forget at the RFed node ${backup.slice(0,8)} (it takes no backups): ${read.ok ? "forgotten" : `not answered true (${Rfed.describe(read)})`}`);
        Harness.event("rfed-backup-refused", { node: backup.slice(0, 8) });
        this._tellBackupState();
        this._backupInStep("the backup node takes no backups");
    },

    /**
     * Giving up the node `node` beside the held link (the plan's §7, RFed.md
     * §7.3): another home or backup chosen, backup switched off, or the
     * identity removed (`pull` false). A hello there, active or silent as it
     * was (`active`), a pull of what its answer lists as waiting
     * (_pullWaitingOn), then `/forget` (§3.6), also when the hello was
     * refused (§3.1 item 5 takes /forget before a hello is accepted); with
     * `pull` false, `/forget` in place of the hello (§3.1 item 1). The node
     * in use given up (the backup while activated) gives the held link to
     * home first (_rfedRetarget: nothing opens it now; the next connection
     * does), and all of it goes on the link that was held there; any other
     * node gets a link of its own (_rfedVisit). A node that cannot be linked
     * is not told: what is registered there ends by itself (§10). Resolves,
     * never rejects, with whether the node answered `/forget` with `[true]`.
     */
    async _giveUpNode(node, why, { active, pull = true }) {
        if (!this._endpoint || !node || !IdMgr.has) return false;
        const forget = async (link, hello) => {
            if (hello && !hello.ok) console.log(`[retichat] 🛟 ${node.slice(0,8)} did not accept the hello (${Rfed.describe(hello)}): /forget all the same`);
            if (hello?.ok) await this._pullWaitingOn(link, hello, node);
            const read = await this._rfedOn(link, Rfed.PATH.FORGET, Rfed.nothing());
            console.log(`[retichat] /forget at the RFed node ${node.slice(0,8)} (${why}): ${read.ok ? "forgotten" : `not answered true (${Rfed.describe(read)})`}`);
            Harness.event("rfed-forget", { node: node.slice(0, 8), why, ok: read.ok });
            return read.ok;
        };
        if (this._rfedUsing === node) {
            // LXMF follows home once what waits there is pulled (LXMF's
            // own among it, on the propagation link that is still that
            // node's).
            const left = this._rfedRetarget(null, why, { redrive: false, propagation: false });
            let forgotten = null;
            if (left?.state === LinkState.ACTIVE) {
                let hello = null;
                if (pull) {
                    this._rfedOpenings.set(left, { node, active, sinceFrom: null });
                    hello = await this._sayHello(left);
                }
                forgotten = await forget(left, hello);
            }
            left?.close();
            this._usePropagationOf(this._rfedNodeInUse(), why);
            if (forgotten !== null) return forgotten;
        }
        const visit = await this._rfedVisit(node, { active, hello: pull, why }, forget);
        if (visit.result === null) console.warn(`[retichat] /forget (${why}): the RFed node ${node.slice(0,8)} could not be linked: not told, what is registered there ends by itself`);
        return visit.result === true;
    },

    /**
     * The identity is removed from the app (RFed.md §7.3, `why`): /forget at
     * each of its nodes, home and the backup, nothing pulled; a browser has
     * no bridge to tell (§6.4). Resolves, never rejects, once both are done.
     */
    async _forgetEverywhere(why) {
        const backup = this._backupNode();
        const atBackup = this._backup.activated === backup;
        const forgotten = await this._forgetAtNode(why, false);
        if (!backup) return forgotten;
        return (await this._giveUpNode(backup, why, { active: atBackup, pull: false })) && forgotten;
    },

    /**
     * Settings saved with backup `on`, "Automatic backup node" `automatic`
     * and the user's backup node `chosen` (null: none) beside the home node
     * `home` (RFed.md §7.3). The node the home node named is let go when the
     * user changed the home node or switched backup or the automatic choice
     * (§7.3: "kept until the user changes it or the home node"): the next
     * connection's first hello at home asks again (_askHomeForBackup). The
     * backup node this gives up is given up on this connection, before the
     * change (_giveUpNode: a hello as it was there, a pull, /forget); then
     * the change is kept (BackupState), and the activation let go when it
     * was at a node no longer the backup. Resolves, never rejects.
     */
    async _backupSettingsChanged({ home, on, automatic = true, chosen }) {
        const before = this._backup.node(this._cfg?.rfedNodeHash ?? "");
        const homeChanged = home !== String(this._cfg?.rfedNodeHash ?? "").toLowerCase();
        const keepNamed = !homeChanged && on === this._backup.on && automatic === this._backup.automatic;
        const auto = keepNamed && this._backup.auto !== home ? this._backup.auto : null;
        const wanted = automatic ? auto : chosen;
        const after = on && wanted && wanted !== home ? wanted : null;
        if (before && before !== after && before !== home) {
            const why = !on ? "backup is switched off"
                : homeChanged ? "the user chose another RFed node"
                : automatic !== this._backup.automatic ? "the automatic choice was switched"
                : "the user chose another backup node";
            await this._giveUpNode(before, why, { active: this._backup.activated === before });
        }
        this._backup.setOn(on);
        this._backup.setAutomatic(automatic);
        this._backup.setChosen(chosen);
        if (auto !== this._backup.auto) this._backup.setAuto(auto);
        if (this._backup.activated && this._backup.activated !== after) this._backup.setActivated(null);
    },

    /**
     * A link of its own to the RFed node `node` (RFed.md §3.1), beside the
     * held link: the backup brought in step, the switch back, a node given
     * up, and home linked again while the backup is in use (the plan's §7).
     * On it, Reticulum's identify, then `/hello [active, nil]` (`hello`
     * false: none, for a `/forget` said in its place, §3.1 item 1), and
     * nothing else until it is answered; then `body(link, answer)` runs
     * with that answer read (lib/rfed.js readHello: accepted or refused;
     * null with no hello), and the link is closed when it ends (ours,
     * INITIATOR_CLOSED: nothing re-opens it). The node's pushes on it are
     * answered as on the held link (_onRfedLinkPush): an active hello makes
     * it the device's link there (§3.2). On a link to home every answer and
     * push is this device hearing from home. The node's key is its
     * announce's (_rfedKeyOf); with none known, nothing is sent. Resolves,
     * never rejects, with { up, hello, result }: `up` false when the link
     * never came up; `hello` unanswered when no answer came, and then the
     * body is not run; `result` the body's, null when it did not run.
     */
    async _rfedVisit(node, { active, hello: sayHello = true, why }, body) {
        let destination;
        try {
            destination = this._rfedDestOf(node);
        } catch (e) {
            console.warn(`[retichat] 🛟 No link to the RFed node ${node.slice(0,8)} (${why}): ${e.message}`);
            return { up: false, hello: Rfed.unanswered(e.message), result: null };
        }
        const link = this._endpoint.openLink(destination.hash, { resources: "all", maxRequestSize: RFED_LINK_MAX_REQUEST_SIZE });
        this._servePushes(link);
        this._rfedOpenings.set(link, { node, active, sinceFrom: null });
        if (node === this._cfg?.rfedNodeHash) this._heardHomeOn(link);
        this._rfedVisits.add(link);
        const startedAt = Date.now();
        const came = link.established.then(() => true, () => false);
        if (!(await came)) {
            this._rfedVisits.delete(link);
            console.log(`[retichat] 🛟 The link to the RFed node ${node.slice(0,8)} (${why}) did not come up`);
            return { up: false, hello: Rfed.unanswered("the link did not come up"), result: null };
        }
        console.log(`[retichat] 🛟 Linked to the RFed node ${node.slice(0,8)} after ${Date.now() - startedAt}ms (${why}): identify, then ${sayHello ? `a ${active ? "active" : "silent"} hello` : "/forget in place of a hello"}`);
        await link.identify(IdMgr.id);
        let answer = null;
        let result = null;
        try {
            if (sayHello) answer = await this._sayHello(link);
            if (!answer || answer.kind !== "unanswered") result = await body(link, answer);
        } catch (e) {
            console.error(`[retichat] 🛟 At the RFed node ${node.slice(0,8)} (${why}): ${e?.message ?? e}`);
        } finally {
            this._rfedVisits.delete(link);
            link.close();
        }
        return { up: true, hello: answer, result };
    },

    /** A request `path` with `packedValue` on `link`, a link beside the held
     *  one (_rfedVisit) or one it let go (RFed.md §3.3), its answer read
     *  with `read` (lib/rfed.js readAccepted, or readPage for a pull).
     *  Never rejects: no answer reads as unanswered. */
    async _rfedOn(link, path, packedValue, read = Rfed.readAccepted) {
        try {
            const { data } = await link.request(path, msgpack.raw(packedValue)).response;
            this._heardOn(link);
            return read(data);
        } catch (e) {
            return Rfed.unanswered(e.message);
        }
    },

    /**
     * What `hello`'s answer at the node `node` lists as waiting (RFed.md
     * §3.2, list 4), pulled on `link`: the switch back at the backup, a node
     * given up. The Distros' queue with `/distro/pull`, page after page
     * while the node says more, then each listed channel this device holds
     * with `/channel/pull`, up to RFED_HELLO_PULL_PAGES pages (§3.5); each
     * item is handed on as the held link's pulls hand theirs
     * (_handleDistroBlob, _handleChannelPacket). An item can come from both
     * nodes (§7.2): it is known by its hash. LXMF held there (position 5)
     * is fetched with LXMF's own /get when this device's propagation link
     * is that node's (the backup while activated); otherwise LXMF keeps it
     * there. Never rejects: a page not answered ends that pull, said.
     * Resolves with how many items came.
     */
    async _pullWaitingOn(link, hello, node) {
        const after = Rfed.afterHello(this._rfedOwn(), hello);
        const at = node.slice(0, 8);
        let items = 0;
        if (after.pullDistros) {
            for (let more = true; more && link.state === LinkState.ACTIVE;) {
                const page = await this._rfedOn(link, Rfed.PATH.DISTRO_PULL, Rfed.nothing(), Rfed.readPage);
                if (!page.ok) {
                    console.warn(`[distro] 📬 PULL at ${at} not answered with a page (${Rfed.describe(page)})`);
                    break;
                }
                for (const message of page.items) await this._handleDistroBlob(message.subarray(0, 16), message);
                items += page.items.length;
                more = page.more && page.items.length > 0;
            }
        }
        for (const channel of after.pullChannels) {
            const ch = ChannelStore.getByHash(channel);
            if (!ch) continue;
            const channelBytes = Buffer.from(channel, "hex");
            for (let pages = 0, more = true; more && pages < RFED_HELLO_PULL_PAGES && link.state === LinkState.ACTIVE; pages++) {
                const page = await this._rfedOn(link, Rfed.PATH.CHANNEL_PULL, Rfed.channelPull(channelBytes), Rfed.readPage);
                if (!page.ok) {
                    console.warn(`[retichat] 📡 channel PULL of #${ch.channelName} at ${at} not answered with a page (${Rfed.describe(page)})`);
                    break;
                }
                for (const post of page.items) await this._handleChannelPacket(Buffer.concat([channelBytes, post]));
                items += page.items.length;
                more = page.more && page.items.length > 0;
            }
        }
        if (after.fetchLxmf) {
            if (this._cfg.propagationNodeHash === Rfed.propagationAddress(node)) {
                await this._fetchPropagatedMessages();
            } else {
                console.log(`[retichat] 🛟 ${hello.lxmfHeld} LXMF message(s) held at ${at}: not this device's propagation node, so LXMF keeps them there`);
            }
        }
        console.log(`[retichat] 🛟 ${items} item(s) that waited at ${at} pulled`);
        return items;
    },

    /**
     * Handle a channel post in its wire form, `channel(16) | post`: a
     * `/channel/delivery [channel, post]` push, or an item of a
     * `/channel/pull` page under its channel (RFed.md §3.4, §4.4).
     * Deduplicates by (sourceHash, tsMs) per the spec security requirements.
     *
     * Returns true when the post was kept (stored, or already held), false
     * when it was dropped. RFed.md §3.4: the push's answer is the proof of
     * delivery and must say what actually happened, so a push is answered
     * `[true]` only for a true. Until 2026-09-22 every push was acknowledged,
     * including ones dropped for an unknown channel or a bad signature.
     */
    async _handleChannelPacket(packetData) {
        try {
            const data = Buffer.from(packetData || []);
            if (!data || data.length < 16 + 32) return false;

            // First 16 bytes are the channel identity hash (routing prefix)
            const channelIdPrefix = data.slice(0, 16).toString("hex");

            const ch = ChannelStore.getByHash(channelIdPrefix);
            if (!ch) {
                console.log(`[retichat] 📡 Channel blob for unknown channel ${channelIdPrefix.slice(0,12)}..., ignoring`);
                return false;
            }

            // Unpack the channel message. A post whose prelude key does not
            // bind to its claimed source, or whose signature fails, is
            // rejected there (DISPLAY_NAMES.md §2.3), before any key below
            // is remembered.
            const result = await channelLxmUnpack(ch.channelName, data);
            if (!result || result.refused) {
                // A post refused whole (its payload repeats a key, RFed SPEC
                // §17.14) was said where it was refused, once.
                if (!result) console.warn(`[retichat] 📡 Channel unpack failed for ${ch.channelName}`);
                return false;
            }

            const { sourceHash, tsMs, content, senderPubKey, displayName } = result;
            const srcHashHex = sourceHash.toString("hex");
            // The post's identity is (source, timestamp) (RFed-spec/Channel.md
            // "Deduplication"); a record keeps the time the poster sent it.
            const postAt = sentTimeMs(tsMs / 1000);

            // RFed-spec/Channel.md "Distro holders": a post is the user's own
            // when its source is this device's lxmf.delivery hash or that of
            // the distro this device holds now, whichever of the user's
            // devices sent it. The posting identity is the one this device
            // signs its own posts with (sendChannelMessage): the distro when
            // it holds one, otherwise the device.
            const deviceHash = ownLxmfDestinationHash();
            const distroHash = DistroManager.has ? DistroManager.lxmfDeliveryHash : null;
            const own = srcHashHex === deviceHash || (distroHash !== null && srcHashHex === distroHash);
            const postingHash = distroHash ?? deviceHash;

            // Dedup: track by (senderHash, tsMs) — per spec security requirements.
            // Server-echo of own sent messages and multi-subscriber fanout produce
            // duplicate deliveries.
            if (!this._chanSeenIds) this._chanSeenIds = new Set();
            const dedupKey = `${srcHashHex}:${tsMs}`;
            if (this._chanSeenIds.has(dedupKey)) {
                // rfed's echo of a post this device published: rfed has it,
                // and the post is "sent" (lib/channel_publish.js).
                if (this._channelPublishes.echoed(dedupKey)) {
                    console.log(`[retichat] 📡 Channel publish accepted by RFed: ${dedupKey.slice(0,20)}...`);
                }
                console.log(`[retichat] 📡 Channel dedup: already seen ${srcHashHex.slice(0,8)} ts=${tsMs}`);
                return true; // already held
            }
            this._chanSeenIds.add(dedupKey);
            // Cap the set size to prevent unbounded growth
            if (this._chanSeenIds.size > 2000) {
                const arr = [...this._chanSeenIds];
                this._chanSeenIds = new Set(arr.slice(-1000));
            }

            // DISPLAY_NAMES.md §4.2 "Learning from the channel": a post from
            // the current posting identity (the echo of this device's own
            // post, or one a sibling signed with the same distro) tells this
            // device what readers last got from it, but only a value equal to
            // what it would send itself is recorded (ChannelPostNames.learn).
            if (srcHashHex === postingHash) {
                ChannelPostNamesStore.learn(ch.channelName, postingHash, displayName, postAt, OwnNames.channel);
            }

            // Dedup across reloads: the stored post with this identity
            // (ChannelMsgStore.held), the user's own included, so rfed's echo
            // of an own post, live or pulled later, is dropped against it. An
            // own post RFed hands back is one RFed holds, so it is "sent"
            // (Channel.md "Own posts"): through its publish when this tab
            // still tracks it (lib/channel_publish.js), else at once (a
            // reload while it was "sending").
            const held = ChannelMsgStore.held(ch.channelName, srcHashHex, postAt);
            if (held) {
                if (held.dir === "out" && !this._channelPublishes.echoed(dedupKey) && held.status !== "sent") {
                    // An unconfirmed post among them (LXMF_BEHAVIOUR.md
                    // §11.1): its bytes, kept to send it again, go.
                    if (held.postWire) ChannelMsgStore.update(ch.channelName, held.id, { postWire: undefined });
                    this._setChannelPostStatus(ch.channelName, held.id, "sent");
                }
                console.log(`[retichat] 📡 Channel dedup: already stored ${srcHashHex.slice(0,8)} ts=${tsMs}`);
                return true; // already held
            }

            // Register sender identity from the RTID prelude. The key is
            // bound to srcHashHex (checked in channelLxmUnpack), so it may
            // fill a contact's missing key; one already held is never
            // replaced from a channel post.
            // The user's own posts (fetched history, echoes, a sibling
            // device's post as the distro) never make a contact of this
            // device or of the distro (audit L4).
            // A poster the user has not added gets a hidden row, never a
            // listed contact (audit L4).
            if (senderPubKey && !own) {
                const contact = ContactStore.keep(srcHashHex);
                if (contact && !contact.publicKey) {
                    contact.publicKey = Buffer.from(senderPubKey).toString("hex");
                    ContactStore._save();
                    // Its signatures are checked with it from now on.
                    this._rememberLxmfKey(Uint8Array.from(senderPubKey)).catch(() => {});
                }
            }

            // §5.2: the post's 0xD1 (reported only after the binding and the
            // signature passed) sets or clears this sender's Channel Display
            // Name in this channel. It never becomes the contact's name.
            // Only a post newer than the one that last set or cleared it
            // counts (§5.2 order), so history pulled late cannot undo it.
            ChannelSenderNamesStore.apply(ch.channelName, srcHashHex, displayName, tsMs);
            // §4.2 rule 2: a sender not seen here before means our next post
            // carries our Channel Display Name again. The user's own posting
            // identities are never such a sender.
            if (!own) ChannelPostNamesStore.noteSender(ch.channelName, srcHashHex, [deviceHash, distroHash], Date.now());

            // Insert message. The sender is stored as a hash and labelled at
            // render (channelSenderLabel), so a name that arrives later
            // relabels earlier posts. The user's own post (a sibling device's,
            // or this device's own that is not stored here) is outgoing: the
            // user's bubble under no label, "sent" since RFed holds it, never
            // "delivered" (a channel post has no per-reader confirmation), as
            // a §17.11 sent copy is stored (Channel.md "Own posts"). The web
            // posts no notifications; nothing here would.
            if (own) {
                ChannelMsgStore.add(ch.channelName, {
                    dir: "out", content, status: "sent",
                    srcHash: srcHashHex, timestamp: postAt,
                });
                Harness.event("channel-own-post", { channel: ch.channelName, src: srcHashHex.slice(0, 12), ts: tsMs,
                    via: srcHashHex === distroHash ? "distro" : "device" });
            } else {
                ChannelMsgStore.add(ch.channelName, {
                    dir: "in", content, status: "delivered",
                    srcHash: srcHashHex, timestamp: postAt,
                });
            }
            // A post that came in while the channel was open, one it loaded on
            // opening included, moves it to the top of the chat list; one that
            // came in while it was not open leaves it in its place (James,
            // 2026-11-03: "the Channel chat to be open and a message be sent or
            // received").
            if (this.channelOnScreen(ch.channelName)) ChannelStore.touch(ch.channelName);

            this._onMsg.forEach(fn => fn({kind: "channel-receive"}, ch.channelName));
            console.log(`[retichat] 📡 Channel message on #${ch.channelName}: "${content.slice(0,60)}" from ${srcHashHex.slice(0,12)}`);
            return true;
        } catch(e) {
            console.warn("[retichat] 📡 Channel packet handler error:", e.message);
            return false;
        }
    },

    /**
     * `/channel/subscribe [channel, false]` (RFed.md §4.1) on rfed.link: the
     * wake flag is false, since a browser is never woken (no bridge, no
     * wake address; the plan's §6). Answered `[true]`; a refusal
     * (`not_allowed`, `is_distro`, ...) or no answer rejects, saying why. A
     * post's cost is no longer the subscription's to say: it is the node's
     * announce's (§2, _rfedPostCost).
     */
    async _subscribeChannel(channelName, rfedNodeHash) {
        const chHash = await channelHash(channelName);
        const read = await this._rfedAsk(Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.channelSubscribe(chHash, false));
        if (!read.ok) throw new Error(`RFed did not subscribe this device to #${channelName} (${Rfed.describe(read)})`);
        console.log(`[retichat] 📡 Subscribed to #${channelName}`);
    },

    _ensureChannelSubscribed(channel) {
        const key = channel.channelHash;
        const existing = this._rfedSubscriptionPromises.get(key);
        if (existing) return existing;
        // A leave of this channel still in flight goes first (it never
        // rejects: _leaveChannelHere logs its failure).
        const leaving = this._rfedUnsubscribes.get(key);
        const subscribe = () => this._subscribeChannel(channel.channelName, channel.rfedNodeHash);
        const subscription = leaving ? leaving.then(subscribe) : subscribe();
        // A subscription refused or not answered is asked again by the
        // next subscription wanted, or the next hello (§3.2): never at once.
        subscription.catch(() => {
            if (this._rfedSubscriptionPromises.get(key) === subscription) this._rfedSubscriptionPromises.delete(key);
        });
        this._rfedSubscriptionPromises.set(key, subscription);
        return subscription;
    },

    /** `/channel/unsubscribe channel` (RFed.md §4.1), answered `[true]`,
     *  also when there was nothing to end. */
    async _unsubscribeChannel(channelName, rfedNodeHash) {
        const chHash = await channelHash(channelName);
        const read = await this._rfedAsk(Rfed.PATH.CHANNEL_UNSUBSCRIBE, Rfed.channelUnsubscribe(chHash));
        if (!read.ok) throw new Error(`RFed did not unsubscribe this device from #${channelName} (${Rfed.describe(read)})`);
        console.log(`[retichat] 📡 Unsubscribed from #${channelName}`);
    },

    /**
     * Register this device under the distro it holds at its node (RFed.md
     * §5.1): `/distro/register [Distro public key, the Distro identity's
     * signature over this device's 64-byte public key]`, the link's
     * identity being the device; then, accepted, hand the node the
     * Distro's announce (§5.2's first rule: the node holds none). The hello
     * decides when (_runAfterHello: when it lists no registration under the
     * distro); so does the user's adopting or making a distro
     * (App._generateDistro, the import), and the node's `not_registered`
     * (_onDistroSyncRefused). Resolves to whether the node registered it.
     */
    async _registerDistro() {
        if (!DistroManager.has) {
            console.warn("[distro] No distro identity to register");
            return false;
        }
        // Coalesce concurrent registrations into ONE in-flight request.
        //
        // NEVER REMOVE. Two registrations of the same distro on the same
        // link at once wedged the node before: verified in production
        // 2026-08-09 00:56:54 with today's node, two registration requests
        // on link 87448189... and NEITHER ever reached `callback completed`,
        // so no response was ever sent and the client waited forever.
        // Registering the same device for the same distro twice is
        // meaningless. Do not "fix" a slow or missing response by retrying —
        // that reproduces the exact condition that wedged the server
        // (DESIGN_PRINCIPLES.md Rule #1).
        //
        // One not accepted is registered at the next hello that lists none
        // (RFed.md §3.2): never again at once, which would be a retry (§3).
        //
        // A registration belongs to the connection that sent it (`endpoint`):
        // disconnect() lets go of the one in flight, and one that ends
        // after it touches nothing of the next connection, which registers
        // for itself at its own hello. That is still never two on one link,
        // the case above: the next connection's registration goes on its
        // own rfed.link.
        const distroHash = DistroManager.hash;
        const endpoint = this._endpoint;
        const prior = this._registerDistroInFlight;
        if (prior) {
            if (prior.distroHash === distroHash) return prior;
            // A different distro (imported or generated while one is in
            // flight) goes as soon as the one in flight is done: never two
            // at once on one link (iOS RfedDistroClient registerAgain). Its
            // caller is answered by its own registration.
            return prior.then(() => this._endpoint === endpoint ? this._registerDistro() : false);
        }
        // Declared first: the body below reads it in its finally.
        let inFlight = null;
        inFlight = (async () => {
            try {
                const distroPubKey = DistroManager.identity.publicKey;
                const signature = await Rfed.distroRegistrationSignature(DistroManager.identity, IdMgr.id.publicKey);
                const read = await this._rfedAsk(Rfed.PATH.DISTRO_REGISTER, Rfed.distroRegister(distroPubKey, signature));
                // Answered after disconnect(): the stopped connection's answer
                // decides nothing for the next one.
                if (this._endpoint !== endpoint) {
                    const by = this._stopReasons?.get(endpoint) ?? "disconnect()";
                    // Closed under by the stop: cancelled, not failed. One
                    // the node answered first says what came back.
                    if (read.kind === "unanswered") console.log(`[distro] Registration cancelled by ${by}: ${Rfed.describe(read)}`);
                    else console.log(`[distro] Registration answered after ${by} stopped its connection: ${Rfed.describe(read)}`);
                    return read.ok;
                }
                if (!read.ok) {
                    console.warn(`[distro] RFed did not register this device under the distro (${Rfed.describe(read)}) — the next hello that lists none registers it`);
                    if (read.kind === "unanswered" && this._rfedLinkState.get("link") === RFED_LINK_FAILED) {
                        // The link never came up (one lost LINKREQUEST or
                        // LRPROOF ends an attempt on this transport): its
                        // re-open is parked for the node's next announce,
                        // and the link that comes back says the hello whose
                        // run registers (_runAfterHello).
                        this._rfedDeferUntilAnnounce("link", "rfed.link re-open", () => this._redriveRfedLink("link", "announce"));
                    }
                    return false;
                }
                console.log(`[distro] ✅ Registered device with RFed (distro=${distroHash.slice(0,12)}...)`);
                // Registration must land first: the node refuses an announce
                // for a distro this device is not registered under
                // (`not_registered`, §5.2).
                await this._publishDistroAnnounce("registered: the node holds none");
                return true;
            } catch(e) {
                if (this._endpoint !== endpoint) {
                    console.log(`[distro] Registration cancelled by ${this._stopReasons?.get(endpoint) ?? "disconnect()"}: ${e?.message ?? e}`);
                    return false;
                }
                console.error(`[distro] Registration failed:`, e);
                return false;
            } finally {
                if (this._registerDistroInFlight === inFlight) this._registerDistroInFlight = null;
            }
        })();
        inFlight.distroHash = distroHash;
        this._registerDistroInFlight = inFlight;
        return inFlight;
    },

    /**
     * What the hello says of the distro this device holds (RFed.md §3.2,
     * list 2), brought in step (§5.1, §5.2): listed nowhere, it is
     * registered, then its announce handed in (_registerDistro); listed, its
     * announce is handed in when the node holds none, when what it says has
     * changed since this device last handed one in at this node, or a day
     * or more after that (_distroAnnounceDue). At any other hello, none.
     */
    async _distroAtHello(hello, after) {
        const mine = DistroManager.lxmfDeliveryHash;
        if (after.registerDistros.includes(mine)) {
            await this._registerDistro();
            return;
        }
        const holds = hello.distros.find(([d]) => d === mine)?.[1] === true;
        const due = holds ? this._distroAnnounceDue(mine) : "the node holds none";
        if (due) await this._publishDistroAnnounce(due);
        else console.log(`[distro] The node holds this device's registration under the distro and its announce: none handed in at this hello (§5.2)`);
    },

    /** The app_data of the distro's announce: `[announce name | nil, nil,
     *  [SF_RFED_DISTRO]]` (DISPLAY_NAMES.md §2.2), between clients (RFed.md
     *  §5.2): the Announce Display Name as bin, or nil when unset; no stamp
     *  cost; the SF_RFED_DISTRO flag, by which every reader recognises a
     *  distro address. After it, the extension that carries the distro's
     *  network stamp (LXMF_BEHAVIOUR.md §4.1). Null until the stamp is made:
     *  an announce without one is never handed in. */
    _distroAppData() {
        const distro = this._distroToStamp();
        const stamp = distro && this._keptStamp(DISTRO_STAMP, distro);
        return stamp ? Buffer.concat([distroAppData(OwnNames.announce || null), stampExtension(stamp)]) : null;
    },

    /** Why the distro `distro`'s announce is due at this node although the
     *  node holds one (RFed.md §5.2), or null: what it says changed since
     *  this device last handed one in there, or that was a day ago or more
     *  (or never). */
    _distroAnnounceDue(distro) {
        const last = sGet("rfedDistroAnnounced");
        if (!last || last.node !== this._rfedNodeInUse() || last.distro !== distro || !Number.isFinite(last.at)) {
            return "this device has handed none in at this node";
        }
        if (last.appData !== this._distroAppData()?.toString("hex")) return "what it says has changed";
        if (Date.now() - last.at >= RFED_DISTRO_ANNOUNCE_AGAIN_MS) return "a day or more since this device last handed one in";
        return null;
    },

    /**
     * Hand the node a new announce of the distro address (RFed.md §5.2),
     * `/distro/announce [announce, ratchet]`, which it sends on into the
     * network unchanged, for the devices that do not answer at that
     * address. Announces are the only mechanism in Reticulum that
     * distributes a public key, and only the private key holder can sign
     * one: the node is given the distro's public key and nothing more, so it
     * cannot mint this itself. This device holds the distro's private key,
     * so it makes and signs the announce here (lib/rfed.js
     * distroAnnounceData), with no ratchet. `why` is the rule that made it
     * due, for the log. Accepted, the time and what it says are kept for
     * _distroAnnounceDue. Until its network stamp is made it waits
     * (_distroAnnounceWaits), and _stampDistro calls this again. Resolves to
     * whether the node took it.
     */
    async _publishDistroAnnounce(why = "") {
        if (!DistroManager.has) return false;
        const endpoint = this._endpoint;
        try {
            const appData = this._distroAppData();
            this._distroAnnounceWaits = appData ? null : { link: this._rfedCarrier(), why };
            if (!appData) {
                console.log(`[distro] The distro's announce is due (${why}) and waits for its network stamp`);
                return false;
            }
            const announce = await Rfed.distroAnnounceData(DistroManager.identity, { appData });
            const read = await this._rfedAsk(Rfed.PATH.DISTRO_ANNOUNCE, Rfed.distroAnnounce(announce, false));
            if (this._endpoint !== endpoint) {
                // disconnect() closed the link under it: cancelled, not failed.
                console.log(`[distro] Announce publication cancelled by ${this._stopReasons?.get(endpoint) ?? "disconnect()"}: ${Rfed.describe(read)}`);
                return false;
            }
            if (read.ok) {
                sSet("rfedDistroAnnounced", { node: this._rfedNodeInUse(), distro: DistroManager.lxmfDeliveryHash, at: Date.now(), appData: appData.toString("hex") });
                console.log(`[distro] 📡 RFed is now announcing the distro address (${DistroManager.hash.slice(0,12)}...)${why ? ` — ${why}` : ""}`);
                return true;
            }
            console.warn(`[distro] RFed did not take the distro's announce (${Rfed.describe(read)})`);
            return false;
        } catch(e) {
            if (this._endpoint !== endpoint) {
                console.log(`[distro] Announce publication cancelled by ${this._stopReasons?.get(endpoint) ?? "disconnect()"}: ${e?.message ?? e}`);
                return false;
            }
            console.error(`[distro] Announce publication failed:`, e);
            return false;
        }
    },

    /** Unregister this device from the distro it holds (RFed.md §5.1):
     *  the user forgets the distro. */
    async _unregisterDistro() {
        if (!DistroManager.has) return false;
        return this._unregisterDistroAt(DistroManager.lxmfDeliveryHash, "the user forgets the distro");
    },

    /** `/distro/unregister distroAddress` (RFed.md §5.1): a device removes
     *  only itself. `why` is for the log. Resolves to whether the node
     *  answered `[true]`. */
    async _unregisterDistroAt(distro, why) {
        const read = await this._rfedAsk(Rfed.PATH.DISTRO_UNREGISTER, Rfed.distroUnregister(distro));
        if (read.ok) console.log(`[distro] ✅ Unregistered device from RFed under ${distro.slice(0,8)} (${why})`);
        else console.warn(`[distro] RFed did not unregister this device under ${distro.slice(0,8)} (${why}): ${Rfed.describe(read)}`);
        return read.ok;
    },

    /**
     * `/distro/pull nil` (RFed.md §5.4): the distro messages queued for this
     * device at its node, of every distro at once, in pages
     * `[true, [message, ...], more]` (§3.5), each message starting with its
     * Distro Address (_handleDistroBlob). One pull at a time: a call while
     * one is in flight gets that pull's result. A page that says more is
     * queued, and brought something, is followed by the next page when it
     * has been handled, in the same pull: the completed response is the
     * event, never a timer. The run after a hello pulls when its answer
     * lists something waiting under the distro (_runAfterHello); so does an
     * adopt (_registerDistro's caller) and the test harness. The pull
     * carries how it ended (`outcome`). Resolves with the messages handed on.
     */
    async _pullDistroMessages() {
        if (!DistroManager.has) return [];
        if (this._distroPullInFlight) return this._distroPullInFlight;
        // Its connection: a disconnect() under it is said as cancelled.
        const endpoint = this._endpoint;
        const outcome = { blobs: 0, unfinished: null };
        const pull = (async () => {
            const got = [];
            for (;;) {
                let answer;
                try {
                    answer = await this._rfedRequest(Rfed.PATH.DISTRO_PULL, Rfed.nothing());
                } catch (e) {
                    if (this._endpoint !== endpoint) {
                        // disconnect() closed the link under it: cancelled by
                        // that switch, not failed.
                        outcome.unfinished = `cancelled by ${this._stopReasons?.get(endpoint) ?? "disconnect()"}`;
                        console.log(`[distro] 📬 PULL ${outcome.unfinished}: ${e?.message ?? e}`);
                        return got;
                    }
                    outcome.unfinished = `failed: ${e?.message ?? e}`;
                    console.error(`[distro] PULL failed:`, e);
                    // The link never came up: its re-open is parked (the
                    // link that comes back says the hello whose run pulls).
                    if (this._rfedLinkState.get("link") === RFED_LINK_FAILED) {
                        this._rfedDeferUntilAnnounce("link", "rfed.link re-open", () => this._redriveRfedLink("link", "announce"));
                    }
                    return got;
                }
                const page = Rfed.readPage(answer);
                if (!page.ok) {
                    // Said, never silent. `no_identity` or `no_hello` closes
                    // the link, so the next one identifies and says hello.
                    outcome.unfinished = Rfed.describe(page);
                    console.warn(`[distro] 📬 PULL not answered with a page (${outcome.unfinished}) — nothing handled`);
                    this._rfedRefusalClosesLink(page, "/distro/pull");
                    return got;
                }
                console.log(`[distro] 📬 PULL returned ${page.items.length} message(s), more=${page.more}`);
                for (const message of page.items) {
                    await this._handleDistroBlob(message.subarray(0, 16), message);
                }
                got.push(...page.items);
                outcome.blobs += page.items.length;
                // A page that brought nothing is not followed, whatever it
                // says: pulling again would repeat the same answer.
                if (!(page.more && page.items.length > 0)) return got;
                if (this._endpoint !== endpoint) {
                    // Stopped while this page was handled: the next page is
                    // not pulled on the stopped connection.
                    const by = this._stopReasons?.get(endpoint) ?? "disconnect()";
                    outcome.unfinished = `cancelled by ${by} with more queued`;
                    console.log(`[distro] 📬 More is queued, but ${by} stopped the connection: the next page is not pulled on it`);
                    return got;
                }
                console.log("[distro] 📬 More is queued — pulling the next page");
            }
        })();
        pull.outcome = outcome;
        this._distroPullInFlight = pull;
        try {
            return await this.busyWith("pull", () => pull);
        } finally {
            // Only its own entry: after a reconnect a newer pull may hold it.
            if (this._distroPullInFlight === pull) this._distroPullInFlight = null;
        }
    },

    /**
     * Handle a distro blob (an /lxmf/delivery push on rfed.link, or an item
     * of a /distro/pull page: `dest(16) | encrypted`, RFed.md §5.4). Returns
     * true when this device keeps the message the blob carries, or already
     * holds it; false when the blob was dropped: the push answers the node
     * with it (§3.4, the answer is the proof of delivery), so the node is
     * never told the web holds a blob it threw away. A dropped blob is not recorded as seen, so a later copy of it is
     * judged again.
     */
    /**
     * GROUPS-DISTRO-DESIGN.md §6.5: hold a group message that reached D
     * (`arrival` { via: "distro", blob, hash }) when the group not being
     * joined here is the sole reason it would be dropped: not an invite or
     * a relay request; the group pending here or not held here, not closed
     * here, and its invite not one this device's filter dropped; not
     * forged, not from a self address, a known sibling included (each
     * dropped by _handleGroupMessage before this is asked);
     * and kept by the rules as if the group were joined: for a pending
     * group under its list (PrivacyFilter.groupAcceptsIfJoined), for one
     * not held here only when proven (its signature validated). Returns
     * true when it is held; false when the caller drops it, after a log
     * line for whatever the held store pushed out or refused. A held blob
     * is never recorded as seen (§6.2): the caller forgets its key.
     */
    _holdGroupArrival(lxmfMsg, groupInfo, srcHash, group, arrival) {
        const { groupId, groupAction } = groupInfo;
        const d = DistroManager.has ? DistroManager.lxmfDeliveryHash : null;
        if (!d || !arrival?.blob || groupAction === "invite" || groupAction === "relay_req") return false;
        if (group && group.groupStatus !== "pending") return false;
        if (GroupStore.isClosed(groupId)) return false;
        const tag = `group ${groupId.slice(0,8)} from ${srcHash.slice(0,12)}`;
        if (FilteredInvitesStore.has(groupId)) {
            console.log(`[distro] 👥 Not holding ${groupAction || "message"} for ${tag}: this device's privacy filter dropped the group's invite, and spends nothing more on it`);
            return false;
        }
        const signature = lxmfMsg.signatureState ?? "invalid";
        const ifJoined = group ? PrivacyFilter.groupAcceptsIfJoined(groupInfo, srcHash, signature) : signature === "validated";
        if (!ifJoined) return false;
        const result = HeldGroupArrivalsStore.hold({
            blob: arrival.blob, groupId, src: srcHash, hash: arrival.hash,
            signature: Buffer.from(lxmfMsg.signature ?? []).toString("hex"),
            validated: signature === "validated", pending: !!group,
        }, d);
        for (const e of result.evicted) {
            console.log(`[distro] 👥 Held blob of group ${e.groupId.slice(0,8)} from ${e.src.slice(0,12)} pushed out: the bound of ${e.bound}`);
        }
        if (!result.held) {
            console.log(`[distro] 👥 Not holding ${groupAction || "message"} for ${tag}: ${result.why}`);
            return false;
        }
        const pageOnly = result.stored === false ? "; held for this page only: storage refused it" : "";
        console.log(`[distro] 👥 Held ${groupAction || "message"} for ${tag} until the group is joined here (${group ? "pending here" : "not held here"}${result.why ? `; ${result.why}` : ""}${pageOnly})`);
        Harness.event("distro-group-held", { group: groupId.slice(0, 8), src: srcHash.slice(0, 12), action: groupAction || "message" });
        return true;
    },

    /** §6.5: group `groupId` became joined here: its held blobs go to the
     *  distro path again, in arrival order, each released as it goes, and
     *  are judged there as new arrivals (ordering on the group's readiness,
     *  never a retry). Without the distro nothing is held. */
    _replayHeldGroupArrivals(groupId) {
        const rows = HeldGroupArrivalsStore.forGroup(groupId);
        if (rows.length === 0) return 0;
        if (!DistroManager.has) {
            this._forgetHeldGroupArrivals(groupId, "this device no longer holds the distro");
            return 0;
        }
        console.log(`[distro] 👥 Group ${groupId.slice(0,8)} joined here: replaying ${rows.length} held arrival(s)`);
        for (const row of rows) {
            HeldGroupArrivalsStore.release(row);
            this._handleDistroBlob(DistroManager.lxmfDeliveryHash, Buffer.from(row.blob, "base64"));
        }
        return rows.length;
    },

    /** §6.5: group `groupId` was closed here: what is held for it goes,
     *  with one log line giving the count. */
    _forgetHeldGroupArrivals(groupId, why) {
        const n = HeldGroupArrivalsStore.forgetGroup(groupId);
        if (n) console.log(`[distro] 👥 Forgot ${n} held arrival(s) for group ${groupId.slice(0,8)}: ${why}`);
        return n;
    },

    /**
     * GROUPS-DISTRO-DESIGN.md §6.1 step 2 on the distro path: a group
     * message (`entries` from group_sync.js groupEntriesOfPayload: a GROUP_ID
     * entry in either form, of any type, and no distro marker). It is keyed
     * by its LXMF hash (§6.2: same-millisecond invite chunks share their
     * src:ts), and handed to the group handler the direct path uses, as the
     * same record (`record`, _recordOfRead: the carried key bound, §7), or
     * held (§6.5). It never reaches the DM path: no
     * contact, chat, DM message or DM notification is made for it. Its key
     * is recorded only when it is kept; dropped or held, it is forgotten
     * (§6.2). Returns true when kept or held here (the rfed.link
     * acknowledgement), false when dropped.
     */
    _handleDistroGroupMessage(data, record, srcHex, entries) {
        if (!entries.group_id) {
            console.log(`[distro] 👥 Dropped a group message from ${srcHex.slice(0,12)}: its GROUP_ID is not 32 hex characters (§6.1)`);
            return false;
        }
        // The entries the classification read (groupEntriesOfPayload), by
        // the same rule from the fields as the phones key them (RFed SPEC
        // §17.14 "Repeated keys"; lib/retichat_message.js groupInfoOf).
        // Until 2026-10-11 they came from msgpackr's map: a repeated
        // GROUP_ACTION was classified by its first entry and acted on by its
        // last, and a group message beside an unknown ext was dropped here
        // as unreadable.
        const info = record.groupInfo;
        if (!info) {
            console.log(`[distro] 👥 Dropped a group message for group ${entries.group_id.slice(0,8)} from ${srcHex.slice(0,12)}: it cannot be read`);
            return false;
        }
        const hash = toHex(record.hash);
        const key = `grp:${hash}`;
        if (DistroSeen.check(key)) {
            Harness.event("distro-dup", { src: srcHex.slice(0, 12), group: entries.group_id.slice(0, 8) });
            console.log(`[distro] ↩︎ duplicate group message, ignoring (${srcHex.slice(0,12)} ${hash.slice(0,12)})`);
            return true;
        }
        const verdict = this._handleGroupMessage(record, srcHex, record.content.toString(), { ...info, groupId: entries.group_id },
            { via: "distro", blob: data, hash });
        if (verdict === "kept") return true;
        DistroSeen.forget(key);
        return verdict === "held";
    },

    /** A blob the distro's node handed over (fan-out, PULL, or a held
     *  arrival replayed): handled after every blob before it, one at a time
     *  and in the order they came (_handleDistroBlobNow), as the synchronous
     *  handler took them. Resolves to whether it was kept or held here. */
    _handleDistroBlob(distroHash, blob) {
        const turn = this._distroBlobs.then(() => this._handleDistroBlobNow(distroHash, blob));
        this._distroBlobs = turn.catch(() => false);
        return turn;
    },

    async _handleDistroBlobNow(distroHash, blob) {
        try {
            const data = Buffer.from(blob);
            if (data.length < 48) return false;
            // blob format: [dest_hash(16) | EC_encrypted(lxmf_data)]
            const destHash = data.subarray(0, 16);
            const myLxmfHash = DistroManager.lxmfDeliveryHash;
            if (!destHash.equals(Buffer.from(myLxmfHash, "hex"))) {
                console.log(`[distro] Blob not for us: ${destHash.toString("hex").slice(0,12)}`);
                return false;
            }
            // Decrypt with distro identity
            const opened = await DistroManager.identity.decrypt(data.subarray(16));
            const decrypted = opened ? Buffer.from(opened.plaintext) : null;
            if (!decrypted || decrypted.length < 80) return false;
            const srcHash = decrypted.subarray(0, 16);
            const srcHashHex = srcHash.toString("hex");
            const payloadBytes = decrypted.subarray(80);
            // A payload that repeats a key, has a key Python cannot hash or
            // nests past depth 493 is refused whole here, before any field
            // is read, with one line, as Python LXMF refuses it (RFed SPEC
            // §17.14 "Repeated keys", "Unhashable keys", "Nesting";
            // msgpack_keys.js refuseAsPython; the catch below adds none).
            // Then lib/lxmf reads it, its fields keyed as the phones key
            // them; an ext it does not know is kept as read, so the fields
            // (and the attachments) are never lost to one (Android 702e5fb:
            // such a map from a stranger lost the text for good, and every
            // later copy was deduped as seen).
            refuseAsPython(payloadBytes, `distro message from ${srcHashHex.slice(0, 12)}`);
            const message = await readMessage(Uint8Array.from(Buffer.concat([destHash, decrypted])));
            if (!message) {
                console.log(`[distro] A message from ${srcHashHex.slice(0,12)} is no LXMF message — dropped`);
                return false;
            }
            const record = await this._recordOfRead(message, "distro");
            const { fields } = record;
            const ts = record.timestamp;
            const content = record.content.toString();
            const found = record.attachments;
            const unreadable = found.skipped || record.fieldsUnreadable;
            // Whether D signed it, not just addressed it from D: anyone can
            // encrypt to D's announced public key and claim source D. Its
            // LXMF signature checked under D's own key, over the payload as
            // signed (a stamp left out: lib/lxmf validityOf). §17.11 rule 2,
            // §17.12 rule 2, §11.1 rule 2.
            const distroSigned = (await validityOf(message, DistroManager.identity)) === Validity.VALIDATED;

            // RFed SPEC §17.12: a channel membership message from another
            // device of this distro (handled below, after the §17.11 copy).
            const channelSync = readChannelSync(payloadBytes);

            // GROUPS-DISTRO-DESIGN.md §6.1 step 2, ahead of the src:ts key: a
            // group message goes to the group handler, never to the DM path
            // below (_handleDistroGroupMessage). One that carries a distro
            // marker is no group message (groupEntriesOfPayload).
            // RFed SPEC §17.14 group sync (GROUPS-DISTRO-DESIGN.md §6.1 step 1,
            // §11), beside the §17.12 one and ahead of the src:ts key: judged
            // on its LXMF hash (gsync:<hash>), its rules and its apply table
            // (_handleDistroGroupSync).
            const groupSync = channelSync ? null : readGroupSync(payloadBytes, myLxmfHash);
            if (groupSync) {
                return this._handleDistroGroupSync(groupSync, {
                    hash: toHex(message.hash),
                    fromDistro: srcHashHex === myLxmfHash,
                    signedByDistro: () => distroSigned,
                    signature: toHex(message.signature),
                    blob: data,
                });
            }
            // Read from the payload's bytes, as the phones' unwrap reads them
            // (group_sync.js groupEntriesOfPayload): a fields map msgpackr
            // could not decode (an ext type it did not know) still shows its
            // group, and the message is dropped in the group branch, said,
            // never filed as a DM (§6.4). Until the review of 96fffd9 it was
            // read from the decoded map, empty for such a message, and the
            // message went down the DM path.
            const groupEntries = channelSync ? null : groupEntriesOfPayload(payloadBytes);
            if (groupEntries?.has_group_id) return this._handleDistroGroupMessage(data, record, srcHashHex, groupEntries);

            // Idempotency: the same blob is delivered more than once (see
            // DistroSeen). Drop repeats before they reach the store, or the
            // conversation fills with duplicates of every message. A
            // membership message is told apart by its LXMF message hash too
            // (dest | src | the signed payload): every one has source D and no
            // content, so two that two of the user's devices send in the same
            // millisecond would otherwise be one, and the devices would end
            // in different states (§17.12 rule 5).
            const dedupKey = channelSync
                ? `${srcHashHex}:${ts}:${toHex(message.hash).slice(0, 16)}`
                : `${srcHashHex}:${ts}`;
            if (DistroSeen.check(dedupKey)) {
                Harness.event("distro-dup", { src: srcHashHex.slice(0, 12), ts });
                console.log(`[distro] ↩︎ duplicate, ignoring (${srcHashHex.slice(0,12)} ts=${ts})`);
                return true; // already held
            }
            // Nothing kept: un-record it, so a later copy is not answered
            // "already held" (see above), and tell the caller.
            const dropped = () => { DistroSeen.forget(dedupKey); return false; };

            // RFed SPEC §17.11 sent-message sync: another device of this
            // distro sent a message as the distro and propagated a copy here.
            // It is "me" talking, so it belongs in the conversation with the
            // recipient (0xFC) as an OUTGOING bubble, not as a message from
            // the distro address. Mirrors Retichat-android / Retichat-ios,
            // which read the same marker through distro.rs sent_to / sent_by.
            // Dedupe above already recorded it (same src:ts key as every
            // fan-out message), so a copy that arrives by stream and by PULL
            // is stored once, and an own echo stays dropped on re-delivery.
            // Read from the fields as the phones key them (integer keys of
            // any width, a float key no field: lib/lxmf), a str or bin each
            // (lib/message_fields.js customText), never from msgpackr's
            // map: until 2026-10-11 an array [R] in 0xFC was R here, a float
            // key 251.0 the marker.
            const sentCopy = distroSentCopyFromFields(record.groupFields);
            if (sentCopy) {
                // SPEC §17.11 receive rules, in order; the first drop ends it.
                // Rule 1, source.
                if (srcHashHex !== myLxmfHash) {
                    console.warn(`[distro] ⚠️ Sent-copy marker from ${srcHashHex.slice(0,12)}, not our distro — ignored (§17.11 rule 1)`);
                    return dropped();
                }
                // Rule 2, signature. Stored as "me", so the source must really
                // be the distro's key, not just its address (signedByDistro).
                if (!distroSigned) {
                    console.warn(`[distro] ⚠️ Sent-copy for ${sentCopy.toHex?.slice(0,12) ?? "?"} fails the distro signature — dropped (§17.11 rule 2)`);
                    return dropped();
                }
                // Rule 3, own echo.
                if (sentCopy.byHex === (this.ownHash ?? ownLxmfDestinationHash())) {
                    // Held: the copy is this device's own message, stored
                    // here when it was sent. It stays recorded as seen.
                    console.log(`[distro] ↩︎ own sent-copy echo for ${sentCopy.toHex?.slice(0,12) ?? "?"} — dropped (§17.11 rule 3)`);
                    return true;
                }
                // Rule 4, recipient: 32 hex and never D itself (no copy is
                // sent for a message to D; filing one would open a chat with
                // the distro address).
                if (!sentCopy.toHex || sentCopy.toHex === myLxmfHash) {
                    console.warn(`[distro] ⚠️ Sent-copy with a malformed 0xFC recipient from device ${sentCopy.byHex.slice(0,12) || "?"} — dropped (§17.11 rule 4)`);
                    return dropped();
                }
                const recipientHex = sentCopy.toHex;
                // REACTIONS-DESIGN.md §5.2: the copy of a reaction the user
                // made as the distro, in the chat with the recipient: applied
                // there as the distro's reaction, by M's REACTION_TO, and no
                // bubble, row or chat is made for it.
                const reaction = record.reaction;
                if (reaction && !reaction.notAMap) {
                    this._learnDistroSibling(myLxmfHash, sentCopy.byHex, "a sent-copy");
                    const applied = this._takeReaction(reaction, { store: MsgStore, convHash: recipientHex, reactor: myLxmfHash,
                        at: sentTimeMs(ts), where: `the chat with ${recipientHex.slice(0,12)} (a sent-copy from device ${sentCopy.byHex.slice(0,12) || "?"})`, byPostId: false });
                    return applied ? true : dropped();
                }
                // No contact request and no stranger filter: this device's own
                // side of a conversation opens it. No notification either —
                // nobody is told about their own message. The recipient is
                // no contact for it (James, 2026-10-02: only the user adds
                // one): a hidden row, as iOS and Android make a plain row
                // (ensureContact), and the conversation shows in the chat
                // list by its messages (ContactStore.chats).
                ContactStore.keep(recipientHex);
                // "sent", never "proved"/"delivered": this device holds no
                // evidence of delivery, only that the distro said it. §17.11
                // copies are text only (SPEC: "attachments are not copied"),
                // so a message that carried only attachments arrives empty:
                // it shows iOS's placeholder (ChatRepository.swift
                // handleDistroSentCopy), not an empty bubble. Attachments a
                // copy does carry are kept like any other.
                const placeholder = !content.trim() && !found.length && !unreadable;
                // M's LXMF hash, when the copy names it (key 12): a
                // reaction to M then finds it here (§5.2).
                const sentHash = sentHashFromFields(record.groupFields);
                const row = MsgStore.add(recipientHex, {
                    dir: "out", content: placeholder ? DISTRO_ATTACHMENT_PLACEHOLDER : content, status: "sent",
                    srcHash: myLxmfHash, destHash: recipientHex, via: "distro",
                    timestamp: sentTimeMs(ts),
                    ...(sentHash ? { lxmfHash: sentHash } : {}),
                });
                const stored = found.length || unreadable
                    ? this._keepAttachments(MsgStore, recipientHex, row, found, record.fieldsUnreadable)
                    : row;
                ContactStore.touch(recipientHex);
                console.log(`[distro] 📤 Synced sent message to ${recipientHex.slice(0,12)} from device ${sentCopy.byHex.slice(0,12)}: "${content.slice(0,60)}"`);
                // §9.1 (GROUPS-DISTRO-DESIGN.md): its 0xFD is a device of D.
                this._learnDistroSibling(myLxmfHash, sentCopy.byHex, "a sent-copy");
                Harness.event("distro-sent-sync", { to: recipientHex.slice(0, 12), by: sentCopy.byHex.slice(0, 12) });
                this._onMsg.forEach(fn => fn(stored, recipientHex));
                return true;
            }

            // RFed SPEC §17.12 membership sync: another device of this distro
            // joined or left a channel. Read before the delivery-notification
            // test below, which C also passes: it carries an empty 0x0C and no
            // content so that clients older than §17.12 drop it.
            if (channelSync) {
                return (await this._handleDistroChannelSync(channelSync, {
                    fromDistro: srcHashHex === myLxmfHash,
                    signedByDistro: srcHashHex === myLxmfHash && distroSigned,
                })) ? true : dropped();
            }

            // A Distro control message this build does not act on (a kind a
            // newer client added, or a transfer, which goes to a Device
            // Address) is no message: until 2026-10-24 it was stored as one,
            // "[Attachment not available …]" from the Distro Address in the
            // chat list (James: none of our sync packets may make a chat).
            const distroType = distroControlType(record.groupFields);
            if (distroType !== null) {
                console.log(`[distro] Distro control message ${distroType} from ${srcHashHex.slice(0,12)} is no kind this build acts on — dropped, not a message`);
                return dropped();
            }

            // REACTIONS-DESIGN.md §3 on Distro Fanout: a reaction to a
            // message of the chat with its source, applied there by the
            // message's LXMF hash, or dropped with one line; never a bubble,
            // a row or a chat. Ahead of the delivery notification test,
            // which a ticketed reaction (no content) would pass. One whose
            // signature fails is not its source's. A 0x40 that is no map is
            // no reaction: the message goes on as it always did.
            const reaction = record.reaction;
            if (reaction?.notAMap) {
                console.log(`[distro] Message from ${srcHashHex.slice(0,12)}: ${reaction.problem}; read as a message, not a reaction`);
            } else if (reaction) {
                if (record.signatureState === "invalid") {
                    console.log(`[retichat] reaction dropped: its signature does not verify, so it is not ${srcHashHex.slice(0,12)}'s (Distro Fanout)`);
                    return dropped();
                }
                const applied = this._takeReaction(reaction, { store: MsgStore, convHash: srcHashHex, reactor: srcHashHex,
                    at: sentTimeMs(ts), where: `the chat with ${srcHashHex.slice(0,12)} (Distro Fanout)`, byPostId: false });
                return applied ? true : dropped();
            }

            // Delivery notifications now arrive here too. Since we send as the
            // distro, the recipient's ticket reply is addressed to the distro
            // and reaches us fanned out rather than direct. It carries a ticket
            // and no content; storing it would post an empty bubble. One that
            // carries an attachment is a message, and only a ticket of ours
            // counts: the reference's [expires, ticket] never does
            // (LXMF_BEHAVIOUR.md §9, lib/lxmf isDeliveryNotification, as on
            // the direct path).
            if (isDeliveryNotification(message)) {
                const ticket = notificationTicketOf(fields);
                const pending = ticket ? this._pendingTickets.get(ticket) : null;
                if (pending) {
                    this._pendingTickets.delete(ticket);
                    console.log(`[distro] ✅ PROOF (LXMF via distro) ticket=${ticket.slice(0,8)}… from ${srcHashHex.slice(0,12)}`);
                    if (pending.onProof) pending.onProof(pending.messageId);
                    else MsgStore.updateStatus(pending.contactHash, pending.messageId, "proved");
                    this._onMsg.forEach(fn => fn(null, pending.contactHash));
                    return true; // its proof was taken
                }
                console.log(`[distro] delivery notification from ${srcHashHex.slice(0,12)} for a ticket that is not one we are waiting on — dropped`);
                return dropped();
            }
            // One with LXMF's own [expires, ticket] instead is no notification
            // of this client's (§9), and filing it would post an empty
            // bubble: dropped, as on the direct path (_takeLxmfMessage) and
            // as before the switch.
            if (!content && !found.length && !unreadable && fields.has(Field.TICKET)) {
                console.log(`[distro] delivery notification from ${srcHashHex.slice(0,12)} for a ticket that is not one we are waiting on — dropped`);
                return dropped();
            }

            console.log(`[distro] 📥 Message from ${srcHashHex.slice(0,12)}: "${content.slice(0,60)}"`);
            // Keep the sender's row and store the message. No privacy filter
            // here: mail to the distro is mail to this person (iOS
            // handleDistroMessage, Android onDistroMessageReceived). The row
            // is hidden and not allowlisted, as the phones make a plain row
            // (ensureContact): the sender is no contact until the user adds
            // them (James, 2026-10-02), the conversation shows in the chat
            // list by its messages (ContactStore.chats), and a DM from the
            // sender to this device's own address still needs the user to
            // add or answer them.
            ContactStore.keep(srcHashHex);
            // DISPLAY_NAMES.md §5.2 on the distro path too: the sender's 0xD1,
            // taken according to the LXMF signature, checked here exactly as
            // on the direct paths (_recordOfRead).
            const signatureState = record.signatureState;
            if (signatureState !== "validated") console.log(`[distro] Message from ${srcHashHex.slice(0,12)}: signature ${signatureState}`);
            ContactStore.acceptMessageName(srcHashHex, record.displayName, signatureState, ts);
            // Its attachments, as on the direct path. With neither text nor
            // an attachment to show, iOS's placeholder stands in
            // (RfedDistroClient.swift DistroMessageStore.stored), not an
            // empty bubble.
            const placeholder = !content.trim() && !found.length && !unreadable;
            const row = MsgStore.add(srcHashHex, { dir: "in", content: placeholder ? DISTRO_ATTACHMENT_PLACEHOLDER : content,
                status: "delivered", srcHash: srcHashHex, via: "distro", lxmfHash: toHex(message.hash),
                timestamp: sentTimeMs(ts) });
            const stored = found.length || unreadable
                ? this._keepAttachments(MsgStore, srcHashHex, row, found, record.fieldsUnreadable)
                : row;
            ContactStore.touch(srcHashHex);
            // Pass the stored message, not null: listeners read a null `msg` as
            // a proof-only event and only repaint status ticks, so a distro
            // message used to land in storage without ever reaching the UI.
            this._onMsg.forEach(fn => fn(stored, srcHashHex));
            return true;
        } catch(e) {
            // A refused payload was said where it was refused, once.
            if (!isRefusal(e) && !(e instanceof PayloadRefused)) console.error(`[distro] Failed to handle blob:`, e);
            return false;
        }
    },

    async openChannel(channelName) {
        const channel = ChannelStore.get(channelName);
        if (!channel) return;
        this._rfedOpenedChannelHashes.add(channel.channelHash);
        await this._ensureChannelSubscribed(channel);
        // One page on every explicit open, as Android and iOS pull when the
        // channel screen opens: what the node queued for this device under
        // the channel (RFed.md §4.4). The pages after it are the user's:
        // "Load earlier messages" (pullChannel). What a hello lists as
        // waiting is pulled by the run after it (_runAfterHello).
        await this.pullChannel(channelName);
    },

    /** What the channel's "Load earlier messages" control shows
     *  (App._buildChannelLoadMore): whether a pull is running, and whether
     *  the last page that came said the node holds more (its `more`).
     *  Nothing is known before the first pull completes. */
    channelPullState(channelName) {
        const channel = ChannelStore.get(channelName);
        const state = channel ? this._rfedPullState.get(channel.channelHash) : null;
        return { inFlight: state?.inFlight === true, morePending: state?.morePending === true };
    },

    /**
     * `/channel/pull channel` (RFed.md §4.4): one page of what the node
     * queued for this device under the channel, `[true, [post, ...], more]`
     * (§3.5), oldest first; each post is handled in the channel's wire form
     * `channel | post` (_handleChannelPacket). One pull per channel at a
     * time (the in-flight guard). The page's `more` is recorded, never
     * followed here: the channel shows "Load earlier messages" while it is
     * true, and the next page is the user's (App._buildChannelLoadMore);
     * the run after a hello follows it a few pages (_pullListedChannel).
     * A refusal `no_identity` or `no_hello` closes the link
     * (_rfedRefusalClosesLink); any refusal rejects, saying why. The
     * rfed.link generation of a completed pull is recorded. Resolves to
     * whether the node holds more.
     */
    async pullChannel(channelName) {
        const channel = ChannelStore.get(channelName);
        if (!channel) return false;
        const key = channel.channelHash;
        const current = this._rfedPullState.get(key);
        if (current?.inFlight) return current.morePending !== false;
        this._rfedPullState.set(key, {inFlight: true, morePending: current?.morePending, gen: current?.gen});
        this._onMsg.forEach(fn => fn({kind: "channel-pull-start"}, channelName));
        this.busy("pull", true);
        try {
            const channelBytes = Buffer.from(key, "hex");
            const answer = await this._rfedRequest(Rfed.PATH.CHANNEL_PULL, Rfed.channelPull(channelBytes));
            const page = Rfed.readPage(answer);
            if (!page.ok) {
                console.warn(`[retichat] 📡 channel PULL of #${channelName} not answered with a page (${Rfed.describe(page)})`);
                this._rfedRefusalClosesLink(page, "📡 channel /channel/pull");
                throw new Error(`channel pull: ${Rfed.describe(page)}`);
            }
            for (const post of page.items) {
                await this._handleChannelPacket(Buffer.concat([channelBytes, post]));
            }
            this._rfedPullState.set(key, {inFlight: false, morePending: page.more, gen: this._rfedLinkGeneration, got: page.items.length});
            if (page.more) console.log(`[retichat] 📡 More is queued for #${channelName} — "Load earlier messages" pulls the next page`);
            return page.more;
        } catch(e) {
            this._rfedPullState.set(key, {inFlight: false, morePending: current?.morePending, gen: current?.gen});
            throw e;
        } finally {
            this.busy("pull", false);
            this._onMsg.forEach(fn => fn({kind: "channel-pull-complete"}, channelName));
        }
    },

    /**
     * What a hello lists as waiting under the channel `ch` (RFed.md §3.2,
     * list 4): pulled page after page while the node says more, up to
     * RFED_HELLO_PULL_PAGES, as the phones pull it (iOS
     * RfedChannelClient.pullListed); what is left after them comes with the
     * channel's "Load earlier messages". A page that brought nothing ends
     * it. Never rejects: a failure is said.
     */
    async _pullListedChannel(ch) {
        for (let pages = 0; pages < RFED_HELLO_PULL_PAGES; pages++) {
            let more;
            try {
                more = await this.pullChannel(ch.channelName);
            } catch (e) {
                console.warn(`[retichat] 📡 RFed hello: #${ch.channelName} not pulled: ${e.message}`);
                return;
            }
            // A page that brought nothing ends it, whatever it says: pulling
            // again would repeat the same answer (as _pullDistroMessages).
            if (!more || this._rfedPullState.get(ch.channelHash)?.got === 0) return;
        }
        console.log(`[retichat] 📡 RFed hello: #${ch.channelName} pulled ${RFED_HELLO_PULL_PAGES} pages, more is queued: "Load earlier messages" pulls it`);
    },

    /** The user's join of a channel: persist + subscribe (queues if pub key
     *  unknown). A channel not in the list is the user's own change, which
     *  goes to the distro's other devices (RFed SPEC §17.12). */
    async joinChannel(channelName) {
        if (!this._cfg.rfedNodeHash) throw new Error("No RFed node configured");
        const existing = ChannelStore.get(channelName);
        if (existing && existing.isSubscribed) {
            console.log(`[retichat] 📡 Already in channel #${channelName}`);
            this.openChannel(channelName).catch(e => {
                console.warn(`[retichat] 📡 Channel activation failed for #${channelName}:`, e.message);
            });
            return existing;
        }

        const ch = ChannelStore.join(channelName, this._cfg.rfedNodeHash, toHex(await channelHash(channelName)));
        // §17.12: recorded (rule 5) and sent to the other devices of the
        // distro, if this device holds one, once per change.
        this._syncChannelMembership("join", ch);
        ChannelMsgStore.add(channelName, {
            dir: "system", content: `You joined #${channelName}`,
            status: "delivered",
        });
        this._onMsg.forEach(fn => fn({kind: "channel-joined"}, channelName));

        (async () => {
            try {
                await this._ensureChannelSubscribed(ch);
                await this.openChannel(channelName);
                this._onMsg.forEach(fn => fn({kind: "channel-activated"}, channelName));
            } catch(e) {
                ChannelMsgStore.add(channelName, {
                    dir: "system",
                    content: `Channel connection failed: ${e.message}`,
                    status: "failed",
                });
                this._onMsg.forEach(fn => fn({kind: "channel-activation-failed"}, channelName));
                console.warn(`[retichat] 📡 Channel activation failed for #${channelName}:`, e.message);
            }
        })();

        return ch;
    },

    /** The user's leave of a channel: it is gone from this device at once,
     *  then unsubscribed; the change goes to the distro's other devices
     *  (RFed SPEC §17.12). Resolves once rfed has answered the
     *  unsubscribe (a failure is logged, as it always was). */
    async leaveChannel(channelName) {
        const ch = ChannelStore.get(channelName);
        if (!ch) return;
        const left = this._leaveChannelHere(ch);
        this._syncChannelMembership("leave", ch);
        await left;
    },

    /**
     * Leave `ch` on this device, by the user's action or a sibling's
     * (§17.12 rule 6): its posts, its names and its entry go now, so the
     * list is what the user last chose whatever rfed answers, and no later
     * join finds it still listed; then /channel/unsubscribe (RFed.md §4.1),
     * after any subscription still in flight for it. Until 2026-10-03 the
     * subscription stayed memoised after a leave, so joining the channel
     * again in the same connection never subscribed. Resolves when it is
     * done; never rejects (a failure is logged, and the next hello, which
     * still lists the channel, unsubscribes it). Sends no membership
     * message. `synced` says the leave is a sibling's (§17.12 rule 6).
     */
    _leaveChannelHere(ch, synced = false) {
        const { channelName, channelHash: key } = ch;
        const subscribing = this._rfedSubscriptionPromises.get(key);
        this._rfedSubscriptionPromises.delete(key);
        this._rfedOpenedChannelHashes.delete(key);
        ChannelMsgStore.remove(channelName);
        ChannelSenderNamesStore.forget(channelName);
        ChannelPostNamesStore.forget(channelName);
        ChannelStore.leave(channelName);
        // `synced`: a sibling's leave, which closes the channel if it is open
        // here (App._wire); the user's own leave closes it itself.
        this._onMsg.forEach(fn => fn({kind: "channel-left", synced}, channelName));

        const unsubscribe = () => this._unsubscribeChannel(channelName, ch.rfedNodeHash);
        const unsubscribed = (subscribing ? subscribing.then(unsubscribe, unsubscribe) : unsubscribe())
            .catch(e => console.warn(`[retichat] 📡 Unsubscribe failed:`, e.message));
        this._rfedUnsubscribes.set(key, unsubscribed);
        unsubscribed.then(() => {
            if (this._rfedUnsubscribes.get(key) === unsubscribed) this._rfedUnsubscribes.delete(key);
        });
        return unsubscribed;
    },

    /** Send a message to a channel: the `/channel/publish` request on
     *  rfed.link. Resolves once rfed has the post (its answer, or its echo
     *  of the post, lib/channel_publish.js) and rejects when it failed; the
     *  bubble follows each status (_setChannelPostStatus). */
    async sendChannelMessage(channelName, content) {
        if (!IdMgr.has) throw new Error("No identity");

        // RFed-spec/Channel.md "Distro holders" (James, 2026-10-03): a post
        // is signed by the posting identity, the distro when this device
        // holds one (as a DM is, sendingIdentity), otherwise the device. Its
        // source, the key in its prelude and its signature are that
        // identity's, so readers see one sender for all of the user's
        // devices, at the address the user gives contacts. Subscribing,
        // the stream, pulls and the link's identify stay the device's.
        // Decided once, here: the record, the echo key, the packing and the
        // name state all take this one.
        const poster = this.sendingIdentity();
        const posterHash = addressHexOf(poster.identity.publicKey, "lxmf.delivery");
        // The post's identity is (source, timestamp) (Channel.md
        // "Deduplication"): its record keeps the timestamp it is packed
        // with, so rfed's echo of it, live or pulled after a reload, is
        // dropped against it. One already held here would make two posts
        // one; the next free millisecond is this one's.
        let postedAt = Date.now();
        while (ChannelMsgStore.held(channelName, posterHash, postedAt)) postedAt++;
        // The post's record, whatever becomes of it: its identity is the
        // one it is packed with, never the store's own clock (ChannelMsgStore
        // .add stamps Date.now() on a record that has none, which is another
        // millisecond whenever the loop above moved on, or the clock did).
        const record = { dir: "out", content, srcHash: posterHash, timestamp: postedAt };

        // D3: a post with the exchange down fails now and is never sent
        // (see sendMessage).
        if (this._exchangeIsDown()) {
            const failed = ChannelMsgStore.add(channelName, { ...record, status: "failed" });
            ChannelStore.touch(channelName);
            console.warn(`[retichat] ✗ Post to #${channelName} not sent: the exchange is down`);
            this._onMsg.forEach(fn => fn({kind: "channel-send-complete"}, channelName));
            return failed;
        }

        // Add outgoing message optimistically
        const outMsg = ChannelMsgStore.add(channelName, { ...record, status: "sending" });
        ChannelStore.touch(channelName);
        this._onMsg.forEach(fn => fn({kind: "channel-send-pending"}, channelName));
        return this._publishChannelPost(channelName, outMsg, poster);
    },

    /**
     * Publishes the stored channel post `outMsg`, signed by `poster`
     * (sendChannelMessage; or, LXMF_BEHAVIOUR.md §11.1, one carried on from
     * a stopped session, _dispatchQueued). `again`: the user's Send again of
     * an unconfirmed post (sendAgain), which goes as the same post, the
     * bytes it went with (`postWire`). Just before its publish is handed to
     * rfed.link, the post is marked as gone out, with those bytes, so a
     * session that stops before rfed's answer leaves it unconfirmed
     * (_decideStoppedSends); they are let go once it is sent or failed.
     */
    async _publishChannelPost(channelName, outMsg, poster, { again = false } = {}) {
        // A send of this session's (§11.1: never decided as a stopped one's).
        this._liveSends.add(outMsg.id);
        // Not gone out yet, unless it went before: a post sent again stays
        // gone out, so a session that stops before it goes again leaves it
        // unconfirmed, never published anew as other bytes.
        if (!again) ChannelMsgStore.update(channelName, outMsg.id, { wentOut: false });
        const posterHash = outMsg.srcHash;
        const content = outMsg.content;
        const previousSend = this._rfedSendChain;
        let releaseSend;
        this._rfedSendChain = new Promise(resolve => { releaseSend = resolve; });
        await previousSend;

        let post = null;
        try {
            const ch = ChannelStore.get(channelName);
            if (!ch) throw new Error("Channel not found");
            // Subscribed, so the node's echo of the post comes back to this
            // device (RFed.md §4.3: the poster's own device included).
            await this._ensureChannelSubscribed(ch);

            // Pack the channel message, carrying the Channel Display Name
            // when the channel rule says so (DISPLAY_NAMES.md §4.2). It
            // never falls back to the Message Display Name.
            // The rule's state is kept per posting identity (§4.2): readers
            // have never had a name from a distro this device just took up.
            // Sent again (§11.1), it is the post it was: its bytes and the
            // name state they carry.
            let wire, postName, nameDecidedAt;
            if (again) {
                wire = Buffer.from(outMsg.postWire, "hex");
                postName = outMsg.postName ?? null;
                nameDecidedAt = outMsg.nameDecidedAt ?? Date.now();
            } else {
                nameDecidedAt = Date.now();
                postName = ChannelPostNamesStore.decide(channelName, posterHash, OwnNames.channel, nameDecidedAt);
                ({ wire } = await channelLxmPack(channelName, poster.identity, content, postName, outMsg.timestamp));
            }
            const tsMs = outMsg.timestamp;

            // RFed.md §4.2: `/channel/publish [channel, post, stamp or nil]`,
            // the channel being the wire form's first 16 bytes and the post
            // the rest, stamped over SHA-256(channel | post) with 16 rounds
            // at the cost the node's announce gives (§2), or a VIP's own
            // from its hello (§3.2): nil when that is 0 or none
            // (_rfedPostCost; lib/rfed.js postStamp). The publish is a
            // request, which goes whatever its size (a packet, or a request
            // Resource over the link MDU), so no stamp is mined for a send
            // that cannot be made.
            const channelBytes = wire.subarray(0, 16);
            const postBytes = wire.subarray(16);
            const stampCost = this._rfedPostCost();
            // Made as every stamp the node asks is (lib/lxmf's nodeStamps:
            // off the page, one at a time), the post showing the stamping
            // mark meanwhile (_shownStatus), as every message does.
            let stamp = null;
            if (stampCost) {
                const maker = this._lxmf?.nodeStamps ?? (this._nodeStampMaker ??= new StampMaker());
                let making = null;
                this._countStamping?.(channelName, outMsg.id, true);
                try {
                    // §8.5: its average, when its work starts, and Cancel.
                    stamp = await Rfed.postStamp(channelBytes, postBytes, stampCost, { maker, onMaking: (m) => {
                        making = m;
                        this._stampWaitBegins?.(channelName, outMsg.id, m, { cost: stampCost, kind: "post", cancel: (why) => m.cancel(why), maker });
                        m.started?.then((at) => this._stampWorkStarted?.(outMsg.id, m, at), () => {});
                    } });
                } finally {
                    if (making) this._stampWaitEnds?.(outMsg.id, making);
                    this._countStamping?.(channelName, outMsg.id, false);
                }
            }
            // Only its size is kept below: a post that fails stays tracked,
            // and must not hold its bytes.
            const publish = Rfed.channelPublish(channelBytes, postBytes, stamp);
            const payloadBytes = publish.length;

            if (!this._chanSeenIds) this._chanSeenIds = new Set();
            const echoKey = `${posterHash}:${tsMs}`;
            this._chanSeenIds.add(echoKey);

            // On rfed.link, as every other request to rfed (_rfedRequest):
            // the subscription above already waited for it.
            const link = await this._rfedLinkFor(CHANNEL_PUBLISH_PATH);
            // rfed's answer, or its echo of the post, makes it "sent"; a
            // definite failure, rfed's refusal, or last the request's own
            // budget, "failed" (lib/channel_publish.js). Tracked before the
            // publish can go, so no echo outruns it.
            post = this._channelPublishes.track(echoKey, {
                sent: ({ via, late }) => {
                    // RFed has the post, so what it carried is recorded for
                    // the channel rule (§4.2).
                    if (postName) ChannelPostNamesStore.recordIncluded(channelName, posterHash, postName, nameDecidedAt);
                    ChannelMsgStore.update(channelName, outMsg.id, { postWire: undefined });
                    this._setChannelPostStatus(channelName, outMsg.id, "sent");
                    console.log(`[retichat] 📡 Channel message accepted by RFed on #${channelName} (${via}`
                        + `${post.leftAt === null ? "" : `, ${Date.now() - post.leftAt} ms after rfed held it`}; ${payloadBytes}B, stamp=${!!stamp})`
                        + (late ? "; it had been shown failed" : ""));
                },
                failed: (why) => {
                    ChannelMsgStore.update(channelName, outMsg.id, { postWire: undefined });
                    this._setChannelPostStatus(channelName, outMsg.id, "failed");
                    console.warn(`[retichat] 📡 Channel post to #${channelName} failed: ${why}`);
                },
            });
            const tracked = post;
            // On rfed.link; its §1 watch is lib/channel_publish.js's, which
            // starts when rfed holds the post: the packet handed on, or the
            // request Resource proved ("delivered"). The link keeps no watch
            // of its own for it (one line per silence).
            // Kept waiting when the exchange reports its packet lost: the post
            // fails then, at once, and rfed's answer, should it still come,
            // makes it "sent" (_onPacketsLost).
            // §11.1: handed to rfed.link now, it may have left: marked so,
            // with the bytes it goes as, so it can go again as the same post.
            ChannelMsgStore.update(channelName, outMsg.id, { wentOut: true, postWire: toHex(wire), postName, nameDecidedAt });
            const request = this._requestKeptWhenLost(link, CHANNEL_PUBLISH_PATH, msgpack.raw(publish), { watch: false },
                ({ reason }) => this._channelPublishes.failed(tracked, `its packet was lost (${reason})`));
            request.once("delivered", () => this._channelPublishes.left(tracked));
            request.response.then(
                ({ data }) => {
                    this._heardOn(link);
                    // §4.2: a device refused `stamp_invalid` asks the network
                    // for the node's announce before it stamps another post:
                    // the cost may have changed.
                    const read = Rfed.readAccepted(data);
                    if (Rfed.isRefused(read, Rfed.REASON.STAMP_INVALID)) this._askRfedAnnounce("a post refused stamp_invalid");
                    else this._rfedRefusalClosesLink(read, CHANNEL_PUBLISH_PATH);
                    this._channelPublishes.answered(tracked, data);
                },
                // Lost with the exchange's batch, the link closed, or no
                // answer: the post fails now. rfed's echo of the post, should
                // rfed have taken it after all, still makes it "sent"
                // (lib/channel_publish.js).
                (e) => this._channelPublishes.unanswered(tracked, e.message),
            );
            await post.outcome;
        } catch(e) {
            if (post) {
                // The post's own failure (a no-op once it has an outcome).
                this._channelPublishes.failed(post, e.message);
            } else {
                // Its stamp cancelled (§8.5): not sent, saying so.
                if (e?.code === "cancelled") ChannelMsgStore.update(channelName, outMsg.id, { sendError: e.message });
                this._setChannelPostStatus(channelName, outMsg.id, "failed");
                console.warn(`[retichat] 📡 Channel send failed for #${channelName}:`, e.message);
            }
            throw e;
        } finally {
            releaseSend();
            this._onMsg.forEach(fn => fn({kind: "channel-send-complete"}, channelName));
        }
        return outMsg;
    },

    /**
     * The one way a channel post's status changes: the store, then the
     * status event (msg null) the open chat repaints its bubbles from
     * (App._wire), as for a DM or a group message. Until 2026-10-01 a
     * channel post's "sent" and "failed" reached the store and no event
     * said so, so its bubble kept "sending" (lib/channel_publish.js).
     */
    _setChannelPostStatus(channelName, msgId, status) {
        const m = ChannelMsgStore.updateStatus(channelName, msgId, status);
        if (m) this._onMsg.forEach(fn => fn(null, channelName));
        return m;
    },

    disconnect() {
        // What stopped this connection, said by a request it closes under it
        // ("cancelled by …", never "failed"): reconnect() and the tab
        // takeover name themselves in _stopWhy.
        if (this._endpoint) this._stopReasons?.set(this._endpoint, this._stopWhy ?? "disconnect()");
        this._stopWhy = null;
        if (this._annTimer) { clearInterval(this._annTimer); this._annTimer = null; }
        // A network stamp's search is this connection's: the next one's
        // first _announce() starts it again (_searchStamp).
        this._stampSearch?.abort();
        this._stampSearch = null;
        this._distroAnnounceWaits = null;
        // The path requests still waiting for their stamps are not sent.
        this._endpoint?.stop();
        // A stopped tab (taken over by another, or reconnecting) re-drives
        // nothing: no page events, and no persistent link re-opens. The
        // links below close as INITIATOR_CLOSED, which never re-opens, and
        // _rfedLinks is cleared before their (deferred) close events run.
        this._unhookPageLifecycle();
        this._rfedReopenArmed.clear();
        this._distroPullInFlight = null;
        // A stopped tab's registration in flight is not the next
        // connection's: left in place, the next connection's own joined it
        // and was never sent, while it waited on an rfed.link attempt of the
        // stopped interface and failed on that attempt's own timeout (review
        // of 2026-09-30). One that ends late touches nothing of the next
        // connection (_registerDistro). The next connection's hello says
        // what the node holds (RFed.md §3.2), and its run registers what the
        // node has lost (_runAfterHello).
        this._registerDistroInFlight = null;
        this._rfedNode = null;
        this._rfedLxmfTerms = null;
        this._rfedHello = null;
        this._rfedHelloRun = null;
        this._rfedHelloParked = null;
        this._rfedHelloAgainInFlight = null;
        this._rfedForgetting = null;
        // The backup, as this connection held it (RFed.md §7.3): the node in
        // use is decided again at the next start (connect), the nodes heard
        // and the refusals are this connection's, and its links beside the
        // held one close (what they carried is decided by their close).
        this._rfedUsing = null;
        this._nodesHeard.clear();
        this._backupRefused.clear();
        this._backupNamed = null;
        this._homeAnswered = false;
        this._backupInStepWaits = null;
        this._rfedProbe = null;
        this._backupBackRun = null;
        for (const link of this._rfedVisits) {
            try { link.close(); } catch(e) {}
        }
        this._rfedVisits.clear();
        this._pendingTickets.clear();
        // The uploads made for the distro that still wait for their proof:
        // none can come now (the proof's entry goes just below, and the
        // links close). Each is decided lost, said in the log and the
        // Harness, and no §1 line follows for a proof nobody waits for any
        // more; what it carried stays owed, and the next connection sends it
        // when its rfed.link comes up (lib/distro_outbox.js). Until
        // 2026-10-03 they were left open: the §1 watch fired 5 s later,
        // saying the proof or the exchange would decide it though neither
        // could, and nothing ever said they had ended.
        this._distroUploads.cut("the connection stopped before the RFed node answered it");
        for (const tid of this._pendingTimeouts.values()) clearTimeout(tid);
        this._pendingTimeouts.clear();
        for (const link of this._rfedLinks.values()) {
            try { link.close(); } catch(e) {}
        }
        this._rfedLinks.clear();
        this._rfedLinkPromises.clear();
        this._rfedServiceReady.clear();
        this._rfedServicePathsRequested = false;
        this._propagationPathRequested = false;
        this._pathAskedAt.clear();
        for (const waiters of this._rfedServiceWaiters.values()) {
            waiters.forEach(waiter => waiter.reject(new Error("Disconnected before RFed service became reachable")));
        }
        this._rfedServiceWaiters.clear();
        this._rfedOpenedChannelHashes.clear();
        this._rfedPullState.clear();
        this._rfedSubscriptionPromises.clear();
        this._rfedUnsubscribes.clear();
        // A channel post still waiting for rfed's answer fails as its
        // rfed.link closes above (the request's own failure), and stays
        // tracked: its echo on the next connection makes it "sent"
        // (lib/channel_publish.js).
        this._rfedSendChain = Promise.resolve();
        this._groupPeerReady.clear();
        for (const waiters of this._groupPeerWaiters.values()) {
            waiters.forEach(waiter => waiter.reject(new Error("Disconnected before group member became reachable")));
        }
        this._groupPeerWaiters.clear();
        this._groupPathsRequested.clear();
        this._groupFallbacks.clear();
        this._propagationInitialized = false;
        this._initialized = false;
        // The links lib/lxmf holds (to peers, to the propagation node) are
        // bound to the interface being stopped; they close with it.
        for (const link of this._endpoint?.links() ?? []) {
            try { link.close(); } catch(e) {}
        }
        // Disconnect the interface. The PHP node's interface sends what is
        // queued first, the LINKCLOSE of each link closed above among it, and
        // its lastSend settles once that last send is answered or has failed
        // (PostInterface.disconnect). What this returns settles once it has.
        const lastSends = [];
        if (this._iface) {
            try { this._iface.disconnect(); lastSends.push(this._iface.lastSend); } catch(e) {}
        }
        this._endpoint = null; this._iface = null; this._lxmf = null;
        this._connType = "none";
        this._exchangeRefusalWatch?.();
        this._exchangeRefusalWatch = null;
        this.exchangeBlocked = null;
        this.exchangeStopped = null;
        this._exchangeCheck = null;
        this._setStatus("offline");
        return Promise.allSettled(lastSends);
    },

    /**
     * The next connection registers this identity again only once the old
     * interfaces' last sends have ended: a newer registration supersedes the
     * old session's token, and the PHP node would refuse the old interface's
     * last exchange, with the LINKCLOSEs in it (PostInterface.disconnect).
     */
    async reconnect(why = "reconnect()") { this._stopWhy = why; await this.disconnect(); await this.connect(); },
};

// RFed SPEC §17.12 "On the sending device" (James, 2026-10-03): the
// membership messages this device owes a distro it gives up (forgets, or
// replaces by generating or importing another) are dropped then, saying so,
// and never sent if that distro comes back; its sent-copies stay owed to
// that distro. Once now too (DistroManager.onChange runs it at once), for
// what was left owed to a distro given up before this page
// (_dropMembershipOwedToOtherDistros).
// These are the session's work: in a tab that is a window onto the session
// in the shared worker, the worker does them, and SessionViewBridge makes
// them nothing in the tab (LXMF_BEHAVIOUR.md §11.1).
DistroManager.onChange(() => RnsClient._dropMembershipOwedToOtherDistros());
// GROUPS-DISTRO-DESIGN.md §6.5, §9.1: what is held for a distro given up or
// replaced goes, and so do the known siblings of a distro no group here uses.
// Its owed group syncs stay owed (§10.5, kept by the line above).
DistroManager.onChange(() => RnsClient._onDistroChangedForGroups());
// LXMF_BEHAVIOUR.md §4.1: the distro's network stamp is kept as long as the
// distro is on this device.
DistroManager.onChange(() => RnsClient._onDistroChangedForStamp());
// The backup is brought in step after any change to this device's own
// registrations (app-links APPS-NEW-PROTOCOL-PLAN.md §7): a channel joined
// or left, the Distro made, adopted or forgotten; a browser has no relays.
// Each runs once now too (onChange), before any connection: nothing goes
// then (_runBackupInStep).
ChannelStore.onChange(() => RnsClient._backupInStep("this device's channels changed"));
DistroManager.onChange(() => RnsClient._backupInStep("this device's Distro changed"));

// =========================================================================
//  THE SESSION AND ITS TABS (LXMF_BEHAVIOUR.md §11.1)
// =========================================================================

/** What the session does once its identity is loaded, before it connects:
 *  where the session runs (App.start in a tab that runs it, SessionWorker
 *  in the site's shared worker). */
function sessionStartsWork() {
    GroupStore.migrateOwnMemberHash();
    // DISPLAY_NAMES.md §4.2 per posting identity: what this client
    // included in its channel posts before 2026-10-03 was this device's.
    ChannelPostNamesStore.adoptLegacy(ownLxmfDestinationHash());
    // Once, now that the groups hold this device's delivery hash: the
    // members of groups already held pass the privacy filter, as on the
    // phones (ContactStore.allowHeldGroupMembers), but this device's own
    // hashes and its distro's address, which are never a contact.
    ContactStore.allowHeldGroupMembers(GroupStore.getAll(),
        [ownLxmfDestinationHash(), IdMgr.hash, DistroManager.lxmfDeliveryHash].filter(Boolean));
}

/** The stores, by name: a store call a tab makes that writes runs in the
 *  session's worker as the same call (SessionViewBridge, SessionWorker.run). */
const SESSION_STORES = {
    OwnNames, NameLedgerStore, ChannelPostNamesStore, ChannelSenderNamesStore, ChannelMembershipStore,
    DistroOutboxStore, KnownSiblingsStore, HeldGroupArrivalsStore, FilteredInvitesStore, DistroLeftStore,
    ContactStore, MsgStore, DistroSeen, PeerRatchets, GroupStore, PrivacyFilter, GroupMsgStore, ChannelStore, ChannelMsgStore,
};

/** The session's events, by the name they reach the tabs under: the
 *  RnsClient listener list each is said to, in the worker and in a tab. */
const SESSION_EVENTS = { msg: "_onMsg", status: "_onStatus", busy: "_onBusy", tick: "_onTick", sendProgress: "_onSendProgress", attachmentState: "_onAttachmentState" };

// An argument a tab can be sent: an Error as its message.
const forTabs = (value) => (value instanceof Error ? { message: value.message } : value);

/**
 * The session, in the site's shared worker (lib/session_worker.js runs this
 * file there; LXMF_BEHAVIOUR.md §11.1). It takes every tab's port, starts
 * the session from storage once an identity is stored, does what the tabs
 * ask, runs again the store calls they made, and tells them what changes:
 * the storage, the state they draw from, the session's events, and what
 * only a tab can show. A send or a stamp goes on whichever tab asked for it
 * closes, while another is open.
 */
const SessionWorker = {
    host: null,
    started: false,
    tabState: null, // what a tab of today's client would show of the identity's lock (ActiveTab._show), or null
    _starting: null,
    _onScreen: new Map(), // tab -> the channel open on its screen, or null

    start() {
        // The session, for DevTools (chrome://inspect/#workers), as a tab
        // has RetichatTest.
        globalThis.RetichatSession = { client: RnsClient, worker: this, storage: localStorage, distro: DistroManager };
        const host = this.host = new SessionHost({
            version: SESSION_VERSION,
            storage: localStorage,
            state: () => this.state(),
            call: (path, args) => this.call(path, args),
            run: (path, args) => this.run(path, args),
            onPage: (event, tab) => this.page(event, tab),
            onTabs: (count, gone) => { if (gone) this._onScreen.delete(gone); },
            log: (level, line) => console[level]?.(`[session] ${line}`),
        });
        for (const [name, list] of Object.entries(SESSION_EVENTS)) RnsClient[list].push((...args) => host.event(name, args.map(forTabs)));
        // The page tests' harness: what it records here reaches the tabs'
        // (window.Harness there), once per call, not again for the calls it
        // makes itself.
        let saying = 0;
        for (const method of ["recordInbound", "event", "error", "markReady"]) {
            const fn = Harness[method];
            Harness[method] = function (...args) {
                saying++;
                try {
                    return fn.apply(this, args);
                } finally {
                    saying--;
                    if (saying === 0) host.send({ event: "harness", args: [method, args.map(forTabs)] });
                }
            };
        }
        // What only a tab can show: its dialogs.
        for (const name of ["_showDistroImportPrompt", "_showDistroImportError"]) RnsClient[name] = (...args) => host.ui(name, args);
        RnsClient.channelOnScreen = (name) => [...this._onScreen.values()].includes(name);
        // One session for the identity, also with a tab of an older client
        // (lib/tab_lock.js): this session holds the identity's lock as a tab
        // of today's client does, so the two never run the identity at once
        // (each registration would knock the other's out). What such a tab
        // shows of it (ActiveTab._show), its tabs show, and their "Use here"
        // asks it here (Session.useHere).
        ActiveTab._show = (kind) => { this.tabState = kind; host.stateChanged(); };
        ActiveTab._hide = () => { if (this.tabState === null) return; this.tabState = null; host.stateChanged(); };
        // Another version: this session stops, writes all it had, lets the
        // lock go, and its tabs reload (sessionLock).
        sessionStepDown = async (served) => {
            console.log(`[session] The site now serves version ${served}: this session (${SESSION_VERSION}) stops, and its tabs reload`);
            host.send({ reload: { reason: "version", version: served } });
            try { await RnsClient.disconnect(); } catch (e) {}
            await localStorage.flushed();
            // The identity's lock before the session's: the newer session,
            // which waits for the session's, then finds it free.
            ActiveTab._lock?.release();
            Session.lock.release();
            self.close();
        };
        takePorts((port) => host.connect(port));
        console.log(`[session] The session runs in the site's shared worker (version ${SESSION_VERSION})`);
        this.startSession().catch((e) => console.error("[session] The session could not start:", e));
    },

    /** The session, from storage, once an identity is stored. Until then
     *  the tabs show the welcome screen, which makes one and asks again
     *  (Session.start). Unfinished sends carry on as it starts
     *  (_dispatchQueued). */
    startSession() {
        if (this.started) return this._lockAgain();
        this._starting ??= (async () => {
            if (!(await IdMgr.load())) return;
            if (IdMgr.loadError || DistroManager.loadError) {
                console.error(`[session] A stored key does not open, so the session does not start: ${IdMgr.loadError ?? DistroManager.loadError}`);
                return;
            }
            this.started = true;
            sessionStartsWork();
            this.host.stateChanged();
            await ActiveTab.start(() => RnsClient.connect());
        })().finally(() => { this._starting = null; });
        return this._starting;
    },

    /** A tab opened (Session.start) while the session does not hold the
     *  identity's lock (another tab took it, or held it): as a tab of
     *  today's client does when it opens, it takes the lock if it is free
     *  now, else says another tab is active. */
    async _lockAgain() {
        const lock = ActiveTab._lock;
        if (!lock || lock.held || lock.waiting) return;
        if (await lock.tryAcquire()) await ActiveTab._activate();
        else ActiveTab._show("blocked");
    },

    /** What the tabs keep of the session's state, to draw from at once
     *  (SessionViewBridge.apply). */
    state() {
        const iface = RnsClient._iface;
        return {
            started: this.started,
            tabState: this.tabState ?? null,
            tabHeld: ActiveTab.held,
            status: RnsClient._status,
            busy: [...RnsClient._busy.keys()],
            connType: RnsClient._connType,
            exchangeBlocked: RnsClient.exchangeBlocked,
            exchangeStopped: RnsClient.exchangeStopped,
            rfedNotice: RnsClient.rfedNotice,
            cfg: RnsClient._cfg ?? null,
            lxmf: RnsClient._lxmf ? { addressHex: RnsClient._lxmf.addressHex } : null,
            endpoint: Boolean(RnsClient._endpoint),
            iface: iface ? { interfaceId: iface.interfaceId ?? null, isRegistered: Boolean(iface.isRegistered), isUp: Boolean(iface.isUp), isDown: Boolean(iface.isDown) } : null,
            stamping: [...RnsClient._stampingNow.entries()],
            stampShown: [...RnsClient._stampWaits.keys()].map((id) => [id, RnsClient.stampShown(id)]),
            stampingSends: [...RnsClient._stampingSends.entries()].map(([id, s]) => [id, s.contactHash]),
            transfers: RnsClient._sendTransfers.progressAll(),
            pulls: [...RnsClient._rfedPullState.entries()].map(([hash, p]) => [hash, { inFlight: p?.inFlight === true, morePending: p?.morePending === true }]),
            rfedLinks: [...RnsClient._rfedLinkState.entries()],
            rfedPending: [...RnsClient._rfedPending.keys()],
            backup: RnsClient.backupState(),
        };
    },

    /** A tab's call: the session method it names, on the session's own data. */
    call(path, args) {
        switch (path) {
            case "Session.start": return this.startSession();
            case "Session.reset": return this.reset();
            case "Session.useHere": return ActiveTab.useHere();
            case "DistroManager.generate":
            case "DistroManager.importHex":
            case "DistroManager.importUri":
            case "DistroManager.forget":
                return DistroManager[path.slice("DistroManager.".length)](...args);
            case "RnsClient.sendMessage":
            case "RnsClient.sendReaction": {
                // The session's own row of the contact, not the tab's copy of it.
                const [contact, ...rest] = args;
                return RnsClient[path.slice("RnsClient.".length)](ContactStore.get(contact?.destHash) ?? contact, ...rest);
            }
            case "RnsClient.createGroup": {
                // Its invites go on here, and say themselves how they went.
                const { group, sending } = RnsClient.createGroup(...args);
                sending?.catch?.((e) => console.warn("Group invite send failed:", e.message));
                return { group };
            }
        }
        // Only what a tab forwards (SessionViewBridge.CALLS, and the
        // setting it keeps too): the session's interface to its tabs.
        const [owner, name] = path.split(".");
        const forwarded = owner === "RnsClient" && (SessionViewBridge.CALLS.includes(name) || name === "setMaxStampCost");
        if (!forwarded || typeof RnsClient[name] !== "function") throw new Error(`the session has no ${path}`);
        return RnsClient[name](...args);
    },

    /** A store call a tab made that wrote: the same call, on the session's
     *  own data, whose changes go back to every tab. */
    run(path, args) {
        const [name, method] = path.split(".");
        const store = SESSION_STORES[name];
        if (typeof store?.[method] !== "function") throw new Error(`no store call ${path}`);
        store[method](...args);
    },

    /** A tab's page events: the channel on its screen, or the page back
     *  (visible, online, restored), as a page that runs the session hears
     *  them itself (RnsClient._hookPageLifecycle). */
    page(event, tab) {
        if (event && typeof event === "object") {
            if ("channelOnScreen" in event) this._onScreen.set(tab, event.channelOnScreen);
            return;
        }
        if (this.started && (event === "visible" || event === "online" || event === "pageshow")) RnsClient._onPageResume(event);
    },

    /** Reset all (App._resetAll): the session stops, everything it kept is
     *  cleared, every tab reloads, and this worker ends, so that the next
     *  tab starts afresh. */
    async reset() {
        console.log("[session] Reset all: the session stops, its storage is cleared, and every tab reloads");
        try { await RnsClient.disconnect(); } catch (e) {}
        IdMgr.forget();
        localStorage.clear();
        await localStorage.flushed();
        this.host.send({ reload: { reason: "reset" } });
        ActiveTab._lock?.release();
        Session.lock.release();
        // After this call's answer has gone (the next task).
        setTimeout(() => self.close(), 0);
    },
};

/**
 * A tab that is a window onto the session in the site's shared worker
 * (LXMF_BEHAVIOUR.md §11.1). What the session does, it asks of the worker;
 * what the session holds that the page reads as it draws, the worker keeps
 * current here (apply); and the session's events reach the page's
 * listeners as before. The stores read this tab's copy of the storage. A
 * store call that writes runs here at once, for the page, and in the worker
 * on the session's own data, whose changes come back here.
 */
const SessionViewBridge = {
    // What the session does, asked of the worker: each gives a promise.
    CALLS: ["reconnect", "sendMessage", "sendReaction", "sendGroupMessage", "sendGroupReaction", "sendGroupAccept", "sendGroupLeave",
        "sendChannelMessage", "createGroup", "joinChannel", "leaveChannel", "openChannel", "openGroupConversation", "pullChannel",
        "allowStamp", "stampAskedAbove", "stopStampsFor", "dismissRfedNotice", "sendDistroIdentity", "stampEstimate", "cancelStamp", "sendAgain",
        "_backupSettingsChanged", "_decideHeldGroupChanges", "_forgetAtNode", "_forgetEverywhere", "_forgetHeldGroupArrivals",
        "_registerDistro", "_unregisterDistro", "_rememberLxmfKey", "_replayHeldGroupArrivals", "_requestGroupPeer", "_requestPath",
        "_syncGroupAction", "_announce", "_pullDistroMessages", "_fetchPropagatedMessages"],
    _originals: new Map(), // store -> its methods before they were wrapped
    _screen: undefined,
    _reloading: false,
    _drawing: false,
    _tabShown: null,

    install() {
        const view = Session.view;
        for (const name of this.CALLS) RnsClient[name] = (...args) => view.call(`RnsClient.${name}`, args);
        // connect() asks the worker to start its session, if it has not; the
        // tab keeps no connection of its own.
        RnsClient.connect = () => view.call("Session.start");
        RnsClient.disconnect = () => Promise.resolve();
        // The identity's lock is the session's (SessionWorker.start): its
        // pop-up is drawn here as the session says (apply), and "Use here"
        // asks the session to take it.
        ActiveTab.useHere = () => view.call("Session.useHere").catch((e) => console.warn(`[session] Use here: ${e.message}`));
        Object.defineProperty(ActiveTab, "held", { configurable: true, get: () => view.state?.tabHeld === true });
        // What the stores' change hooks run (above RnsClient's end) is the
        // session's work, which the worker does; here, nothing.
        for (const name of ["_dropMembershipOwedToOtherDistros", "_onDistroChangedForGroups", "_onDistroChangedForStamp", "_backupInStep"]) RnsClient[name] = () => {};
        // The setting: kept here at once, for its field, and in the session.
        const setMax = RnsClient.setMaxStampCost;
        RnsClient.setMaxStampCost = (value) => {
            const kept = localStorage.quietly(() => setMax.call(RnsClient, value));
            view.call("RnsClient.setMaxStampCost", [value]).catch((e) => console.warn(`[session] setMaxStampCost: ${e.message}`));
            return kept;
        };
        // The Distro identity is made, adopted or forgotten in the session.
        // Adopting or forgetting is done here too at once, for the page; one
        // made there is read here once it is.
        for (const name of ["importHex", "importUri", "forget", "generate"]) {
            const here = DistroManager[name];
            DistroManager[name] = async (...args) => {
                if (name !== "generate") await localStorage.quietly(() => here.apply(DistroManager, args));
                const result = await view.call(`DistroManager.${name}`, args);
                if (name === "generate") {
                    await DistroManager.init();
                    DistroManager._notify();
                }
                return result;
            };
        }
        this._wrapStores(view);
        this.apply(view.state);
        view.on("state", (state) => this.apply(state));
        view.on("event", ({ name, args }) => this._event(name, args));
        view.on("ui", ({ name, args }) => RnsClient[name]?.(...args));
        view.on("kv", (changes) => this._changed(changes));
        view.on("reload", (why) => {
            console.log(`[session] Reloading: ${why?.reason === "version" ? `the session now runs version ${why.version}` : why?.reason ?? "asked"}`);
            location.reload();
        });
        // The page's own events, for the session, which has no page.
        window.addEventListener("online", () => view.page("online"));
        window.addEventListener("pageshow", (event) => { if (event?.persisted) view.page("pageshow"); });
        document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") view.page("visible"); });
        window.addEventListener("pagehide", () => view.bye());
        // The channel open on this tab's screen, for the session
        // (RnsClient.channelOnScreen there).
        for (const name of ["render", "openChat"]) {
            const fn = App[name];
            App[name] = function (...args) {
                const result = fn.apply(this, args);
                SessionViewBridge._noteScreen();
                return result;
            };
        }
        releaseLoadWrites();
        console.log(`[session] This tab is a window onto the session in the site's shared worker (version ${SESSION_VERSION})`);
    },

    /** The session's state, kept current by the worker: onto this tab's
     *  RnsClient, which the page reads as it draws. */
    apply(state) {
        if (!state) return;
        const tabState = state.tabState ?? null;
        if (tabState !== this._tabShown) {
            this._tabShown = tabState;
            if (tabState) ActiveTab._show(tabState);
            else ActiveTab._hide();
        }
        RnsClient._status = state.status ?? "offline";
        RnsClient._busy = new Map((state.busy ?? []).map((reason) => [reason, 1]));
        RnsClient._connType = state.connType ?? "none";
        RnsClient.exchangeBlocked = state.exchangeBlocked ?? null;
        RnsClient.exchangeStopped = state.exchangeStopped ?? null;
        RnsClient.rfedNotice = state.rfedNotice ?? null;
        RnsClient._cfg = state.cfg ?? null;
        RnsClient._lxmf = state.lxmf ?? null; // ownHash reads its addressHex
        // Whether there is one is read here (App._requestPathForContact);
        // what it holds is the session's: PeerRatchets.rowAdded asks it of
        // nothing here, and runs again in the session, where it is.
        RnsClient._endpoint = state.endpoint ? { known: () => null } : null;
        RnsClient._iface = state.iface ?? null;
        RnsClient._stampingNow = new Map(state.stamping ?? []);
        const stampShown = new Map(state.stampShown ?? []);
        RnsClient.stampShown = (messageId) => stampShown.get(messageId) ?? null;
        RnsClient._stampingSends = new Map((state.stampingSends ?? []).map(([id, contactHash]) => [id, { contactHash }]));
        RnsClient._rfedPullState = new Map(state.pulls ?? []);
        RnsClient._rfedLinkState = new Map(state.rfedLinks ?? []);
        RnsClient._rfedPending = new Map((state.rfedPending ?? []).map((key) => [key, true]));
        const transfers = new Map(state.transfers ?? []);
        RnsClient._sendTransfers = { progressOf: (msgId) => transfers.get(msgId) ?? null };
        const backup = state.backup ?? null;
        RnsClient.backupState = () => backup;
    },

    /** One of the session's events, said to this tab's listeners. */
    _event(name, args) {
        if (name === "harness") {
            const [method, harnessArgs] = args;
            Harness[method]?.(...harnessArgs);
            return;
        }
        const list = SESSION_EVENTS[name];
        if (list) for (const fn of [...RnsClient[list]]) fn(...args);
    },

    /** The worker's storage changes, in this tab's copy: the stores that
     *  keep what they read read it again; the message stores read the
     *  storage each time, so a message alone needs nothing. */
    _changed(changes) {
        // Messages the session stored that this tab has not drawn (one sent
        // from another tab, say): drawn as a new message's event draws them,
        // once for the changes of a turn.
        if (!this._drawing && changes.some(([key]) => /^retichat_(msg|gmsg|cmsg)_/.test(key))) {
            this._drawing = true;
            queueMicrotask(() => {
                this._drawing = false;
                this._drawStoredMessages();
            });
        }
        if (!changes.some(([key]) => !/^retichat_(msg|gmsg|cmsg)_/.test(key))) return;
        if (this._reloading) return;
        this._reloading = true;
        queueMicrotask(() => {
            this._reloading = false;
            this._reloadStores();
        });
    },

    /** As RnsClient.onMessage's handler (App.start) draws a new message:
     *  the rows not on screen yet, the statuses, the sidebar. */
    _drawStoredMessages() {
        if (App.state?.view !== "main") return;
        App._checkDayTurn();
        const appended = App._syncOpenChatMessages();
        App._syncOpenChatStatuses();
        App._refreshSidebar();
        if (appended) requestAnimationFrame(() => App._scrollChatBottom());
    },

    _reloadStores() {
        const release = localStorage.quiet();
        try {
            const init = (store) => (this._originals.get(store)?.init ?? store.init).call(store);
            ContactStore._contacts.clear(); init(ContactStore);
            GroupStore._groups.clear(); GroupStore._closed.clear(); GroupStore._held.length = 0; GroupStore._statuses.clear(); init(GroupStore);
            ChannelStore._channels.clear(); init(ChannelStore);
            init(PrivacyFilter);
            init(OwnNames);
            DistroSeen._order = []; DistroSeen._keys = new Set(); init(DistroSeen);
            PeerRatchets._entries.clear(); PeerRatchets._unreadable = {}; PeerRatchets._frozen = false; init(PeerRatchets);
            // The lib stores read their storage as they are made.
            Object.assign(NameLedgerStore, new NameLedger(nameStorage));
            Object.assign(ChannelPostNamesStore, new ChannelPostNames(nameStorage));
            Object.assign(ChannelSenderNamesStore, new ChannelSenderNames(nameStorage));
            Object.assign(ChannelMembershipStore, new ChannelMembership(nameStorage));
            Object.assign(DistroOutboxStore, new DistroOutbox(nameStorage));
            Object.assign(KnownSiblingsStore, new KnownSiblings(groupDistroStorage, { onRefused: groupDistroRefused }));
            Object.assign(HeldGroupArrivalsStore, new HeldGroupArrivals(groupDistroStorage, { onRefused: groupDistroRefused }));
            Object.assign(FilteredInvitesStore, new FilteredInvites(groupDistroStorage, { onRefused: groupDistroRefused }));
            Object.assign(DistroLeftStore, new DistroLeftGroups(groupDistroStorage, { onRefused: groupDistroRefused }));
        } finally {
            release();
        }
        ContactStore._notify?.();
        GroupStore._notify?.();
        ChannelStore._notify?.();
    },

    /** Each store method that writes runs here at once, for the page, and
     *  in the worker as the same call, on the session's own data: never as
     *  raw writes, which could put this tab's older copy over the session's
     *  newer one. A method a store method calls is not sent again. */
    _wrapStores(view) {
        let depth = 0;
        const skip = new Set(["constructor", "init", "onChange", "_notify"]);
        for (const [storeName, store] of Object.entries(SESSION_STORES)) {
            const originals = {};
            const proto = Object.getPrototypeOf(store);
            const names = new Set(Object.keys(store));
            if (proto && proto !== Object.prototype) for (const n of Object.getOwnPropertyNames(proto)) names.add(n);
            for (const method of names) {
                if (skip.has(method)) continue;
                const desc = Object.getOwnPropertyDescriptor(store, method) ?? Object.getOwnPropertyDescriptor(proto, method);
                if (!desc || typeof desc.value !== "function") continue;
                const fn = desc.value;
                originals[method] = fn;
                store[method] = function (...args) {
                    if (depth > 0) return fn.apply(this, args);
                    depth++;
                    const before = localStorage.writes;
                    let result;
                    try {
                        result = localStorage.quietly(() => fn.apply(this, args));
                    } finally {
                        depth--;
                    }
                    if (localStorage.writes !== before) {
                        try {
                            view.run(`${storeName}.${method}`, args);
                        } catch (e) {
                            console.error(`[session] ${storeName}.${method} could not go to the session: ${e.message}`);
                        }
                    }
                    return result;
                };
            }
            originals.init = store.init;
            this._originals.set(store, originals);
        }
    },

    /** The channel open on this tab's screen, for the session, when it changes. */
    _noteScreen() {
        const active = App.state.activeHash;
        const on = active && ChannelStore.get(active) ? active : null;
        if (on === this._screen) return;
        this._screen = on;
        Session.view.page({ channelOnScreen: on });
    },
};

// =========================================================================
//  UI HELPERS
// =========================================================================
function h(tag, a={}, ...kids) {
    const el = document.createElement(tag);
    const boolProps = new Set(['disabled', 'checked', 'readonly', 'selected', 'required', 'hidden']);
    for (const [k,v] of Object.entries(a)) {
        if (k === "className") el.className = v;
        else if (k === "style" && typeof v === "object") Object.assign(el.style, v);
        else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v);
        else if (k === "htmlFor") el.setAttribute("for", v);
        else if (k === "innerHTML") el.innerHTML = v;
        else if (boolProps.has(k)) { el[k] = !!v; }
        else { el.setAttribute(k, v); }
    }
    for (const c of kids.flat()) { if (c == null || c === false) continue; el.appendChild(typeof c === "string" ? document.createTextNode(c) : c); }
    return el;
}
/** One compact settings line: KEY | value (truncated, full text in the
 *  tooltip) | copy button. Clicking either the value or the button copies.
 *  Replaces the full-width bubble that every hash used to get. */
function kvRow(key, value, opts = {}) {
    const text = value ?? "";
    const usable = text !== "";
    const copyBtn = usable
        ? h("button", { className: "kv-copy", title: `Copy ${key.toLowerCase()}` }, "⧉")
        : null;
    const copy = () => {
        navigator.clipboard.writeText(text).catch(() => {});
        if (!copyBtn) return;
        copyBtn.classList.add("copied");
        copyBtn.textContent = "✓";
        setTimeout(() => { copyBtn.classList.remove("copied"); copyBtn.textContent = "⧉"; }, 1200);
    };
    if (copyBtn) copyBtn.addEventListener("click", copy);
    return h("div", { className: "kv-row" },
        h("div", { className: "kv-key" }, key),
        h("button", {
            className: "kv-val" + (usable ? "" : " muted"),
            title: usable ? text : "",
            disabled: !usable,
            onClick: () => { if (usable) copy(); },
        }, usable ? (opts.display ?? text) : (opts.empty ?? "—")),
        copyBtn,
    );
}
function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }

/** A system notice as shown: a notice about a member stores that member's
 *  hash (GroupMsgStore.addSystem) and names it now, through the resolver
 *  (DISPLAY_NAMES.md §5.3). Older notices carry their text only. */
/**
 * A pre-2026-09-27 system notice's frozen name, matched to one group member:
 * "<name> joined the group", "<name> left the group" or "<name> invited you
 * to …", where <name> was the member's old name, a "?hash8" placeholder, or 8/12 hex.
 * A hash form matches the member whose hash starts with it; a name matches
 * the member it resolves to today. Returns { actor, content } (the text
 * without the name) or null when not exactly one member matches.
 */
function legacyNoticeActor(content, memberHashes, nameOf) {
    const match = /^(.+?) (joined the group|left the group|invited you to ".*")$/s.exec(content ?? "");
    if (!match) return null;
    const [, who, rest] = match;
    const hex = /^\??([0-9a-f]{8,32})$/.exec(who);
    const candidates = hex
        ? memberHashes.filter(h => h.startsWith(hex[1]))
        : memberHashes.filter(h => nameOf(h) === who);
    return candidates.length === 1 ? { actor: candidates[0], content: rest } : null;
}

function systemMessageText(m) {
    return m.actor ? `${ContactStore.name(m.actor)} ${m.content}` : m.content;
}

/** The sender label of an incoming group message, resolved at render. */
function groupSenderLabel(m) {
    if (m.dir !== "in") return null;
    if (m.srcHash) return { label: ContactStore.name(m.srcHash), secondary: null };
    return m.senderName ? { label: m.senderName, secondary: null } : null;
}

/** The sender label of an incoming channel post (§5.3): the user's own name
 *  for the sender with the Channel Display Name beside it; else that channel
 *  name with the sender's short hash beside it; else the contact chain. */
function channelSenderLabel(channelName, m) {
    if (m.dir !== "in") return null;
    if (m.srcHash) {
        return channelPosterName(
            ChannelSenderNamesStore.get(channelName, m.srcHash),
            ContactStore.get(m.srcHash),
            m.srcHash,
        );
    }
    return m.senderName ? { label: m.senderName, secondary: null } : null;
}
function fmtTime(ts) { return new Date(ts).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"}); }
function fmtDate(ts) {
    const d = new Date(ts);
    const now = new Date();
    const isToday = d.toDateString() === now.toDateString();
    if (isToday) return fmtTime(ts);
    const yesterday = new Date(now); yesterday.setDate(yesterday.getDate() - 1);
    if (d.toDateString() === yesterday.toDateString()) return "Yesterday";
    return d.toLocaleDateString([], {month:"short", day:"numeric"});
}

/** Deterministic avatar color hue from a string (matches iOS avatarColorHue) */
function avatarHue(name) {
    let hash = 5381;
    for (let i = 0; i < name.length; i++) hash = ((hash * 33) ^ name.charCodeAt(i)) >>> 0;
    return (hash % 360);
}

// =========================================================================
//  ONE ACTIVE TAB PER IDENTITY (D11)
// =========================================================================
/**
 * Only one tab per identity connects; lib/tab_lock.js has the mechanism. A
 * tab that finds another active says so and offers "Use here". The tab it
 * takes over from stops, says it was opened in another tab, and offers the
 * same. RnsClient.connect() refuses without the lock, so no tab registers
 * with the exchange before it holds it.
 *
 * "Use here" reloads the page with a takeover flag in sessionStorage, and
 * the reloaded page takes over as it starts. The other tab may have changed
 * contacts, groups and messages since this one read them into memory, and a
 * reload reads every store again.
 */
const ActiveTab = {
    TAKEOVER_KEY: "retichat_takeover",
    _lock: null,
    _connect: null,
    _overlay: null,

    /** This tab holds the identity's lock (or runs where it cannot be arbitrated). */
    get held() { return this._lock?.held ?? false; },

    /** Run `connect` once this tab is the active tab for the identity. */
    async start(connect) {
        this._connect = connect;
        this._lock = new TabLock(`retichat:tab:${IdMgr.hash}`, { onTakenOver: () => this._takenOver() });
        let takeover = false;
        try {
            takeover = sessionStorage.getItem(this.TAKEOVER_KEY) === "1";
            sessionStorage.removeItem(this.TAKEOVER_KEY);
        } catch (e) {}
        if (takeover) this._show("taking-over");
        const held = takeover ? await this._lock.takeOver() : await this._lock.tryAcquire();
        if (!held) {
            console.log("[retichat] Retichat is active in another tab — this tab does not connect");
            Harness.event("tab", { state: "blocked" });
            this._show("blocked");
            return;
        }
        await this._activate();
    },

    /** The "Use here" button, in every state of the pop-up. */
    async useHere() {
        // Already queued for the lock ("Taking over…"): ask the active tab
        // again. Its first request can go unheard — two tabs pressed at once
        // and this one's reached the other before the lock did, or the
        // active tab never handled it — and only the active tab letting go
        // ends the wait.
        if (this._lock?.waiting) {
            this._lock.takeOver();
            return;
        }
        try {
            sessionStorage.setItem(this.TAKEOVER_KEY, "1");
            location.reload();
            return;
        } catch (e) {
            // No sessionStorage to carry the flag across a reload: take over in place.
        }
        this._show("taking-over");
        if (await this._lock.takeOver()) await this._activate();
    },

    async _activate() {
        this._hide();
        console.log("[retichat] This tab is the active tab for its identity");
        Harness.event("tab", { state: "active" });
        try { await this._connect(); } catch (e) { console.error("RNS connect failed", e); }
    },

    /**
     * TabLock onTakenOver: stop exchanging before the lock is released. The
     * lock is released once what this returns settles (TabLock), after the
     * last send of this tab's interfaces (RnsClient.disconnect), so that the
     * tab taking over registers after it.
     */
    _takenOver() {
        console.log("[retichat] Retichat was opened in another tab — stopping here");
        RnsClient._stopWhy = "another tab taking over";
        // LXMF_BEHAVIOUR.md §11.1: this tab's session stops here, and its
        // sends on their way are the next session's to decide, should this
        // tab take it back (_decideStoppedSends).
        RnsClient._liveSends.clear();
        const lastSends = RnsClient.disconnect();
        Harness.event("tab", { state: "taken-over" });
        this._show("taken-over");
        return lastSends;
    },

    _show(kind) {
        // Every state keeps "Use here": while taking over it asks again (useHere).
        const [title, text] = {
            "blocked": ["Retichat is open in another tab",
                "Only one tab can be connected for this identity at a time. Use it here, and the other tab stops."],
            "taken-over": ["Retichat was opened in another tab",
                "This tab has stopped. Use it here, and the other tab stops instead."],
            "taking-over": ["Taking over from the other tab…",
                "Waiting for the other tab to stop. If nothing happens, press Use here again."],
        }[kind];
        this._hide();
        const body = h("div", { className: "modal-body" },
            h("p", { style: { fontSize: "15px", lineHeight: "1.5" } }, text),
            h("div", { className: "btn-row", style: { marginTop: "20px" } },
                h("button", { className: "btn btn-primary", onClick: () => this.useHere() }, "Use here")));
        this._overlay = h("div", { className: "modal-overlay", style: { zIndex: 10001 }, "data-tab-state": kind },
            h("div", { className: "modal-sheet", role: "alertdialog" },
                h("div", { className: "modal-header" }, h("h2", {}, title)),
                body));
        // The overlay covers the composer; keystrokes must not reach it either.
        document.activeElement?.blur?.();
        document.body.appendChild(this._overlay);
    },

    _hide() {
        this._overlay?.remove();
        this._overlay = null;
    },
};

// =========================================================================
//  APP STATE
// =========================================================================
const App = {
    // No page in the session's shared worker, which loads this file too.
    root: typeof document !== "undefined" ? document.getElementById("app") : null,
    state: {
        view: "onboarding",     // "onboarding" | "main"
        activeHash: null,        // destHash of open chat
        theme: "dark",           // "dark" | "light"
        searchQuery: "",
        showSettings: false,
        settingsFocus: null,      // the id of the field Settings opens on (the first when null)
        showAddContact: false,
        showIdentity: false,      // consolidated Device + Distro identity screen
        revealDeviceKey: false,   // private-key disclosure, reset on close
        revealDistroKey: false,
        showContactInfo: false,
        contactInfoHash: null,
        showNewConversation: false,
        newConvTab: "direct",   // "direct" | "group" | "channel"
        channelVis: "public",   // "public" | "private"
        showGroupInfo: false,
        groupInfoId: null,
        showChannelInfo: false,
        channelInfoName: null,
        isWide: typeof window !== "undefined" && window.innerWidth >= 800,
    },
    _pathRequestedThisSession: new Set(),
    _savedFocus: null,  // { activeHash, cursorPos, value } for focus restoration
    // chat id -> attachments picked for the next message there: [{name, bytes, mime}]
    _pendingAttachments: new Map(),
    // Drafts whose composer gave way while they were typed (a D-group whose
    // distro left this device): chat id -> text, back in the composer when
    // it is (_restoreComposerFocus). Page memory, as the draft itself.
    _keptDrafts: new Map(),
    _fileInput: null,
    // The day, time zone and locale the date markers on screen were labelled
    // in (dayStamp): set by render(), moved by _checkDayTurn().
    _dayStamp: null,

    // ===== LIFECYCLE =====

    async start() {
        // Restore theme
        const savedTheme = localStorage.getItem("retichat_theme");
        if (savedTheme === "light" || savedTheme === "dark") this.state.theme = savedTheme;
        document.documentElement.setAttribute("data-theme", this.state.theme);

        const loaded = await IdMgr.load();
        // A key stored here that does not open (IdMgr.load, DistroManager
        // .init) is left as it is: the page says so and why, and the app goes
        // no further. Never the welcome screen, whose Create and Import would
        // write over it (James, 2026-11-30).
        const failed = IdMgr.loadError ? { title: "Your identity couldn't be opened", why: IdMgr.loadError }
            : DistroManager.loadError ? { title: "Your Distro identity couldn't be opened", why: DistroManager.loadError }
            : null;
        if (failed) {
            console.error(`[retichat] ${failed.title}: ${failed.why}. Nothing was changed.`);
            showNotOpened({ ...failed, key: storedIdentityKey(localStorage) });
            return;
        }
        if (!loaded) { this.state.view = "onboarding"; this.render(); return; }
        // What the session does once its identity is loaded (in the shared
        // worker, SessionWorker does it there: LXMF_BEHAVIOUR.md §11.1).
        if (SESSION_HERE) sessionStartsWork();
        this.state.view = "main";
        this.render();
        this._wire();
        this._listenResize();
        this._listenDayTurn();
        // In a tab that is a window onto the worker, connect() asks the worker
        // to start its session, if it has not (SessionViewBridge): the worker
        // registers with the exchange, under the session's lock.
        if (SESSION_HERE) await ActiveTab.start(() => RnsClient.connect());
        else RnsClient.connect().catch((e) => console.error("RNS connect failed", e));
    },

    _listenResize() {
        window.addEventListener("resize", () => {
            const wasWide = this.state.isWide;
            this.state.isWide = window.innerWidth >= 800;
            // Re-render if crossing the breakpoint
            if (wasWide !== this.state.isWide) {
                // If going narrow with a chat open, set the slide class before render
                if (!this.state.isWide && this.state.activeHash) {
                    document.body.classList.add("narrow-chat-open");
                }
                if (this.state.isWide) {
                    document.body.classList.remove("narrow-chat-open");
                }
                this.render();
            }
        });

        // Escape closes an open message menu, else any open modal
        window.addEventListener("keydown", (e) => {
            if (e.key === "Escape" && this._closeMessageMenu()) return;
            if (e.key === "Escape" && this._closeAllModals()) this.render();
        });
    },

    /** The page events after which the day may have turned or the time
     *  zone or language changed (_checkDayTurn): the page visible again,
     *  the window focused, the page restored from the back/forward cache,
     *  and a change of the browser's languages. The browser has no
     *  date-change event; any update of the open chat checks too. */
    _listenDayTurn() {
        const check = () => this._checkDayTurn();
        document.addEventListener("visibilitychange", () => {
            if (document.visibilityState === "visible") check();
        });
        for (const type of ["focus", "pageshow", "languagechange"]) window.addEventListener(type, check);
    },

    /** Clear every modal flag. Returns true if anything was actually open, so
     *  callers can skip a needless render. */
    _closeAllModals() {
        const wasOpen = this.state.showSettings || this.state.showAddContact ||
            this.state.showIdentity || this.state.showContactInfo ||
            this.state.showNewConversation || this.state.showGroupInfo ||
            this.state.showChannelInfo;
        this.state.showSettings = false;
        this.state.showAddContact = false;
        this.state.showIdentity = false;
        this.state.revealDeviceKey = false;
        this.state.revealDistroKey = false;
        this.state.showContactInfo = false;
        this.state.showNewConversation = false;
        this.state.showGroupInfo = false;
        this.state.showChannelInfo = false;
        return wasOpen;
    },

    // ===== FOCUS PRESERVATION =====
    // Saves composer state before a render that would destroy the DOM,
    // so we can restore focus afterward.
    _saveComposerFocus() {
        const ta = document.getElementById("composer-input");
        if (!ta) { this._savedFocus = null; return; }
        // Capture the draft whether or not the composer holds focus — a half
        // typed message is just as easy to lose when the user has clicked away.
        this._savedFocus = {
            activeHash: this.state.activeHash,
            hadFocus: document.activeElement === ta,
            cursorPos: ta.selectionStart,
            value: ta.value,
        };
    },

    _restoreComposerFocus() {
        const sf = this._savedFocus;
        this._savedFocus = null;
        const ta = document.getElementById("composer-input");
        // A draft whose composer gave way (a D-group whose distro is no
        // longer on this device shows why instead) is kept for its chat, and
        // is back in the composer when the composer is: a post's draft stays
        // (James, 2026-10-11).
        if (sf?.value && !ta && this.state.activeHash === sf.activeHash) {
            this._keptDrafts.set(sf.activeHash, sf.value);
            return;
        }
        if (!sf && ta && this._keptDrafts.has(this.state.activeHash)) {
            ta.value = this._keptDrafts.get(this.state.activeHash);
            this._keptDrafts.delete(this.state.activeHash);
            return;
        }
        if (!sf) return;
        // Only restore if we're still in the same chat
        if (this.state.activeHash !== sf.activeHash) return;
        if (!ta) return;
        // Restore the in-flight text and cursor position
        if (sf.value && ta.value !== sf.value) {
            ta.value = sf.value;
            ta.style.height = "auto";
            ta.style.height = Math.min(ta.scrollHeight, 120) + "px";
        }
        if (!sf.hadFocus) return;
        ta.focus();
        if (sf.cursorPos !== undefined && sf.value === ta.value) {
            ta.setSelectionRange(sf.cursorPos, sf.cursorPos);
        }
    },

    // ===== RENDER =====

    render() {
        this._saveComposerFocus();
        clear(this.root);
        // Everything below is built, date markers included, as of this day.
        this._dayStamp = dayStamp(deviceDayContext());
        if (this.state.view === "onboarding") {
            // Center the onboarding card in the viewport
            this.root.style.justifyContent = "center";
            this.root.style.alignItems = "center";
            this._renderOnboarding();
            return;
        }
        // Reset for two-panel layout
        this.root.style.justifyContent = "";
        this.root.style.alignItems = "";

        // ---- Wide layout: side-by-side sidebar + detail ----
        if (this.state.isWide) {
            this._renderWide();
        } else {
            // ---- Narrow layout: single column ----
            this._renderNarrow();
        }

        // ---- Modals (rendered as overlays) ----
        if (this.state.showSettings) this._renderSettingsModal();
        if (this.state.showAddContact) this._renderAddContactModal();
        if (this.state.showIdentity) this._renderIdentityModal();
        if (this.state.showContactInfo) this._renderContactInfoModal();
        if (this.state.showNewConversation) this._renderNewConversationModal();
        if (this.state.showGroupInfo) this._renderGroupInfoModal();
        if (this.state.showChannelInfo) this._renderChannelInfoModal();

        // Re-apply status dot after DOM rebuild (RNS status hasn't changed so listener won't fire)
        this._applyStatusDot();
        this._applyBusy();

        // The bubbles just replaced let go of their attachments' object URLs.
        AttachmentUrls.sweep();

        // Restore composer focus if it was active before render
        requestAnimationFrame(() => this._restoreComposerFocus());
    },

    /** The connection status where the page shows it, after a render
     *  destroys the old DOM and whenever it changes (_wire, RnsClient
     *  .onStatus): the status dot, and, while the exchange URL is blocked
     *  by the page's own Content-Security-Policy (status "blocked",
     *  RnsClient._exchangeIsBlocked), the line under it that says so and
     *  opens Settings. Until 2026-10-01 such a page sat offline, the dot red, with
     *  nothing to say why. While the PHP node's answer has stopped the
     *  connection (status "stopped", RnsClient._exchangeIsStopped), that
     *  line is the stop's reason, as the interface said it
     *  (REGISTRATION-STAGE1.md §10). */
    _applyStatusDot() {
        const status = RnsClient._status;
        const stopped = status === "stopped" ? RnsClient.exchangeStopped : null;
        const dot = document.getElementById("status-dot");
        if (dot && status) {
            // "busy": the session is at work in the background (_applyBusy).
            dot.className = `status-dot ${status}${this._busyPulse ? " busy" : ""}`;
            dot.title = status === "blocked" ? EXCHANGE_BLOCKED_NOTICE : stopped ?? `RNS: ${status}`;
        }
        const banner = document.getElementById("exchange-blocked");
        if (banner) {
            clear(banner);
            if (status === "blocked") {
                banner.appendChild(document.createTextNode(`${EXCHANGE_BLOCKED_NOTICE} `));
                // Settings opens on the exchange field, whose reason says why.
                banner.appendChild(h("button", { className: "conn-banner-action",
                    onClick: () => { this.state.showSettings = true; this.state.settingsFocus = "cfg-exchange"; this.render(); } }, "Open Settings"));
            } else if (stopped) {
                banner.appendChild(document.createTextNode(stopped));
            } else if (RnsClient.rfedNotice) {
                // What the client told the user of its RFed node: the chosen
                // node was of an old version, and the default is used
                // (RnsClient._rfedOldVersion). Shown until dismissed.
                banner.appendChild(document.createTextNode(`${RnsClient.rfedNotice} `));
                banner.appendChild(h("button", { className: "conn-banner-action",
                    onClick: () => { RnsClient.rfedNotice = null; RnsClient.dismissRfedNotice(); this._applyStatusDot(); } }, "Dismiss"));
            }
        }
    },

    /** The status dot's slow pulse while the session works in the
     *  background: while it syncs with its RFed node, pulls, or makes its
     *  network stamp (RnsClient.busy), and for BUSY_LINGER_MS after the last
     *  of it ends. Only a green dot pulses for it (style.css
     *  .status-dot.online.busy); a yellow one already pulses while it
     *  connects. _applyStatusDot keeps the class when it redraws the dot. */
    _applyBusy() {
        clearTimeout(this._busyOff);
        if (RnsClient._busy.size) this._busyPulse = true;
        else if (this._busyPulse) this._busyOff = setTimeout(() => { this._busyPulse = false; this._applyBusy(); }, BUSY_LINGER_MS);
        document.getElementById("status-dot")?.classList.toggle("busy", Boolean(this._busyPulse));
    },

    // ===== SELECTIVE UPDATES =====
    //
    // render() tears down and rebuilds the entire tree. Anything that can
    // arrive while the user is mid-conversation — an inbound DM, a distro
    // blob, an announce or path response that fills in a public key — must NOT
    // go through it, or the open chat is reset under the user's hands: scroll
    // jumps to the top, the list flashes, and any open modal disappears.
    // The helpers below repaint only the region that actually changed.

    /** Rebuild the sidebar in place. The detail pane and any open modal
     *  survive untouched; the search box keeps its value, caret and focus. */
    _refreshSidebar() {
        const sidebar = this.root.querySelector(".sidebar");
        if (!sidebar || sidebar.classList.contains("hidden")) return;

        const search = sidebar.querySelector("#search-input");
        const hadFocus = search && document.activeElement === search;
        const caret = hadFocus ? search.selectionStart : null;

        clear(sidebar);
        sidebar.appendChild(this._buildSidebarContent());
        this._applyStatusDot();

        if (hadFocus) {
            const next = sidebar.querySelector("#search-input");
            if (next) {
                next.focus();
                if (caret !== null) next.setSelectionRange(caret, caret);
            }
        }
    },

    /** Show in the open chat's message list any records that reached the
     *  store but aren't on screen yet, each at its place in the
     *  conversation's order (the store's: by timestamp, then arrival; lib/
     *  message_order.js), as iOS and Android list a conversation. A message
     *  sent a while ago and pulled late (a propagated /get, /distro/pull, a
     *  channel page) goes in among the messages of its time, under its own
     *  day's date marker, not at the bottom where it arrived.
     *
     *  Reads from the store rather than from the event payload: the `msg`
     *  argument handed to onMessage listeners is not consistent across senders
     *  (some pass the LXMF message, some the stored record, some null), and
     *  the DOM is the only reliable statement of what has already been shown.
     *
     *  What the reader is looking at stays where it is when rows go in above
     *  it (_holdView). Returns true when the list now ends with a row it
     *  added: a message arrived at the bottom, and the caller follows it
     *  down. False when there is no open chat list, nothing was missing, or
     *  every new row went in above the last one: a late message must not
     *  pull the reader away from where they are. */
    _syncOpenChatMessages() {
        const id = this.state.activeHash;
        if (!id) return false;
        const list = document.getElementById("msg-list");
        if (!list) return false;

        let records, build;
        if (GroupStore.isGroupChat(id)) {
            records = GroupMsgStore.get(id);
            build = (m) => m.dir === "system" ? this._buildSystemMsg(m) : this._buildMsgBubble(m, groupSenderLabel(m));
        } else if (ChannelStore.get(id)) {
            records = ChannelMsgStore.get(id);
            build = (m) => m.dir === "system"
                ? this._buildSystemMsg(m)
                : this._buildMsgBubble(m, channelSenderLabel(id, m));
        } else {
            records = MsgStore.get(id);
            build = (m) => this._buildMsgBubble(m);
        }

        const rows = [...list.querySelectorAll("[data-msg-id]")];
        const onScreen = new Map(rows.map(el => [el.getAttribute("data-msg-id"), el]));
        if (records.every(m => onScreen.has(m.id))) return false;

        // Group and channel views seed an "empty-chat" placeholder — drop it
        // now that there is something real to show.
        list.querySelector(".empty-chat")?.remove();
        const held = this._holdView(list, rows);
        // Each missing record goes in after the row of the record before it
        // in the store, or above the first row when it comes first (under
        // the channel's "Load earlier messages", which is not a row).
        let previous = null;
        let added = null;
        for (const m of records) {
            const shown = onScreen.get(m.id);
            if (shown) { previous = shown; continue; }
            const row = build(m);
            if (previous) previous.after(row);
            else list.insertBefore(row, rows[0] ?? null);
            previous = added = row;
        }
        // A new day starts with a marker; one sent late above an earlier
        // day's message moves the marker below it.
        this._applyDayMarkers(list, records);
        held?.();
        const all = list.querySelectorAll("[data-msg-id]");
        return all.length > 0 && all[all.length - 1] === added;
    },

    /** Keep what the reader is looking at in the message list where it is
     *  while rows go in above it. A list scrolled to its bottom (as
     *  _rebuildDetail reads it) stays at its bottom, as iOS anchors a
     *  conversation to its bottom (.defaultScrollAnchor(.bottom)).
     *  Otherwise the first row in view is measured now, and the returned
     *  function scrolls the list by however far that row has moved since
     *  (nothing when the browser's own scroll anchoring has already kept it
     *  in place, or when it has not moved). Null when no row is in view. */
    _holdView(list, rows) {
        if (list.scrollHeight - list.scrollTop - list.clientHeight < 40) {
            return () => { list.scrollTop = list.scrollHeight; };
        }
        const top = list.getBoundingClientRect().top;
        const anchor = rows.find(r => r.getBoundingClientRect().bottom > top);
        if (!anchor) return null;
        const before = anchor.getBoundingClientRect().top;
        return () => {
            const moved = anchor.getBoundingClientRect().top - before;
            if (moved) list.scrollTop += moved;
        };
    },

    /** Bring the open DM's header and composer in line with the contact store.
     *  This is what makes a path response visible: the announce fills in the
     *  public key, and the composer flips from disabled to enabled without the
     *  message list or the draft being touched. */
    _syncOpenChatChrome() {
        const id = this.state.activeHash;
        if (!id) return;
        if (GroupStore.isGroupChat(id) || ChannelStore.get(id)) {
            this._refreshNameLabels();
            return;
        }
        const c = ContactStore.get(id);
        if (!c) return;
        const view = this.root.querySelector(".detail .chat-view");
        if (!view) return;

        // The header follows a name that arrives while the chat is open
        // (a 0xD1, an announce, a rename): ContactStore notifies, this runs.
        const name = ContactStore.name(c.destHash);
        const nameEl = view.querySelector(".header-name");
        if (nameEl && nameEl.textContent !== name) nameEl.textContent = name;
        const avatarEl = view.querySelector(".header-avatar");
        const initial = name.charAt(0).toUpperCase();
        if (avatarEl && avatarEl.textContent !== initial) avatarEl.textContent = initial;

        const hashText = c.destHash + (c.publicKey ? "" : " — waiting for public key…");
        const hashEl = view.querySelector(".header-hash");
        if (hashEl && hashEl.textContent !== hashText) hashEl.textContent = hashText;

        const ta = view.querySelector("#composer-input");
        if (ta) {
            ta.disabled = !c.publicKey;
            ta.placeholder = c.publicKey ? "Message…" : "Waiting for public key…";
        }
        const send = view.querySelector(".btn-send");
        if (send) send.disabled = !c.publicKey;
        const attach = view.querySelector(".btn-attach");
        if (attach) attach.disabled = !c.publicKey;
    },

    /** Re-resolve the sender labels and system notices of the open group or
     *  channel in place: they are named at render (§5.3), so a name learned
     *  since — a 0xD1, an announce, a channel name, a rename — relabels the
     *  messages already on screen without rebuilding the list. */
    _refreshNameLabels() {
        const id = this.state.activeHash;
        const list = document.getElementById("msg-list");
        if (!id || !list) return;
        const isGroup = GroupStore.isGroupChat(id);
        const isChannel = !isGroup && !!ChannelStore.get(id);
        if (!isGroup && !isChannel) return;
        const records = new Map((isGroup ? GroupMsgStore.get(id) : ChannelMsgStore.get(id)).map(m => [m.id, m]));
        for (const row of list.querySelectorAll("[data-msg-id]")) {
            const m = records.get(row.getAttribute("data-msg-id"));
            if (!m) continue;
            if (m.dir === "system") {
                const text = row.querySelector(".system-text");
                const want = systemMessageText(m);
                if (text && text.textContent !== want) text.textContent = want;
                continue;
            }
            const el = row.querySelector(".msg-sender");
            const sender = isGroup ? groupSenderLabel(m) : channelSenderLabel(id, m);
            if (el && sender) el.replaceWith(this._buildSenderLabel(sender));
        }
    },

    // ===== DATE MARKERS =====
    //
    // A marker above the first message of each day, in the device's time
    // zone and locale (lib/day_markers.js; iOS d891c2d DayMarkers.swift,
    // Android 5ac43d2 DayMarkers.kt): "Today", "Yesterday", or the weekday,
    // day and month, with the year outside the current one. It is part of
    // its message's row (.msg-row[data-msg-id]) and never a row of its own,
    // so whatever counts, finds or scrolls to rows sees the messages alone.

    /** Label the rows of a message list from their records, in display
     *  (DOM) order: above the first row and above each row whose day
     *  differs from the row's above it. Patches only what changed, in
     *  place. Returns `list`. */
    _applyDayMarkers(list, records) {
        const byId = new Map(records.map(m => [m.id, m]));
        const rows = [...list.querySelectorAll("[data-msg-id]")];
        const labels = dayMarkers(rows.map(r => byId.get(r.getAttribute("data-msg-id"))?.timestamp), deviceDayContext());
        rows.forEach((row, i) => this._setDayMarker(row, labels[i]));
        return list;
    },

    /** One row's date marker, its first child (style.css .day-marker:
     *  small, centred, secondary, not clickable, read as a heading), or
     *  none when `label` is null. */
    _setDayMarker(row, label) {
        const first = row.firstChild;
        const marker = first?.classList?.contains("day-marker") ? first : null;
        if (!label) {
            marker?.remove();
            row.classList.remove("has-day-marker");
            return;
        }
        if (!marker) row.insertBefore(h("div", { className: "day-marker", role: "heading", "aria-level": "3" }, label), first);
        else if (marker.textContent !== label) marker.textContent = label;
        row.classList.add("has-day-marker");
    },

    /** The stored messages of a conversation: a group's, a channel's or a
     *  DM's. */
    _chatRecords(id) {
        if (GroupStore.isGroupChat(id)) return GroupMsgStore.get(id);
        if (ChannelStore.get(id)) return ChannelMsgStore.get(id);
        return MsgStore.get(id);
    },

    /**
     * The day, the time zone or the locale has moved since the screen was
     * labelled (render, or the last turn): relabel the open chat's date
     * markers in place, so a chat left open across midnight shows
     * yesterday's "Today" as "Yesterday". Run on the page's own events
     * (_listenDayTurn), from the client's update callbacks (_wire: a
     * message or proof, a status change, a send's progress, a contact
     * change) and from the announce interval's tick (RnsClient.onTick); a
     * message appended to the open chat relabels the whole list itself
     * (_syncOpenChatMessages). The browser has no date-change event and
     * this has no timer of its own: a visible tab that nothing happens to
     * relabels at the next tick, within announceIntervalMs (300 s) of
     * midnight. Returns whether it relabelled.
     */
    _checkDayTurn() {
        if (this.state.view !== "main") return false;
        const stamp = dayStamp(deviceDayContext());
        if (stamp === this._dayStamp) return false;
        this._dayStamp = stamp;
        const id = this.state.activeHash;
        const list = document.getElementById("msg-list");
        if (id && list) this._applyDayMarkers(list, this._chatRecords(id));
        return true;
    },

    /** Rebuild only the detail pane, keeping the composer draft and the scroll
     *  position. For structural changes an in-place patch can't express — a
     *  group invite being accepted, a channel subscription flipping. */
    _rebuildDetail() {
        const detail = this.root.querySelector(".detail");
        if (!detail || detail.classList.contains("hidden")) return;

        const list = document.getElementById("msg-list");
        const scrollTop = list ? list.scrollTop : null;
        const wasAtBottom = list
            ? (list.scrollHeight - list.scrollTop - list.clientHeight < 40)
            : true;

        this._saveComposerFocus();
        clear(detail);
        detail.appendChild(
            this.state.activeHash ? this._buildChatView() : this._buildPlaceholder()
        );

        const next = document.getElementById("msg-list");
        if (next && scrollTop !== null) {
            next.scrollTop = wasAtBottom ? next.scrollHeight : scrollTop;
        }
        AttachmentUrls.sweep();
        requestAnimationFrame(() => this._restoreComposerFocus());
    },

    /** Wide layout: sidebar (left) + detail (right) */
    _renderWide() {
        // Clean up narrow state if we just crossed the breakpoint
        document.body.classList.remove("narrow-chat-open");
        this.root.append(
            h("div", { className: "sidebar" },
                this._buildSidebarContent(),
            ),
            h("div", { className: "detail" },
                this.state.activeHash
                    ? this._buildChatView()
                    : this._buildPlaceholder(),
            ),
        );
    },

    /** Narrow layout: show list or chat.
     *  `openChat()` / `closeChat()` manage the `narrow-chat-open` body class
     *  for slide transitions; here we just render the correct panel. */
    _renderNarrow() {
        if (this.state.activeHash) {
            this.root.append(
                h("div", { className: "sidebar hidden" }),
                h("div", { className: "detail" },
                    this._buildChatView(),
                ),
            );
        } else {
            this.root.append(
                h("div", { className: "sidebar" },
                    this._buildSidebarContent(),
                ),
                h("div", { className: "detail hidden" }),
            );
        }
    },

    // ===== SIDEBAR CONTENT =====

    _buildSidebarContent() {
        // The contacts, and the conversations with peers that are not one
        // (ContactStore.chats: a hidden row with DM records).
        const dms = ContactStore.chats((hash) => MsgStore.get(hash).length > 0);
        const groups = GroupStore.getAll();
        const channels = ChannelStore.getAll();

        // Build unified chat entry list (DMs + groups + channels), sorted
        // by last activity: the latest message's time (lastMessageTime; a
        // message pulled late keeps the time it was sent). A DM with no
        // message goes by when the user made it a contact (listedAt, else
        // addedAt), never by lastSeen: every announce from the peer sets
        // lastSeen, and until 2026-10-24 that put a "Tap to chat" row at the
        // top, dated now, each time the peer announced (James: "opening a
        // chat"). iOS and Android place an empty chat at the time it was made.
        // A channel is placed by its lastActivity instead (ChannelStore.touch:
        // a post sent from it, or one that came in while it was open; James,
        // 2026-11-03), so opening it, or posts that come in while it is not
        // open, leave it in its place. Its row still shows its latest post's
        // time.
        const entries = [];
        for (const c of dms) {
            const lastTs = lastMessageTime(MsgStore.get(c.destHash), c.listedAt ?? c.addedAt ?? 0);
            entries.push({ type: "dm", id: c.destHash, name: ContactStore.name(c.destHash),
                lastTs, data: c, preview: MsgStore.preview(c.destHash) });
        }
        for (const g of groups) {
            const lastTs = lastMessageTime(GroupMsgStore.get(g.groupId), g.lastActivity);
            entries.push({ type: "group", id: g.groupId, name: g.groupName,
                lastTs, data: g, preview: GroupMsgStore.preview(g.groupId, systemMessageText) });
        }
        for (const ch of channels) {
            const lastTs = lastMessageTime(ChannelMsgStore.get(ch.channelName), ch.lastActivity);
            entries.push({ type: "channel", id: ch.channelName, name: "#" + ch.channelName,
                lastTs, orderTs: ch.lastActivity || lastTs, data: ch, preview: ChannelMsgStore.preview(ch.channelName) });
        }
        entries.sort((a, b) => (b.orderTs ?? b.lastTs) - (a.orderTs ?? a.lastTs));

        // Apply search filter
        const filtered = this.state.searchQuery
            ? entries.filter(e => {
                const name = e.name.toLowerCase();
                const id = e.id.toLowerCase();
                const q = this.state.searchQuery.toLowerCase();
                return name.includes(q) || id.includes(q);
            })
            : entries;
        const hasEntries = entries.length > 0;

        const frag = document.createDocumentFragment();

        // Header.
        //
        // One address, never two: whatever this client sends as. That is the
        // distro delivery address when a distro identity is loaded, and the
        // device's own delivery address otherwise — the same choice
        // RnsClient.sendingIdentity() makes, so what is on screen is what
        // recipients see and reply to.
        const distroLxmfHash = DistroManager.lxmfDeliveryHash;
        const shownHash = distroLxmfHash || RnsClient.ownHash || ownLxmfDestinationHash();
        const abbreviated = shownHash ? `${shownHash.slice(0, 12)}…` : "Identity unavailable";
        frag.appendChild(
            h("div", { className: "sidebar-header" },
                h("div", { className: "sidebar-brand" },
                    h("div", { className: "sidebar-title" },
                        h("span", { id: "status-dot", className: "status-dot" }),
                        h("h1", {}, "Retichat"),
                    ),
                    h("div", { className: "sidebar-identity" },
                        distroLxmfHash
                            ? h("span", { className: "distro-label" }, "distro")
                            : null,
                        h("button", { className: "sidebar-hash", title: "Open Identity",
                            onClick: () => { this.state.showIdentity = true; this.render(); } }, abbreviated),
                        h("button", { className: "copy-hash-btn",
                            title: distroLxmfHash ? "Copy distro delivery address" : "Copy delivery address",
                            disabled: !shownHash,
                            onClick: () => {
                                if (shownHash) navigator.clipboard.writeText(shownHash).catch(() => {});
                            } }, "⧉"),
                    ),
                ),
                h("div", { className: "sidebar-actions" },
                    h("button", { className: "icon-btn", title: "Settings",
                        onClick: () => { this.state.showSettings = true; this.render(); } }, "⚙"),
                    h("button", { className: "icon-btn", title: "Add",
                        onClick: () => { this.state.showNewConversation = true; this.state.newConvTab = "direct"; this.render(); } }, "+"),
                ),
            ),
        );
        // Under the status dot: why the page is offline when its own policy
        // blocks the saved exchange (filled by _applyStatusDot; empty, it
        // takes no room).
        frag.appendChild(h("div", { id: "exchange-blocked", className: "conn-banner none", role: "status" }));

        // Search bar
        frag.appendChild(
            h("div", { className: "search-bar" },
                h("span", { className: "search-icon" }, "🔍"),
                h("input", {
                    id: "search-input",
                    type: "text",
                    placeholder: "Search chats…",
                    value: this.state.searchQuery,
                    onInput: (e) => {
                        this.state.searchQuery = e.target.value;
                        this.render();
                    },
                }),
                h("button", {
                    className: "search-clear" + (this.state.searchQuery ? " visible" : ""),
                    onClick: () => { this.state.searchQuery = ""; this.render(); },
                }, "✕"),
            ),
        );

        // Contact/Group list or empty state
        if (hasEntries && filtered.length === 0 && this.state.searchQuery) {
            frag.appendChild(
                h("div", { className: "empty-list" },
                    h("div", { className: "empty-icon" }, "🔍"),
                    h("h2", {}, "No results"),
                    h("p", {}, `No chats match "${this.state.searchQuery}"`),
                ),
            );
        } else if (!hasEntries) {
            frag.appendChild(
                h("div", { className: "empty-list" },
                    h("div", { className: "empty-icon" }, "💬"),
                    h("h2", {}, "No conversations yet"),
                    h("p", {}, "Add a contact or create a group to start chatting privately over Reticulum."),
                    // iOS ChatListView's empty list says the same.
                    PrivacyFilter.on
                        ? h("p", { className: "field-hint" },
                            "Privacy filter is on — only messages from contacts you've added will appear. Add contacts with + Add Contact, or turn the filter off in Settings.")
                        : null,
                    h("div", { style: { display: "flex", gap: "8px", marginTop: "8px", justifyContent: "center" } },
                        h("button", { className: "btn btn-primary",
                            onClick: () => { this.state.showAddContact = true; this.render(); } },
                            "+ Add Contact"),
                        h("button", { className: "btn btn-secondary",
                            onClick: () => { this.state.showNewConversation = true; this.state.newConvTab = "group"; this.render(); } },
                            "👥 New Group"),
                    ),
                ),
            );
        } else {
            frag.appendChild(
                h("div", { className: "contact-list" },
                    ...filtered.map(e => {
                        if (e.type === "group") return this._buildGroupItem(e.data, e.preview, e.lastTs);
                        if (e.type === "channel") return this._buildChannelItem(e.data, e.preview, e.lastTs);
                        return this._buildContactItem(e.data);
                    }),
                ),
            );
        }

        return frag;
    },

    _buildGroupItem(g, preview, lastTs) {
        const name = g.groupName || "Group";
        const isActive = this.state.activeHash === g.groupId;
        const isPending = g.groupStatus === "pending";
        const hue = avatarHue(name);
        const memberCount = g.members?.size ?? 0;

        return h("div", {
            className: "contact-item" + (isActive ? " active" : ""),
            onClick: () => this.openChat(g.groupId),
        },
            h("div", {
                className: "contact-avatar",
                style: { color: `hsl(${hue}, 50%, 65%)`, background: `hsla(${hue}, 50%, 40%, 0.15)`, borderColor: `hsla(${hue}, 50%, 65%, 0.2)` },
            }, "👥"),
            h("div", { className: "contact-info" },
                h("div", { className: "contact-name" },
                    name,
                    isPending ? h("span", { className: "contact-badge pending" }, "invite") : null,
                ),
                preview
                    ? h("div", { className: "contact-preview" }, preview)
                    : h("div", { className: "contact-preview", style: { fontStyle: "italic" } },
                        `${memberCount} members`),
            ),
            h("div", { className: "contact-meta" },
                h("div", { className: "contact-time" }, lastTs ? fmtDate(lastTs) : ""),
            ),
        );
    },

    _buildChannelItem(ch, preview, lastTs) {
        const name = "#" + ch.channelName;
        const isActive = this.state.activeHash === ch.channelName;
        const hue = avatarHue(name);

        return h("div", {
            className: "contact-item" + (isActive ? " active" : ""),
            onClick: () => this.openChat(ch.channelName),
        },
            h("div", {
                className: "contact-avatar",
                style: { color: `hsl(${hue}, 50%, 65%)`, background: `hsla(${hue}, 50%, 40%, 0.15)`, borderColor: `hsla(${hue}, 50%, 65%, 0.2)` },
            }, "#"),
            h("div", { className: "contact-info" },
                h("div", { className: "contact-name" }, name),
                preview
                    ? h("div", { className: "contact-preview" }, preview)
                    : h("div", { className: "contact-preview", style: { fontStyle: "italic" } },
                        "Channel"),
            ),
            h("div", { className: "contact-meta" },
                h("div", { className: "contact-time" }, lastTs ? fmtDate(lastTs) : ""),
            ),
        );
    },

    /** A DM's row in the chat list. "Tap to chat" only for a contact with
     *  no message yet (iOS and Android show the empty preview of a chat the
     *  user started); a conversation shows its last message, even one
     *  whose preview is empty (no text, no attachment), never "Tap to
     *  chat". Its time is its last message's, else when the user made it a
     *  contact; an announce changes neither (_buildSidebarContent). */
    _buildContactItem(c) {
        const name = ContactStore.name(c.destHash);
        const preview = MsgStore.preview(c.destHash);
        const lastTs = lastMessageTime(MsgStore.get(c.destHash), c.listedAt ?? c.addedAt ?? 0);
        const isActive = this.state.activeHash === c.destHash;
        const hue = avatarHue(name);
        const avatarText = name.charAt(0).toUpperCase();

        return h("div", {
            className: "contact-item" + (isActive ? " active" : ""),
            onClick: () => this.openChat(c.destHash),
        },
            h("div", {
                className: "contact-avatar",
                style: { color: `hsl(${hue}, 50%, 65%)`, background: `hsla(${hue}, 50%, 40%, 0.15)`, borderColor: `hsla(${hue}, 50%, 65%, 0.2)` },
            }, avatarText),
            h("div", { className: "contact-info" },
                h("div", { className: "contact-name" }, name),
                preview !== null
                    ? h("div", { className: "contact-preview" }, preview)
                    : c.hidden
                        ? null
                        : h("div", { className: "contact-preview", style: { fontStyle: "italic" } }, "Tap to chat"),
            ),
            h("div", { className: "contact-meta" },
                h("div", { className: "contact-time" }, lastTs ? fmtDate(lastTs) : ""),
                !c.publicKey
                    ? h("span", { className: "contact-badge waiting" }, "⏳")
                    : null,
            ),
        );
    },

    // ===== DETAIL PANEL =====

    _buildPlaceholder() {
        return h("div", { className: "placeholder" },
            h("div", { className: "ph-icon" }, "💬"),
            h("h2", {}, "Select a conversation"),
            h("p", { style: { color: "var(--text-muted)", fontSize: "14px" } },
                "Choose a contact from the sidebar to start chatting."),
        );
    },

    _buildChatView() {
        // Check if this is a group chat
        if (GroupStore.isGroupChat(this.state.activeHash)) {
            return this._buildGroupChatView();
        }
        // Check if this is a channel
        if (ChannelStore.get(this.state.activeHash)) {
            return this._buildChannelChatView();
        }
        return this._buildDmChatView();
    },

    _buildDmChatView() {
        const c = ContactStore.get(this.state.activeHash);
        if (!c) { this.state.activeHash = null; this.render(); return document.createDocumentFragment(); }
        const name = ContactStore.name(c.destHash);
        const msgs = MsgStore.get(c.destHash);
        const hue = avatarHue(name);

        return h("div", { className: "chat-view" },
            // Header
            h("div", { className: "chat-header" },
                h("button", { className: "back-btn",
                    onClick: () => this.closeChat() }, "←"),
                h("div", {
                    className: "header-avatar",
                    style: { color: `hsl(${hue}, 50%, 65%)`, background: `hsla(${hue}, 50%, 40%, 0.15)`, borderColor: `hsla(${hue}, 50%, 65%, 0.2)` },
                }, name.charAt(0).toUpperCase()),
                h("div", { className: "header-info",
                    onClick: () => { this.state.showContactInfo = true; this.state.contactInfoHash = c.destHash; this.render(); },
                    style: { cursor: "pointer" } },
                    h("div", { className: "header-name" }, name),
                    h("div", { className: "header-hash" },
                        c.destHash + (c.publicKey ? "" : " — waiting for public key…")),
                ),
                h("button", { className: "icon-btn", title: "Contact info",
                    onClick: () => { this.state.showContactInfo = true; this.state.contactInfoHash = c.destHash; this.render(); } }, "ℹ"),
            ),

            // Messages, each first of its day under its date marker
            this._applyDayMarkers(h("div", { className: "message-list", id: "msg-list" },
                ...(msgs.length === 0
                    ? []
                    : msgs.map(m => this._buildMsgBubble(m))),
            ), msgs),

            // Attachments waiting to go, and the composer's notices
            this._buildComposerExtras(c.destHash),

            // Composer
            h("div", { className: "composer" },
                h("button", {
                    className: "btn-attach",
                    title: "Attach files (sent at their original size)",
                    disabled: !c.publicKey,
                    onClick: () => this._pickAttachments(),
                }, "📎"),
                h("textarea", {
                    id: "composer-input",
                    placeholder: c.publicKey ? "Message…" : "Waiting for public key…",
                    rows: 1,
                    disabled: !c.publicKey,
                    onKeydown: (e) => this._composerKeydown(e),
                    onInput: (e) => {
                        e.target.style.height = "auto";
                        e.target.style.height = Math.min(e.target.scrollHeight, 120) + "px";
                    },
                }),
                h("button", {
                    className: "btn-send",
                    disabled: !c.publicKey,
                    onClick: () => this.sendMessage(),
                }, "➤"),
            ),
        );
    },

    _buildGroupChatView() {
        const g = GroupStore.get(this.state.activeHash);
        if (!g) { this.state.activeHash = null; this.render(); return document.createDocumentFragment(); }
        const name = g.groupName || "Group";
        const msgs = GroupMsgStore.get(g.groupId);
        const hue = avatarHue(name);
        const isPending = g.groupStatus === "pending";
        const memberCount = g.members?.size ?? 0;
        // GROUPS-DISTRO-DESIGN.md §8.7: a D-group whose D this device no
        // longer holds is read-only here: the composer, accept, decline and
        // leave give way to why, and "Delete from this device".
        const formerDistro = RnsClient.groupFormerDistroText(g);
        // Accept and Decline are greyed, with no text, until the start
        // finishes (_groupActionsReady). "Delete from this device" never is:
        // it is local only and needs no client (_deleteGroupFromDevice).
        const greyed = !this._groupActionsReady();
        const formerDistroBar = () => h("div", { className: "pending-invite-bar" },
            h("div", { className: "pending-icon" }, "🔒"),
            h("div", { className: "pending-text" }, formerDistro),
            h("div", { style: { display: "flex", gap: "8px" } },
                h("button", { className: "btn btn-danger btn-sm",
                    onClick: () => this._deleteGroupFromDevice(g.groupId) }, "Delete from this device"),
            ),
        );

        return h("div", { className: "chat-view" },
            // Header
            h("div", { className: "chat-header" },
                h("button", { className: "back-btn",
                    onClick: () => this.closeChat() }, "←"),
                h("div", {
                    className: "header-avatar",
                    style: { color: `hsl(${hue}, 50%, 65%)`, background: `hsla(${hue}, 50%, 40%, 0.15)`, borderColor: `hsla(${hue}, 50%, 65%, 0.2)` },
                }, "👥"),
                h("div", { className: "header-info",
                    onClick: () => { this.state.showGroupInfo = true; this.state.groupInfoId = g.groupId; this.render(); },
                    style: { cursor: "pointer" } },
                    h("div", { className: "header-name" }, name),
                    h("div", { className: "header-hash" },
                        isPending ? "⏳ Pending invite" : `${memberCount} members`),
                ),
                h("button", { className: "icon-btn", title: "Group info",
                    onClick: () => { this.state.showGroupInfo = true; this.state.groupInfoId = g.groupId; this.render(); } }, "ℹ"),
            ),

            ...(formerDistro ? [formerDistroBar()] : []),
            // Pending invite overlay (like iOS)
            ...(isPending && !formerDistro ? [
                h("div", { className: "pending-invite-bar" },
                    h("div", { className: "pending-icon" }, "📩"),
                    h("div", { className: "pending-text" }, "You've been invited to this group"),
                    h("div", { style: { display: "flex", gap: "8px" } },
                        h("button", { className: "btn btn-primary btn-sm", "data-group-action": "", disabled: greyed,
                            onClick: () => this._acceptGroupInvite(g.groupId).catch((e) => console.error(`[retichat] 👥 Accepting group ${g.groupId.slice(0,8)} failed: ${e?.stack ?? e}`)) }, "Accept"),
                        h("button", { className: "btn btn-danger btn-sm", "data-group-action": "", disabled: greyed,
                            onClick: () => this._declineGroupInvite(g.groupId) }, "Decline"),
                    ),
                ),
            ] : []),

            // Messages, each first of its day under its date marker
            this._applyDayMarkers(h("div", { className: "message-list", id: "msg-list" },
                ...(msgs.length === 0
                    ? [h("div", { className: "empty-chat" },
                        h("p", {}, isPending ? "Accept the invite to start chatting." : "No messages yet. Say hello!"))]
                    : msgs.map(m => m.dir === "system"
                        ? this._buildSystemMsg(m)
                        : this._buildMsgBubble(m, groupSenderLabel(m)))),
            ), msgs),

            // Composer (hidden for pending groups, and for a group this
            // device can no longer sign for, §8.7)
            ...(isPending || formerDistro ? [] : [
                this._buildComposerExtras(g.groupId),
                h("div", { className: "composer" },
                    // Shown, and it says why a group takes no attachment
                    // (GROUP_ATTACHMENT_REFUSAL).
                    h("button", {
                        className: "btn-attach",
                        title: "Groups carry text only",
                        onClick: () => this._pickAttachments(),
                    }, "📎"),
                    h("textarea", {
                        id: "composer-input",
                        placeholder: "Message…",
                        rows: 1,
                        onKeydown: (e) => this._composerKeydown(e),
                        onInput: (e) => {
                            e.target.style.height = "auto";
                            e.target.style.height = Math.min(e.target.scrollHeight, 120) + "px";
                        },
                    }),
                    h("button", {
                        className: "btn-send",
                        onClick: () => this.sendMessage(),
                    }, "➤"),
                ),
            ]),
        );
    },

    /** Build a system notice row (group/channel views). */
    _buildSystemMsg(m) {
        return h("div", { className: "msg-row system", "data-msg-id": m.id },
            h("div", { className: "system-msg" },
                h("span", { className: "msg-time" }, fmtTime(m.timestamp)),
                " ",
                h("span", { className: "system-text" }, systemMessageText(m)),
            ),
        );
    },

    /** A sender label: the resolved name and, for a channel post, the grey
     *  secondary text beside it (§5.3): the Channel Display Name when the
     *  user has their own name for the sender, else the sender's short hash
     *  under a channel name. */
    _buildSenderLabel(sender) {
        const secondaryClass = sender.secondaryKind === "hash"
            ? "msg-sender-secondary msg-sender-hash" : "msg-sender-secondary";
        return h("div", { className: "msg-sender" },
            sender.label,
            sender.secondary ? h("span", { className: secondaryClass }, sender.secondary) : null,
        );
    },

    /** Build a single message bubble (DM, group and channel views). `sender`
     *  is the resolved label of an incoming group or channel message
     *  ({label, secondary}), null for DMs and own messages. */
    _buildMsgBubble(m, sender = null) {
        const isOwn = m.dir === "out";
        // Its status, or that a stamp is being made for it (_shownStatus).
        const shown = isOwn ? (this._shownStatus?.(m) ?? m.status) : "";
        const statusIcon = isOwn ? this._statusIcon(shown) : "";
        // §8.5: its time and Cancel, once the bubble is on the page.
        if (shown === "stamping") this._stampControlsSoon?.();
        // A send in progress shows its transfer (0.10 + 0.90 x the Resource's
        // fraction), as iOS's bar does (4744376).
        const progress = isOwn && m.status === "sending" ? RnsClient._sendTransfers.progressOf(m.id) : null;
        // The text in an element of its own, whose white-space keeps its
        // line breaks (.msg-text; lib/message_text.js).
        const text = bubbleText(m.content);
        // REACTIONS-DESIGN.md §7: the bubble and its react button side by
        // side (.msg-line), its reaction chips under it. The text stays
        // natively selectable; a tap on a touch screen shows the button
        // (_messageRowClick).
        return h("div", { className: `msg-row ${isOwn ? "own" : "their"}`, "data-msg-id": m.id, onClick: (e) => this._messageRowClick(e) },
            h("div", { className: "msg-line" },
                h("div", { className: "msg-bubble" },
                    (!isOwn && sender) ? this._buildSenderLabel(sender) : null,
                    this._buildAttachments(m),
                    text ? h("div", { className: "msg-text" }, text) : null,
                    progress !== null ? this._buildProgressBar(progress) : null,
                    isOwn && m.status === "failed" && m.sendError ? h("div", { className: "msg-attach-note" }, `Not sent: ${m.sendError}`) : null,
                    isOwn && m.status === UNCONFIRMED ? this._buildUnconfirmed(m) : null,
                    h("div", { className: "msg-meta" },
                        h("span", { className: "msg-time" }, fmtTime(m.timestamp)),
                        statusIcon ? h("span", { className: `msg-status ${shown}`, "data-msg-status": shown, ...this._statusTitle?.(shown) }, statusIcon) : null,
                        this._buildReactionMarks(m),
                    ),
                ),
                this._buildMessageActions(m, text),
            ),
        );
    },

    // ===== REACTIONS AND COPY (REACTIONS-DESIGN.md §3, §7) =====

    /** The small button beside a bubble: shown on hover, and on a touch
     *  screen once the bubble is tapped (_messageRowClick). It opens the
     *  six quick reactions and Copy (_toggleMessageMenu). None when the
     *  message offers neither: no text and no reaction (_reactable).
     *  `text` is what the bubble shows. */
    _buildMessageActions(m, text) {
        const reactable = this._reactable(m);
        if (!text && !reactable) return null;
        const label = reactable ? (text ? "React or copy" : "React") : "Copy";
        return h("button", {
            className: "msg-react-btn", type: "button", title: label, "aria-label": label,
            onClick: (e) => this._toggleMessageMenu(e, m.id, text),
        }, reactable ? "🙂" : "⧉");
    },

    /** Whether `m`, a message of the open chat, takes a reaction (§7): in a
     *  direct chat one whose LXMF hash is known, in a Group joined here a
     *  post with its post id (one from a client older than reactions has
     *  none); never a channel post or a system message. */
    _reactable(m) {
        const conv = this.state?.activeHash;
        if (!conv || !m || m.dir === "system") return false;
        if (GroupStore.isGroupChat(conv)) return GroupStore.get(conv)?.groupStatus === "active" && /^[0-9a-f]{32}$/.test(m.postId ?? "");
        if (ChannelStore.get(conv)) return false;
        return /^[0-9a-f]{64}$/.test(m.lxmfHash ?? "");
    },

    /** The reactions in a bubble's footer, in the checkmark's place (§3
     *  display, §7; James, 2026-10-17): each one someone holds, once, with
     *  no count and no chip. Beside them the sent and delivered checkmarks
     *  are hidden (style.css); queued, sending and failed stay. Reacting
     *  and taking one back are in the message's menu. The title says how
     *  many hold each and whether the user (any address the user has in
     *  this chat, _reactionSelf) is among them. null when nobody holds a
     *  reaction. */
    _buildReactionMarks(m) {
        if (!m.reactions) return null;
        const conv = this.state?.activeHash;
        const mine = conv ? this._reactionSelf(conv) : new Set();
        const chips = reactionChips(m.reactions, (reactor) => mine.has(reactor));
        if (!chips.length) return null;
        const label = chips.map(chip => `${chip.emoji} ${chip.count}${chip.mine ? ", yours among them" : ""}`).join("; ");
        return h("span", { className: "msg-reactions", title: label, "aria-label": label }, chips.map(chip => chip.emoji).join(""));
    },

    /** The addresses the user has in chat `conv`, for the chips: a Group's
     *  self set (RnsClient._groupSelf), else this device and the distro it
     *  holds with its known siblings. */
    _reactionSelf(conv) {
        if (GroupStore.isGroupChat(conv)) return RnsClient._groupSelf(GroupStore.get(conv));
        return new Set([RnsClient.ownHash ?? ownLxmfDestinationHash(), ...RnsClient._distroSelf()].filter(Boolean));
    },

    /** The address a reaction of the user's in chat `conv` goes as: a
     *  Group's signer, else whoever sends now (null when a Group has none). */
    _reactionSender(conv) {
        if (GroupStore.isGroupChat(conv)) return RnsClient._groupSigner(GroupStore.get(conv))?.hash ?? null;
        return RnsClient.sendingIdentity().hash;
    },

    /** Message `id` of chat `conv` as stored now, or null. */
    _storedMessage(conv, id) {
        const store = GroupStore.isGroupChat(conv) ? GroupMsgStore : ChannelStore.get(conv) ? ChannelMsgStore : MsgStore;
        return store.get(conv).find(x => x.id === id) ?? null;
    },

    /** The react button: opens its message's menu above the bubble (below
     *  it when the list would hide it), the six quick reactions (when the
     *  message takes one, read from the store now) and Copy (when it has
     *  text); a second press closes it. One menu is open at a time. */
    _toggleMessageMenu(e, msgId, text) {
        e.stopPropagation();
        const line = e.currentTarget.parentNode;
        const wasOpen = !!this._messageMenu && this._messageMenu.parentNode === line;
        this._closeMessageMenu();
        if (wasOpen) return;
        const conv = this.state.activeHash;
        const record = conv ? this._storedMessage(conv, msgId) : null;
        const reactable = !!record && this._reactable(record);
        const held = reactable ? reactionOf(record.reactions, this._reactionSender(conv)) : "";
        const menu = h("div", { className: "msg-menu", role: "menu" },
            ...(reactable ? QUICK_REACTIONS.map(emoji => h("button", {
                className: `msg-menu-emoji${emoji === held ? " mine" : ""}`, type: "button", role: "menuitem",
                title: emoji === held ? "Take your reaction back" : `React ${emoji}`,
                onClick: (ev) => { ev.stopPropagation(); this._react(msgId, emoji === held ? "" : emoji); },
            }, emoji)) : []),
            text ? h("button", {
                className: "msg-menu-copy", type: "button", role: "menuitem",
                onClick: (ev) => { ev.stopPropagation(); this._copyMessageText(text); },
            }, "Copy") : null,
        );
        line.appendChild(menu);
        this._messageMenu = menu;
        const list = document.getElementById("msg-list");
        if (list && menu.getBoundingClientRect().top < list.getBoundingClientRect().top) menu.classList.add("below");
    },

    /** Close the open message menu; whether one was open. */
    _closeMessageMenu() {
        const menu = this._messageMenu;
        this._messageMenu = null;
        if (!menu?.isConnected) return false;
        menu.remove();
        return true;
    },

    /** The user's reaction `emoji` ("" takes theirs back) to message
     *  `msgId` of the open chat, as stored now: RnsClient.sendReaction in a
     *  direct chat, sendGroupReaction in a Group. Applied there at once;
     *  why it could not go is said above the composer. */
    _react(msgId, emoji) {
        this._closeMessageMenu();
        const conv = this.state.activeHash;
        if (!conv) return;
        const fail = (error) => {
            console.warn(`[retichat] Reaction not sent: ${error?.message || error}`);
            this._composerNotice(`Reaction not sent: ${error?.message || error}`);
        };
        try {
            const record = this._storedMessage(conv, msgId);
            if (!record) throw new Error("the message is no longer here");
            if (GroupStore.isGroupChat(conv)) RnsClient.sendGroupReaction(conv, record, emoji).catch(fail);
            else {
                // The max stamp setting: asked about first, as a message is.
                const contact = ContactStore.get(conv);
                const decide = (above) => {
                    const go = above ? this._askAboveMaxStamp(contact, above) : Promise.resolve(true);
                    go.then((yes) => {
                        if (!yes) throw new Error(`${ContactStore.name(conv)} asks for a stamp of cost ${above.cost}, above your max stamp of ${above.max}`);
                        return RnsClient.sendReaction(contact, record, emoji);
                    }).catch(fail);
                };
                // The session knows the cost asked: at once where it runs
                // here, a call to the shared worker from a tab (§11.1).
                const asked = RnsClient.stampAskedAbove?.(conv);
                if (typeof asked?.then === "function") asked.then(decide, fail);
                else decide(asked);
            }
        } catch (error) {
            fail(error);
        }
    },

    /** Copy: the whole text the bubble shows, to the clipboard. Part of it
     *  is copied by selecting it, as any text on the page. */
    _copyMessageText(text) {
        this._closeMessageMenu();
        if (!navigator.clipboard?.writeText) {
            this._composerNotice("This browser does not let the page copy: select the text instead.");
            return;
        }
        navigator.clipboard.writeText(text).then(
            () => console.log(`[retichat] Copied a message's text (${text.length} characters)`),
            (error) => this._composerNotice(`Not copied: ${error?.message || error}`),
        );
    },

    /** A click on a message row: closes a message menu open elsewhere, and
     *  on a touch screen (no hover) shows that message's react button, or
     *  hides it again; one row shows it at a time. A click on a link or a
     *  button in the row is that control's. */
    _messageRowClick(e) {
        if (this._messageMenu && !this._messageMenu.contains(e.target)) this._closeMessageMenu();
        if (!(window.matchMedia?.(TOUCH_FIRST).matches ?? false)) return;
        if (e.target.closest?.("a, button")) return;
        const row = e.currentTarget;
        const shown = row.classList.contains("show-actions");
        for (const other of document.querySelectorAll(".msg-row.show-actions")) other.classList.remove("show-actions");
        if (!shown) row.classList.add("show-actions");
    },

    /** A reaction changed message `msgId` of chat `convHash` (RnsClient
     *  "reaction" event): in the open chat the reactions in its footer are
     *  redrawn, in place, and what the reader is looking at stays where it
     *  is (_holdView). Nothing else changes: no row, no unread, the chat
     *  list's order. */
    _repaintReactions(convHash, msgId) {
        if (this.state.activeHash !== convHash) return;
        const list = document.getElementById("msg-list");
        const row = list ? [...list.querySelectorAll(".msg-row[data-msg-id]")].find(r => r.getAttribute("data-msg-id") === msgId) : null;
        const meta = row?.querySelector(".msg-meta");
        if (!meta) return;
        const m = this._storedMessage(convHash, msgId);
        if (!m) return;
        const held = this._holdView(list, [...list.querySelectorAll("[data-msg-id]")]);
        const next = this._buildReactionMarks(m);
        const old = meta.querySelector(".msg-reactions");
        if (old && next) old.replaceWith(next);
        else if (old) old.remove();
        else if (next) meta.appendChild(next);
        held?.();
    },

    // ===== ATTACHMENTS =====

    /**
     * What a message carries besides its text: an inline image for a
     * FIELD_IMAGE and for a file with one of iOS's image extensions
     * (isImageAttachment), a download link with its name and size for
     * anything else (FIELD_AUDIO included). The bytes come from the
     * attachment store through an object URL, revoked once the bubble has
     * left the page (AttachmentUrls.sweep). Under them, what the user must
     * know: an attachment kept for this session only, one that could not be
     * saved, one that is gone, or attachments that could not be read.
     * null for a message with none of these.
     */
    _buildAttachments(m) {
        const list = m.attachments ?? [];
        const notes = [];
        if (list.some(a => a.stored === "session")) {
            notes.push("Kept for this session only: this browser is not keeping attachments.");
        }
        const failed = list.find(a => a.stored === "failed");
        if (failed) notes.push(`Not saved (${failed.storeError || "storage refused it"}): kept until this tab closes.`);
        if (m.attachmentsSkipped) {
            notes.push(`${m.attachmentsSkipped === 1 ? "An attachment" : `${m.attachmentsSkipped} attachments`} in this message could not be read.`);
        }
        if (m.fieldsUnreadable) notes.push("Part of this message could not be read.");
        if (!list.length && !notes.length) return null;
        return h("div", { className: "msg-attachments" },
            ...list.map(a => {
                const el = isImageAttachment(a)
                    ? h("img", { className: "msg-image", alt: a.name, title: `${a.name} · ${formatSize(a.size)}`, "data-attachment-key": a.key })
                    : this._attachmentLink(a);
                this._loadAttachment(el, a);
                return el;
            }),
            ...notes.map(text => h("div", { className: "msg-attach-note" }, text)),
        );
    },

    _attachmentLink(a) {
        return h("a", { className: "msg-file", download: a.name, title: a.name, "data-attachment-key": a.key },
            "📄 ", h("span", { className: "msg-file-name" }, a.name), ` · ${formatSize(a.size)}`);
    },

    /** Fill an attachment's element from the store once its bubble is on
     *  the page. An image the browser cannot decode (HEIC outside Safari)
     *  is offered as a file instead. Bytes that are gone say so. */
    _loadAttachment(el, a) {
        Attachments.get(a.key).then((bytes) => {
            if (!el.isConnected) return;
            if (!bytes) {
                el.replaceWith(h("div", { className: "msg-file gone", title: a.name },
                    `📄 ${a.name} · ${formatSize(a.size)} — no longer available (it was kept for that session only)`));
                return;
            }
            const url = AttachmentUrls.attach(el, bytes, a.mime);
            if (el.tagName === "IMG") {
                el.addEventListener("error", () => {
                    AttachmentUrls.release(url);
                    const link = this._attachmentLink(a);
                    el.replaceWith(link);
                    this._loadAttachment(link, a);
                }, { once: true });
                el.addEventListener("load", () => {
                    // Keep the newest message in view when an image above it
                    // grows the list.
                    const list = document.getElementById("msg-list");
                    if (list && list.scrollHeight - list.scrollTop - list.clientHeight < el.clientHeight + 80) {
                        list.scrollTop = list.scrollHeight;
                    }
                }, { once: true });
                el.src = url;
            } else {
                el.href = url;
            }
        }, (e) => console.warn(`[attachments] ${a.key} could not be shown:`, e?.message || e));
    },

    _buildProgressBar(progress) {
        return h("div", { className: "msg-progress", title: `${Math.round(progress * 100)}%` },
            h("span", { style: { width: `${Math.round(progress * 100)}%` } }));
    },

    /** A transfer of an outgoing message moved (RnsClient.onSendProgress):
     *  its bar follows, in place, while it is "sending". */
    _updateMsgProgressDOM(msgId, progress) {
        const row = document.querySelector(`.msg-row[data-msg-id="${msgId}"]`);
        if (!row) return;
        const status = row.querySelector(".msg-status")?.getAttribute("data-msg-status");
        if (status && status !== "sending") return;
        const bar = row.querySelector(".msg-progress");
        if (bar) {
            bar.title = `${Math.round(progress * 100)}%`;
            bar.firstChild.style.width = `${Math.round(progress * 100)}%`;
            return;
        }
        row.querySelector(".msg-meta")?.before(this._buildProgressBar(progress));
    },

    /** Rebuild one bubble of the open chat from the store (an attachment's
     *  storage changed), leaving the rest of the list alone. */
    _repaintMsgRow(convHash, msgId) {
        if (this.state.activeHash !== convHash) return;
        const row = document.querySelector(`.msg-row[data-msg-id="${msgId}"]`);
        if (!row) return;
        let m, sender = null;
        if (GroupStore.isGroupChat(convHash)) {
            m = GroupMsgStore.get(convHash).find(x => x.id === msgId);
            if (m) sender = groupSenderLabel(m);
        } else {
            m = MsgStore.get(convHash).find(x => x.id === msgId);
        }
        if (!m || m.dir === "system") return;
        // The rebuilt row keeps its date marker (_applyDayMarkers).
        const marker = row.firstChild?.classList?.contains("day-marker") ? row.firstChild.textContent : null;
        const next = this._buildMsgBubble(m, sender);
        this._setDayMarker(next, marker);
        row.replaceWith(next);
        AttachmentUrls.sweep();
    },

    /** The pending attachments and the notice line above a composer. */
    _buildComposerExtras(chatId) {
        const extras = h("div", { className: "composer-extras", id: "composer-extras" },
            h("div", { className: "composer-tray", id: "composer-tray" }),
            h("div", { className: "composer-notice", id: "composer-notice", role: "status" }),
        );
        this._fillComposerTray(extras.firstChild, chatId);
        return extras;
    },

    _fillComposerTray(tray, chatId) {
        clear(tray);
        for (const [i, a] of (this._pendingAttachments.get(chatId) ?? []).entries()) {
            tray.appendChild(h("span", { className: "attach-chip", title: a.name },
                h("span", { className: "attach-chip-name" }, `📎 ${a.name}`),
                ` · ${formatSize(a.bytes.length)}`,
                h("button", {
                    className: "attach-chip-remove", title: `Remove ${a.name}`,
                    onClick: () => {
                        const list = this._pendingAttachments.get(chatId) ?? [];
                        list.splice(i, 1);
                        if (!list.length) this._pendingAttachments.delete(chatId);
                        this._composerNotice("");
                        this._renderComposerTray(chatId);
                    },
                }, "×"),
            ));
        }
    },

    _renderComposerTray(chatId) {
        if (this.state.activeHash !== chatId) return;
        const tray = document.getElementById("composer-tray");
        if (tray) this._fillComposerTray(tray, chatId);
    },

    /** One line above the composer for why something cannot go; "" clears it. */
    _composerNotice(text) {
        const el = document.getElementById("composer-notice");
        if (el) el.textContent = text || "";
    },

    /** The paperclip: pick files for the open DM. A group takes none
     *  (GROUP_ATTACHMENT_REFUSAL). Several files at once, as iOS allows
     *  (up to MAX_ATTACHMENTS). */
    _pickAttachments() {
        const chatId = this.state.activeHash;
        if (!chatId) return;
        if (GroupStore.isGroupChat(chatId) || ChannelStore.get(chatId)) {
            this._composerNotice(GROUP_ATTACHMENT_REFUSAL);
            return;
        }
        if (!this._fileInput) {
            this._fileInput = h("input", { type: "file", multiple: "multiple", style: { display: "none" } });
            document.body.appendChild(this._fileInput);
        }
        const input = this._fileInput;
        input.value = "";
        input.onchange = () => {
            const files = [...(input.files ?? [])];
            input.value = "";
            this._addAttachments(chatId, files);
        };
        input.click();
    },

    /** Read picked files (async: the page never waits on them) into the
     *  chat's pending list, refusing what cannot go, with why. */
    async _addAttachments(chatId, files) {
        const pending = this._pendingAttachments.get(chatId) ?? [];
        const limit = DELIVERY_LIMIT_BYTES;
        const notices = [];
        for (const file of files) {
            if (pending.length >= MAX_ATTACHMENTS) {
                notices.push(`At most ${MAX_ATTACHMENTS} attachments go in one message.`);
                break;
            }
            if (file.size > limit) {
                notices.push(`${file.name} is ${formatSize(file.size)}: a message can be at most ${formatSize(limit)}, `
                    + `the most any recipient accepts, and files are sent at their original size.`);
                continue;
            }
            try {
                // Held as it will leave, without where it was taken (James,
                // 2026-10-05), so the tray and the limits are of what goes:
                // RnsClient.sendMessage does the same to all it sends.
                const bytes = withoutLocation(new Uint8Array(await file.arrayBuffer()));
                if (!bytes) {
                    notices.push(`${file.name}: where it was taken could not be removed from it, so it is not sent.`);
                    continue;
                }
                // No type from the browser (file.type): the record's MIME
                // type is ours, from the name (RnsClient.sendMessage).
                pending.push({ name: file.name || "attachment.bin", bytes });
            } catch (e) {
                notices.push(`${file.name} could not be read: ${e?.message || e}`);
            }
        }
        if (pending.length) this._pendingAttachments.set(chatId, pending);
        // The whole message, as it would go now.
        const contact = ContactStore.get(chatId);
        const draft = this.state.activeHash === chatId ? (document.getElementById("composer-input")?.value ?? "") : "";
        const refusal = contact && pending.length ? RnsClient.attachmentRefusal(contact, draft.trim(), pending) : null;
        if (refusal) notices.push(refusal);
        this._renderComposerTray(chatId);
        if (this.state.activeHash === chatId) this._composerNotice(notices.join(" "));
    },

    /** Channel conversation view */
    _buildChannelChatView() {
        const ch = ChannelStore.get(this.state.activeHash);
        if (!ch) { this.state.activeHash = null; this.render(); return document.createDocumentFragment(); }
        const name = "#" + ch.channelName;
        const msgs = ChannelMsgStore.get(ch.channelName);
        const hue = avatarHue(name);

        return h("div", { className: "chat-view" },
            // Header
            h("div", { className: "chat-header" },
                h("button", { className: "back-btn",
                    onClick: () => this.closeChat() }, "←"),
                h("div", {
                    className: "header-avatar",
                    style: { color: `hsl(${hue}, 50%, 65%)`, background: `hsla(${hue}, 50%, 40%, 0.15)`, borderColor: `hsla(${hue}, 50%, 65%, 0.2)` },
                }, "#"),
                h("div", { className: "header-info",
                    onClick: () => { this.state.showChannelInfo = true; this.state.channelInfoName = ch.channelName; this.render(); },
                    style: { cursor: "pointer" } },
                    h("div", { className: "header-name" }, name),
                    h("div", { className: "header-hash" }, `Channel · ${ch.channelHash.slice(0,12)}…`),
                ),
                h("button", { className: "icon-btn", title: "Channel info",
                    onClick: () => { this.state.showChannelInfo = true; this.state.channelInfoName = ch.channelName; this.render(); } }, "ℹ"),
            ),

            // Messages, each first of its day under its date marker, under
            // the control that pulls the next page of what the node
            // deferred, by hand
            this._applyDayMarkers(h("div", { className: "message-list", id: "msg-list" },
                this._buildChannelLoadMore(ch.channelName),
                ...(msgs.length === 0
                    ? [h("div", { className: "empty-chat" },
                        h("p", {}, "No messages yet. Be the first to speak!"))]
                    : msgs.map(m => m.dir === "system"
                        ? this._buildSystemMsg(m)
                        : this._buildMsgBubble(m, channelSenderLabel(ch.channelName, m)))),
            ), msgs),

            // Composer
            h("div", { className: "composer" },
                h("textarea", {
                    id: "composer-input",
                    placeholder: "Message #" + ch.channelName + "…",
                    rows: 1,
                    onKeydown: (e) => this._composerKeydown(e),
                    onInput: (e) => {
                        e.target.style.height = "auto";
                        e.target.style.height = Math.min(e.target.scrollHeight, 120) + "px";
                    },
                }),
                h("button", {
                    className: "btn-send",
                    onClick: () => this.sendMessage(),
                }, "➤"),
            ),
        );
    },

    /**
     * The open channel's "Load earlier messages" control, at the top of its
     * message list, while the last /channel/pull page said `more` (RFed.md
     * §3.5, §4.4; the "load more" of Channel.md), as Android and iOS page
     * channel history by hand, with the same words in the same place
     * (ConversationScreen.kt:738-773, the list's top; ConversationView.swift
     * :480-507). One click is one /channel/pull, the next page
     * (RnsClient.pullChannel); while a pull runs it says "Loading…" and
     * takes no click. The phones also show it before the first pull has
     * answered; here every open pulls (openChannel), so it appears only once
     * the node has said it holds more. The posts a pull brings carry their
     * post times and go in among the messages of their time
     * (_syncOpenChatMessages), above what the reader is looking at, which
     * stays in view (_holdView), as iOS scrolls back to the first message
     * it showed. Until 2026-10-01 posts were listed in the order they
     * arrived, so the control sat under the list. The slot is always
     * present (hidden when there is nothing more), so _syncChannelLoadMore
     * can replace it in place; it is not a row ([data-msg-id]).
     */
    _buildChannelLoadMore(channelName) {
        const { inFlight, morePending } = RnsClient.channelPullState(channelName);
        if (!morePending) return h("div", { className: "load-more hidden", id: "channel-load-more" });
        return h("div", { className: "load-more", id: "channel-load-more" },
            h("button", {
                className: "btn btn-secondary btn-sm",
                disabled: inFlight,
                onClick: () => RnsClient.pullChannel(channelName).catch(e =>
                    console.warn(`[retichat] 📡 Load earlier for #${channelName} failed: ${e.message}`)),
            }, inFlight ? "Loading…" : "Load earlier messages"),
        );
    },

    /** Bring the open channel's "Load earlier messages" control in line with
     *  its pull state (a pull started or completed), without touching the
     *  message list or the draft. */
    _syncChannelLoadMore() {
        const id = this.state.activeHash;
        if (!id || !ChannelStore.get(id)) return;
        document.getElementById("channel-load-more")?.replaceWith(this._buildChannelLoadMore(id));
    },

    // ===== ACTIONS =====

    openChat(hash, activateChannel = true) {
        this.state.activeHash = hash;
        this._closeAllModals();

        if (activateChannel && ChannelStore.get(hash)) {
            RnsClient.openChannel(hash).catch(e => console.warn("[retichat] Open channel failed:", e.message));
        }
        if (GroupStore.isGroupChat(hash)) {
            RnsClient.openGroupConversation(hash).catch(e => console.warn("[retichat] Open group failed:", e.message));
        }

        // For DMs: send a path request if we don't have this contact's public key yet
        if (!GroupStore.isGroupChat(hash)) {
            const c = ContactStore.get(hash);
            if (c && !c.publicKey) {
                this._requestPathForContact(hash);
            }
        }

        // On narrow: ensure narrow-chat-open is set before render so the
        // detail panel renders in its final (visible) position.
        if (!this.state.isWide) {
            document.body.classList.add("narrow-chat-open");
        }
        this.render();
        // Scroll to bottom after render
        requestAnimationFrame(() => this._scrollChatBottom());
    },

    /** The one place a contact is made, and only by the user (James,
     *  2026-10-02: "prevent adding contacts that aren't explicitly added"):
     *  Add Contact, New Conversation (a typed or pasted hash, lxmf:// or
     *  lxma:// link; the web has no QR scanner and opens no links itself),
     *  "Add contact" on a conversation's contact-info sheet, and
     *  RetichatTest.addPeer standing in for the user. Listed and
     *  allowlisted (iOS createDirectChat, Android addContact); a row the
     *  client already holds keeps its names, key and conversation. Throws
     *  for a hash that is not 32 hex. Returns the row. */
    _addContact(destHash, publicKey = null) {
        const c = ContactStore.add(destHash, false, publicKey);
        ContactStore.allow(c.destHash);
        // The key a contact is added with checks its messages' signatures
        // from now on (lxmfKeysToRemember), not only after the next start.
        if (c.publicKey && /^[0-9a-f]{128}$/i.test(c.publicKey) && addressHexOf(fromHex(c.publicKey.toLowerCase()), "lxmf.delivery") === c.destHash) {
            RnsClient._rememberLxmfKey(fromHex(c.publicKey.toLowerCase())).catch(() => {});
        }
        return c;
    },

    /** Send a path request to discover the route to a destination.
     *  Only sends once per session per destination hash. */
    _requestPathForContact(destHash) {
        if (this._pathRequestedThisSession.has(destHash)) return;
        if (!RnsClient._endpoint) return;
        this._pathRequestedThisSession.add(destHash);
        RnsClient._requestPath(destHash, destHash.slice(0, 12));
        console.log(`[app] Path request sent for ${destHash.slice(0,12)}...`);
    },

    closeChat() {
        // On narrow devices, animate the detail panel sliding out before re-render
        if (!this.state.isWide && document.body.classList.contains("narrow-chat-open")) {
            document.body.classList.remove("narrow-chat-open");
            // Wait for the CSS transition to complete, then rebuild
            setTimeout(() => {
                this.state.activeHash = null;
                this.render();
            }, 300);
        } else {
            this.state.activeHash = null;
            this.render();
        }
    },

    /** A keydown in a composer (DM, group, channel): Enter sends, unless it
     *  is to break the line (enterSends: Shift+Enter, the return key of a
     *  phone, the end of an IME composition). */
    _composerKeydown(e) {
        if (!enterSends(e, window.matchMedia?.(TOUCH_FIRST).matches ?? false)) return;
        e.preventDefault();
        this.sendMessage();
    },

    sendMessage() {
        const ta = document.getElementById("composer-input");
        if (!ta) return;
        // Both ends trimmed, as iOS does (ConversationView sendMessage); the
        // line breaks inside are sent as typed.
        const content = ta.value.trim();
        const chatId = this.state.activeHash;
        const attachments = this._pendingAttachments.get(chatId) ?? [];
        if (!content && !attachments.length) return;

        const clearAndFocus = () => {
            ta.value = "";
            ta.style.height = "auto";
            // Append the outgoing bubble in place instead of re-rendering, so
            // the chat doesn't flash and the composer keeps focus for the
            // next message.
            this._syncOpenChatMessages();
            this._refreshSidebar();
            requestAnimationFrame(() => {
                this._scrollChatBottom();
                document.getElementById("composer-input")?.focus();
            });
        };

        try {
            // Groups and channels carry text only.
            if (attachments.length && (GroupStore.isGroupChat(chatId) || ChannelStore.get(chatId))) {
                this._composerNotice(GROUP_ATTACHMENT_REFUSAL);
                return;
            }
            // Check if this is a group chat
            if (GroupStore.isGroupChat(this.state.activeHash)) {
                // A post this device cannot sign now (a D-group whose distro
                // is no longer here, RnsClient._groupSigner) is refused with
                // no notice, and the draft stays in the composer (James,
                // 2026-10-11). Before the start finishes it is no refusal:
                // the post waits like a DM's (sendGroupMessage).
                if (!RnsClient._groupSigner(GroupStore.get(chatId))) return;
                RnsClient.sendGroupMessage(this.state.activeHash, content).catch(e => {
                    console.warn("Group send failed:", e.message);
                });
                clearAndFocus();
                return;
            }
            // Check if this is a channel
            if (ChannelStore.get(this.state.activeHash)) {
                ta.value = "";
                ta.style.height = "auto";
                RnsClient.sendChannelMessage(this.state.activeHash, content).catch(e => {
                    console.warn("Channel send failed:", e.message);
                });
                requestAnimationFrame(() => {
                    this._scrollChatBottom();
                    document.getElementById("composer-input")?.focus();
                });
                return;
            }
            // DM. One over its limits is refused here, with why, and the
            // draft and attachments stay (attachmentRefusal).
            const c = ContactStore.get(this.state.activeHash);
            if (!c) return;
            const refusal = RnsClient.attachmentRefusal(c, content, attachments);
            if (refusal) { this._composerNotice(refusal); return; }
            const sendNow = () => {
                RnsClient.sendMessage(c, content, attachments);
                if (attachments.length) {
                    this._pendingAttachments.delete(chatId);
                    this._renderComposerTray(chatId);
                }
                this._composerNotice("");
                clearAndFocus();
            };
            // The max stamp setting: a contact who asks for a stamp above it
            // is asked about first; declined, nothing is sent and the draft
            // stays.
            const decide = (above) => {
                if (above) {
                    this._askAboveMaxStamp(c, above).then((yes) => {
                        if (!yes) {
                            this._composerNotice(`Not sent: ${ContactStore.name(c.destHash)} asks for a stamp of cost ${above.cost}, above your max stamp of ${above.max}.`);
                            return;
                        }
                        try { sendNow(); } catch (e) { alert("Send failed: " + e.message); }
                    });
                    return;
                }
                sendNow();
            };
            // The session knows the cost asked: at once where it runs here,
            // a call to the shared worker from a tab (LXMF_BEHAVIOUR.md §11.1).
            const asked = RnsClient.stampAskedAbove?.(c.destHash);
            if (typeof asked?.then === "function") asked.then(decide, (e) => alert("Send failed: " + e.message));
            else decide(asked);
        } catch(e) { alert("Send failed: " + e.message); }
    },

    /** The max stamp setting (James, 2026-11-29): `contact` asks for a stamp
     *  above it (RnsClient.stampAskedAbove gave `{ cost, max }`). Asks the
     *  user, saying how long it takes here, whether to make it and send.
     *  On a yes the next send to them may make it (RnsClient.allowStamp). */
    async _askAboveMaxStamp(contact, { cost, max }) {
        const seconds = await RnsClient.stampEstimate(cost).catch(() => null);
        const name = ContactStore.name(contact.destHash);
        const time = seconds === null ? "" : ` Making it takes ${stampTime(seconds)} on this device, on average, and the message waits until it is made.`;
        const yes = confirm(`${name} asks for a stamp of cost ${cost} with each message, above your max stamp of ${max} (Settings).${time}\n\nMake the stamp and send?`);
        if (yes) RnsClient.allowStamp(contact.destHash, cost);
        return yes;
    },

    /** Whether the start has finished: RnsClient.connect() has built the
     *  client (its router; disconnect() takes it down). Until then Accept,
     *  Decline, Leave and Create are greyed, with no text, and do nothing,
     *  as on both phones (James, 2026-10-11): an accept then threw halfway,
     *  at the first member's path request, accepted here and told nobody.
     *  A post waits like a DM's, until the exchange registers
     *  (RnsClient.sendGroupMessage, waitFor "init"). Once built, the acts
     *  work while the exchange is down, as they did
     *  (exchange_url_at_load.test.mjs). The web holds its identity and its
     *  distro from the page's load, so its start never leaves a group's own
     *  address unknown: a D-group whose distro is gone says so
     *  (groupFormerDistroText) from the first drawing, with "Delete from
     *  this device", which is local only, needs no client, and is never
     *  greyed (_deleteGroupFromDevice). */
    _groupActionsReady() {
        return RnsClient._lxmf != null;
    },

    /** The greyed group acts (each button marked data-group-action) follow
     *  the start in place, when it finishes or the client is taken down
     *  (RnsClient onStatus): an open chat keeps its draft, an open form its
     *  input. */
    _syncGroupActions() {
        const greyed = !this._groupActionsReady();
        for (const b of this.root.querySelectorAll("[data-group-action]")) b.disabled = greyed;
    },

    async _acceptGroupInvite(groupId) {
        if (!this._groupActionsReady()) return;
        const group = GroupStore.get(groupId);
        if (!group) return;
        // GROUPS-DISTRO-DESIGN.md §8.7: a D-group whose D this device no
        // longer holds cannot be accepted here; nothing changes or is sent,
        // nothing is said (James, 2026-10-11), and the group is drawn
        // again, so it shows why (groupFormerDistroText).
        if (RnsClient.groupFormerDistroText(group)) { this.render(); return; }
        // The user's own addresses (§9.2, §9.4: the device, and in a group
        // listing the user's D, D and its known siblings) need no key and
        // are never allowed: D is never a contact.
        const mine = RnsClient._groupSelf(group);
        const missingKeys = [...group.members.keys()].filter(hash =>
            !mine.has(hash) && !ContactStore.get(hash)?.publicKey
        );
        if (missingKeys.length > 0) {
            alert(`Still receiving member keys (${group.members.size - missingKeys.length}/${group.members.size}).`);
            return;
        }
        // Every member's key is here now, so an accept or leave held for
        // its key (RnsClient._holdGroupStatusChange) is decided before the
        // group fans out to its accepted members.
        await RnsClient._decideHeldGroupChanges();
        GroupStore.accept(groupId);
        // GROUPS-DISTRO-DESIGN.md §10.6: in a D-group the accept is owed to
        // D's other devices as an accept sync, in this same step.
        RnsClient._syncGroupAction("accept", groupId);
        for (const memberHash of group.members.keys()) {
            if (mine.has(memberHash)) continue;
            // Members are kept (their key, their names), not listed as
            // contacts (audit L4), and pass the privacy filter: iOS
            // acceptGroupInvite (ChatRepository.swift:1543-1548), Android
            // (ChatRepository.kt:1772-1773).
            ContactStore.allow(memberHash);
            RnsClient._requestGroupPeer(memberHash);
        }
        GroupMsgStore.addSystem(groupId, `You joined "${group.groupName}"`);
        // GROUPS-DISTRO-DESIGN.md §6.5: what reached D for this group while
        // it was pending here is judged now that it is joined.
        RnsClient._replayHeldGroupArrivals(groupId);
        RnsClient.sendGroupAccept(groupId).catch(e => console.warn("Group accept send failed:", e.message));
        this.render();
    },

    /** The user declines a pending invite. The members are told with the
     *  user's leave, the very message a leave of a joined group sends
     *  (James, 2026-10-02: "Make the decline message the same as the leave
     *  message"; _quitGroup), so their clients show the user as a member
     *  who left. And it is for good (James's group model, 2026-10-01:
     *  "Once the group is rejected/left, that person cannot rejoin"):
     *  GroupStore.close records it, so a later invite to the group is
     *  ignored and never offered again. Until 2026-10-02 a decline sent
     *  nothing (iOS and Android still send nothing), so only this device
     *  knew. */
    _declineGroupInvite(groupId) {
        if (!this._groupActionsReady()) return;
        // GROUPS-DISTRO-DESIGN.md §8.7: not from a device that no longer
        // holds the group's D (the decline would be signed by nobody):
        // nothing said, and drawn again, as the accept (_acceptGroupInvite).
        if (RnsClient.groupFormerDistroText(GroupStore.get(groupId))) { this.render(); return; }
        // §13: in a D-group the decline is D's, final on all the user's
        // devices; in a device-listed group it is this device's alone.
        const text = GroupStore.get(groupId)?.ownMember
            ? "Decline this invitation? This declines it on all your devices, and you cannot join this group later."
            : "Decline this group invite? You won't be able to join this group later.";
        if (!confirm(text)) return;
        this._quitGroup(groupId, "rejected");
    },

    /** The user leaves a joined group: the user's leave to its members,
     *  and for good, as a decline (_quitGroup). */
    _leaveGroup(groupId) {
        if (!this._groupActionsReady()) return;
        // §8.7, as the decline.
        if (RnsClient.groupFormerDistroText(GroupStore.get(groupId))) { this.render(); return; }
        // §13, as the decline.
        const text = GroupStore.get(groupId)?.ownMember
            ? "Leave this group? You will leave it on all your devices, its messages are deleted from all of them, and you cannot rejoin."
            : "Leave this group? You won't receive future messages, and you won't be able to rejoin it.";
        if (!confirm(text)) return;
        this._quitGroup(groupId, "left");
    },

    /** GROUPS-DISTRO-DESIGN.md §8.7: "Delete from this device", the one act
     *  a D-group whose D this device no longer holds still offers. The group
     *  and its messages go from this device only: no leave is sent and no
     *  group sync is owed, since the user stays in the group on the other
     *  devices of D and for the other members; nor is it put on this
     *  device's `left` list for D. It is recorded closed on this device
     *  (GroupStore.close, "deleted"), so a later invite or sync for its id
     *  does not bring it back here, as on every client (decided
     *  2026-10-11). Until then it was not recorded, and the next invite or
     *  accept sync for the id held the group here again. It touches this
     *  device's stores only and needs no client, so it works before the
     *  start finishes, unlike the acts _groupActionsReady greys: the web
     *  holds its distro from the page's load, so a former D is known, and
     *  its bar shown, from the first drawing (§8.7). */
    _deleteGroupFromDevice(groupId) {
        if (!confirm("This removes the group from this device only. You stay in the group on your other devices and for the other members.")) return;
        console.log(`[retichat] 👥 Group ${groupId.slice(0,8)} deleted from this device only: no leave sent, no group sync owed; recorded closed here`);
        GroupMsgStore.remove(groupId);
        GroupStore.close(groupId, "deleted");
        RnsClient._forgetHeldGroupArrivals(groupId, "the user deleted it from this device");
        if (this.state.activeHash === groupId) this.state.activeHash = null;
        document.body.classList.remove("narrow-chat-open");
        this.render();
    },

    /** A decline (`how` "rejected") or a leave ("left") of group `groupId`,
     *  one path for both: the user's leave goes to the members
     *  (RnsClient.sendGroupLeave, which reads the member list as it is
     *  called), then the group is closed here for good (GroupStore.close)
     *  and its chat goes. Neither waits for the other: the close is at
     *  once, and the leave goes on after it. The user asked for it, so a
     *  pending group's members are sent it too, though opening that
     *  group's chat asks nothing of them (RnsClient.openGroupConversation). */
    _quitGroup(groupId, how) {
        // GROUPS-DISTRO-DESIGN.md §10.6, §13: in a D-group the decline or
        // leave is owed to D's other devices as a leave sync, in this same
        // step, and they close the group too.
        RnsClient._syncGroupAction("leave", groupId);
        RnsClient.sendGroupLeave(groupId).catch(e => console.warn("Group leave send failed:", e.message));
        GroupMsgStore.remove(groupId);
        GroupStore.close(groupId, how);
        RnsClient._forgetHeldGroupArrivals(groupId, how === "left" ? "the user left it" : "the user declined it");
        if (this.state.activeHash === groupId) this.state.activeHash = null;
        document.body.classList.remove("narrow-chat-open");
        this.render();
    },

    _scrollChatBottom() {
        const ml = document.getElementById("msg-list");
        if (ml) ml.scrollTop = ml.scrollHeight;
    },

    /** The status a message of the user's shows: "stamping" while a stamp
     *  is being made for it, or waits its turn (LXMF_BEHAVIOUR.md §8.4, the
     *  recipient's; §8.3, the propagation node's, for its copy through the
     *  node; RFed.md §4.2, a channel post's), until it is delivered;
     *  otherwise its status. */
    _shownStatus(m) {
        const stamping = (m.status === "queued" && m.waitFor === "stamp")
            || ((m.status === "queued" || m.status === "sending") && RnsClient.isStamping?.(m.id));
        return stamping ? "stamping" : m.status;
    },

    /**
     * LXMF_BEHAVIOUR.md §8.5: under the stamping mark of each own message
     * in the open chat, the time and Cancel. The time is the average a stamp
     * of its cost takes on this device and, once its work has started, how
     * long it has run (as m:ss, counting up; never a countdown). They show
     * from the start when that average is over 5 seconds, otherwise once
     * the work has run 5 seconds. Drawn again on the session's events (a
     * stamp asked, its work started, its average measured, a status), never
     * on a timer of the page's: the running time counts, and the 5 seconds
     * pass, in style.css (.msg-stamp-ran, .msg-stamp.later), from the time
     * the work started.
     */
    _syncStampControls() {
        this._stampControlsQueued = false;
        const list = document.getElementById("msg-list");
        for (const row of list?.querySelectorAll(".msg-row.own[data-msg-id]") ?? []) {
            const id = row.getAttribute("data-msg-id");
            const stamping = Boolean(row.querySelector('.msg-status[data-msg-status="stamping"]'));
            let controls = row.querySelector(".msg-stamp");
            const info = stamping ? RnsClient.stampShown?.(id) : null;
            const average = Number.isFinite(info?.estimate) ? info.estimate : null;
            const ran = info?.started ? Math.max(0, (Date.now() - info.started) / 1000) : null;
            if (!info || !(average > 5 || ran !== null)) {
                controls?.remove();
                continue;
            }
            if (!controls) {
                controls = h("div", { className: "msg-stamp" },
                    h("span", { className: "msg-stamp-time" }),
                    h("button", { className: "msg-stamp-cancel", type: "button", onClick: (e) => {
                        e.stopPropagation();
                        this._cancelStamp(id, e.currentTarget);
                    } }, "Cancel"));
                row.querySelector(".msg-meta")?.before(controls);
            }
            // Shown now, or once its work has run 5 seconds: the reveal's
            // delay is set once, as a delay changed after its animation began
            // would move its end.
            const later = !(average > 5);
            if (controls.dataset.later !== String(later)) {
                controls.dataset.later = String(later);
                controls.classList.toggle("later", later);
                controls.style.animationDelay = later ? `${Math.max(0, 5 - (ran ?? 0)).toFixed(3)}s` : "";
            }
            const said = average === null ? "Its stamp is being made." : `Its stamp takes ${stampTime(average)} on this device, on average.`;
            const time = controls.querySelector(".msg-stamp-time");
            if (time.textContent !== said) time.textContent = said;
            // How long its work has run, counting from when it started.
            let counter = controls.querySelector(".msg-stamp-ran");
            if (ran === null) counter?.remove();
            else if (!counter || counter.dataset.started !== String(info.started)) {
                counter?.remove();
                counter = h("span", { className: "msg-stamp-ran", "data-started": String(info.started) });
                counter.style.animationDelay = `-${ran.toFixed(3)}s, -${ran.toFixed(3)}s`;
                time.after(counter);
            }
        }
    },

    /** _syncStampControls once, after what is being drawn now. */
    _stampControlsSoon() {
        if (this._stampControlsQueued) return;
        this._stampControlsQueued = true;
        queueMicrotask(() => this._syncStampControls());
    },

    /** §8.5 Cancel: the session stops the work, and the message, marked not
     *  sent, says that its stamp was cancelled. */
    _cancelStamp(messageId, button) {
        if (button) button.disabled = true;
        Promise.resolve(RnsClient.cancelStamp(messageId)).catch((e) => {
            if (button) button.disabled = false;
            console.warn(`[retichat] The stamp of ${messageId.slice(0, 8)} could not be cancelled: ${e.message}`);
        });
    },

    /** The hover text of a status mark that needs one, as attributes. */
    _statusTitle(status) {
        return status === "stamping" ? { title: "Making a stamp for this message" }
            : status === UNCONFIRMED ? { title: "Not confirmed: the session stopped before its delivery was confirmed" }
            : {};
    },

    /** The kind of conversation `id` is: "group", "channel" or "dm". */
    _chatKind(id) {
        if (GroupStore.isGroupChat(id)) return "group";
        if (ChannelStore.get(id)) return "channel";
        return "dm";
    },

    /** LXMF_BEHAVIOUR.md §11.1: what an unconfirmed send of the open chat
     *  says (lib/unconfirmed.js), and its Send again, the user's own action,
     *  the only one that sends it again. */
    _buildUnconfirmed(m) {
        return h("div", { className: "msg-unconfirmed" },
            h("span", { className: "msg-attach-note" }, unconfirmedText(m, this._chatKind(this.state.activeHash))),
            h("button", { className: "msg-send-again", type: "button", onClick: (e) => {
                e.stopPropagation();
                this._sendAgain(m.id, e.currentTarget);
            } }, "Send again"));
    },

    /** Send again (RnsClient.sendAgain): it says so in the composer when it cannot go now. */
    _sendAgain(messageId, button) {
        if (button) button.disabled = true;
        Promise.resolve(RnsClient.sendAgain(this.state.activeHash, messageId)).catch((e) => {
            if (button?.isConnected) button.disabled = false;
            console.warn(`[retichat] ${messageId.slice(0, 8)} could not be sent again: ${e.message}`);
            this._composerNotice?.(`Not sent again: ${e.message}`);
        });
    },

    /** Returns the icon character for a given message status. */
    _statusIcon(status) {
        switch (status) {
            case "queued":      return "⏳";  // hourglass — not sent yet: waiting for initialization or the propagation link
            case "stamping":    return "\u2003"; // a rubber stamp, drawn by style.css over this space — a stamp is being made for it
            case "sending":     return "●";   // filled dot — awaiting proof
            case "propagated":  return "✓";   // single check — stored at propagation node
            case "proved":      return "✓✓";  // double check — direct proof received
            case "sent":        return "✓";   // single check — published to RFed
            case "failed":      return "✗";   // cross — failed
            case "unconfirmed": return "?";   // question mark — gone out, its delivery never confirmed (§11.1)
            default:            return "";
        }
    },

    toggleTheme() {
        this.state.theme = this.state.theme === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", this.state.theme);
        localStorage.setItem("retichat_theme", this.state.theme);
        // Update theme-color meta tag
        const mc = document.querySelector('meta[name="theme-color"]');
        if (mc) mc.content = this.state.theme === "dark" ? "#0F0F1A" : "#F2F3F7";
    },

    // ===== ONBOARDING =====

    _renderOnboarding() {
        this.root.appendChild(
            h("div", { className: "onboarding" },
                h("h1", {}, "🜃 Retichat Web"),
                h("p", { className: "subtitle" }, "Private chat over the Reticulum Network Stack"),
                h("div", { className: "settings-field", style: { marginBottom: "20px" } },
                    h("label", {}, "Create a new identity"),
                    h("button", { className: "btn btn-primary btn-block",
                        onClick: async () => { await IdMgr.create(); this._showIdCreated(); } },
                        "✨ Create New Identity"),
                ),
                h("div", { className: "form-divider" }, "or"),
                h("div", { className: "settings-field" },
                    h("label", { htmlFor: "import-hex" }, "Import existing identity (hex private key)"),
                    h("textarea", {
                        id: "import-hex",
                        placeholder: "Paste 128-char hex private key…",
                        rows: 3,
                        style: { marginTop: "4px" },
                    }),
                    h("button", { className: "btn btn-secondary btn-block", style: { marginTop: "8px" },
                        onClick: () => this._importId() }, "📥 Import Identity"),
                ),
            )
        );
    },

    async _importId() {
        const hex = this.root.querySelector("#import-hex")?.value?.trim();
        if (!hex || hex.length !== 128) { alert("Enter a valid 128-character hex private key."); return; }
        try { await IdMgr.importHex(hex); this._showIdCreated(); } catch(e) { alert("Failed: " + e.message); }
    },

    _showIdCreated() {
        clear(this.root);
        this.root.appendChild(
            h("div", { className: "onboarding" },
                h("h1", {}, "✅ Identity Ready"),
                h("p", { className: "subtitle" }, "Save your private key somewhere safe!"),
                h("div", { className: "settings-field" },
                    h("label", {}, "Your identity hash (for backup only)"),
                    h("div", { className: "mono-value" }, IdMgr.hash ?? "???"),
                ),
                h("div", { className: "settings-field" },
                    h("label", {}, "Private key (save this!)"),
                    h("textarea", {
                        readonly: true,
                        rows: 3,
                        style: { background: "var(--warning-bg)", color: "var(--warning)" },
                    }, IdMgr.privKey ?? ""),
                ),
                h("button", { className: "btn btn-primary btn-block",
                    onClick: () => this._enterApp() }, "🚀 Enter Retichat"),
            )
        );
    },

    async _enterApp() {
        if (SESSION_HERE) sessionStartsWork();
        this.state.view = "main";
        this.render();
        this._wire();
        if (SESSION_HERE) await ActiveTab.start(() => RnsClient.connect());
        else RnsClient.connect().catch((e) => console.error("RNS connect failed", e));
    },

    // ===== MODALS =====

    /** Shell shared by Settings and Identity: overlay + sticky header + body.
     *  `onClose` runs on backdrop click and on the ✕ button. */
    _modalShell(title, onClose) {
        const overlay = h("div", { className: "modal-overlay",
            onClick: (e) => { if (e.target === overlay) onClose(); },
        });
        const sheet = h("div", { className: "modal-sheet" });
        sheet.appendChild(
            h("div", { className: "modal-header" },
                h("h2", {}, title),
                h("button", { className: "icon-btn", onClick: onClose }, "✕"),
            ),
        );
        const body = h("div", { className: "modal-body" });
        sheet.appendChild(body);
        overlay.appendChild(sheet);
        return { overlay, sheet, body };
    },

    /** Settings modal — configuration only. Everything to do with keys and
     *  addresses lives on the Identity screen, one row down. */
    _renderSettingsModal() {
        const cfg = RnsClient.cfg;
        const connType = RnsClient.connType;
        const connLabel = connType === "exchange" ? "HTTP Exchange"
            : connType === "direct" ? "Direct Sockets"
            : connType === "websocket" ? "WebSocket" : "None";

        const close = () => { this.state.showSettings = false; this.render(); };
        const { overlay, sheet, body } = this._modalShell("Settings", close);

        // ---- Identity (link into the consolidated screen) ----
        body.appendChild(
            h("button", { className: "nav-row",
                onClick: () => {
                    this.state.showSettings = false;
                    this.state.showIdentity = true;
                    this.render();
                } },
                h("span", {},
                    "Identity",
                    h("span", { className: "nav-sub" },
                        DistroManager.has ? "Device + distro addresses and keys" : "Device address and keys · no distro yet"),
                ),
                h("span", { className: "nav-chevron" }, "›"),
            ),
        );

        // ---- Names (DISPLAY_NAMES.md §6) ----
        // Three independent names, all empty by default. Each is cleaned and
        // takes effect as soon as the field is left (change event): no
        // reconnect, and the field then shows exactly what goes out.
        const nameField = (id, label, value, hint, save) => h("div", { className: "settings-field" },
            h("label", { htmlFor: id }, label),
            h("input", { id, type: "text", value: value ?? "", maxlength: "256",
                onChange: (e) => { e.target.value = save(e.target.value) ?? ""; } }),
            h("div", { className: "field-hint" }, hint),
        );
        body.appendChild(
            h("div", { className: "settings-section compact" },
                h("h3", {}, "Names"),
                nameField("cfg-announce-name", "Announce Display Name", OwnNames.announce,
                    "Public. Sent in your announces to the whole network, including other Reticulum apps. Leave empty to stay anonymous.",
                    (v) => OwnNames.setAnnounce(v)),
                nameField("cfg-message-name", "Message Display Name", OwnNames.message,
                    "Sent inside your messages, only to the people you message.",
                    (v) => OwnNames.setMessage(v)),
                nameField("cfg-channel-name", "Channel Display Name", OwnNames.channel,
                    "Shown on your channel posts. Anyone who can read a channel can see it. Leave empty to post without a name.",
                    (v) => OwnNames.setChannel(v)),
            ),
        );

        // ---- Privacy (iOS SettingsView privacySection, Android
        // SettingsScreen "Privacy" card: the same words) ----
        // Applied at once, like the theme: the router asks the filter at
        // every delivery.
        body.appendChild(
            h("div", { className: "settings-section compact" },
                h("h3", {}, "Privacy"),
                h("div", { className: "settings-row" },
                    h("span", { className: "row-label" }, "Privacy filter"),
                    h("label", { className: "toggle" },
                        h("input", {
                            id: "cfg-privacy-filter",
                            type: "checkbox",
                            checked: PrivacyFilter.on,
                            onChange: (e) => { PrivacyFilter.set(e.target.checked); },
                        }),
                        h("span", { className: "slider" }),
                    ),
                ),
                h("div", { className: "field-hint" },
                    "Only accept messages from contacts you have explicitly added"),
            ),
        );

        // ---- Message stamps (the max stamp setting, James, 2026-11-29) ----
        // Up to it a stamp is made without asking; above it Send asks first.
        // The estimate is this device's: its speed, measured once.
        const estimate = h("div", { className: "field-hint", id: "cfg-max-stamp-estimate" }, "Measuring this device…");
        let measured = false; // measured afresh as Settings opens, then kept
        const showEstimate = (cost) => {
            RnsClient.stampEstimate(cost, { fresh: !measured }).then((seconds) => {
                estimate.textContent = `A stamp of cost ${cost} takes ${stampTime(seconds)} on this device, on average. Each step up doubles it.`;
            }, () => { estimate.textContent = "The time a stamp takes here could not be measured."; });
        };
        body.appendChild(
            h("div", { className: "settings-section compact" },
                h("h3", {}, "Message stamps"),
                h("div", { className: "settings-field" },
                    h("label", { htmlFor: "cfg-max-stamp" }, "Max stamp"),
                    h("input", { id: "cfg-max-stamp", type: "number", min: "1", max: "254", step: "1",
                        value: String(RnsClient.maxStampCost()),
                        onInput: (e) => {
                            const cost = Number(e.target.value);
                            if (Number.isInteger(cost) && cost >= 1 && cost <= 254) showEstimate(cost);
                        },
                        onChange: (e) => {
                            e.target.value = String(RnsClient.setMaxStampCost(e.target.value));
                            showEstimate(Number(e.target.value));
                        } }),
                    estimate,
                    h("div", { className: "field-hint" },
                        "Some contacts ask for a stamp: work your device does before each message to them. Up to this cost it is made without asking; above it, Send asks you first."),
                ),
            ),
        );
        showEstimate(RnsClient.maxStampCost());
        measured = true;

        // ---- Appearance ----
        body.appendChild(
            h("div", { className: "settings-section compact" },
                h("h3", {}, "Appearance"),
                h("div", { className: "settings-row" },
                    h("span", { className: "row-label" },
                        this.state.theme === "dark" ? "🌙 Dark mode" : "☀️ Light mode"),
                    h("label", { className: "toggle" },
                        h("input", {
                            type: "checkbox",
                            checked: this.state.theme === "dark",
                            onChange: () => this.toggleTheme(),
                        }),
                        h("span", { className: "slider" }),
                    ),
                ),
            ),
        );

        // ---- Connection ----
        body.appendChild(
            h("div", { className: "settings-section compact" },
                h("div", { className: "section-head" },
                    h("h3", {}, "Connection"),
                    h("span", { className: "section-note" }, connLabel),
                ),
                h("div", { className: "settings-field" },
                    h("label", { htmlFor: "cfg-exchange" }, "HTTP exchange URL"),
                    h("input", { id: "cfg-exchange", type: "text", value: cfg.exchangeUrl || "",
                        placeholder: "https://your-host.com/reticulum",
                        onInput: () => { const el = document.getElementById("cfg-exchange-refusal"); if (el) el.textContent = ""; } }),
                    h("div", { className: "field-hint" },
                        "HTTP POST polling — no WebSocket or open ports needed."),
                    // Why Save refused the URL (PagePolicy), until it is edited;
                    // when Settings opens, why the saved one is blocked
                    // (RnsClient.exchangeBlocked, found as the page loaded).
                    h("div", { className: "field-error", id: "cfg-exchange-refusal", role: "alert" }, RnsClient.exchangeBlocked),
                ),
            ),
        );

        // ---- RFed / Propagation ----
        const derivedProp = (() => {
            try {
                return Rfed.propagationAddress(cfg.rfedNodeHash || DEFAULT_CONFIG.rfedNodeHash);
            } catch(e) { return ""; }
        })();
        // The backup (RFed.md §7; app-links APPS-NEW-PROTOCOL-PLAN.md §7):
        // under the RFed node, the switch (on by default), "Automatic backup
        // node" (on by default: the node the RFed node names, shown once
        // named), the user's backup node with it off, and while the backup
        // is in use, a line that says so.
        const backup = RnsClient.backupState();
        const clearBackupRefusal = () => { const el = document.getElementById("cfg-backup-refusal"); if (el) el.textContent = ""; };
        const showBackupField = (shown) => {
            document.getElementById("cfg-backup-node-field")?.toggleAttribute("hidden", !shown);
            document.getElementById("cfg-backup-named")?.toggleAttribute("hidden", shown);
        };
        body.appendChild(
            h("div", { className: "settings-section compact" },
                h("h3", {}, "RFed & Propagation"),
                h("div", { className: "settings-field" },
                    h("label", { htmlFor: "cfg-rfed" }, "RFed node identity hash"),
                    h("input", { id: "cfg-rfed", type: "text",
                        value: cfg.rfedNodeHash || "",
                        placeholder: DEFAULT_CONFIG.rfedNodeHash }),
                    h("div", { className: "field-hint" },
                        "Root identity for propagation, notify and channel addresses."),
                ),
                h("div", { className: "settings-row" },
                    h("span", { className: "row-label" }, "Backup node"),
                    h("label", { className: "toggle" },
                        h("input", { id: "cfg-backup-on", type: "checkbox", checked: backup.on }),
                        h("span", { className: "slider" }),
                    ),
                ),
                h("div", { className: "field-hint" },
                    "A second RFed node keeps your channels and Distro too, and serves you while your RFed node cannot be reached."),
                h("div", { className: "settings-row" },
                    h("span", { className: "row-label" }, "Automatic backup node"),
                    h("label", { className: "toggle" },
                        h("input", { id: "cfg-backup-auto", type: "checkbox", checked: backup.automatic,
                            onChange: (e) => { showBackupField(!e.target.checked); clearBackupRefusal(); } }),
                        h("span", { className: "slider" }),
                    ),
                ),
                h("div", { className: "field-hint", id: "cfg-backup-named", hidden: !backup.automatic },
                    backup.auto ? `Your RFed node named ${backup.auto.slice(0,16)}… as your backup node.`
                        : "Your RFed node names one for you: it is asked when Retichat next connects to it."),
                h("div", { className: "settings-field", id: "cfg-backup-node-field", hidden: backup.automatic },
                    h("label", { htmlFor: "cfg-backup-node" }, "Backup RFed node"),
                    h("input", { id: "cfg-backup-node", type: "text",
                        value: backup.chosen || "",
                        placeholder: "Node identity hash",
                        onInput: clearBackupRefusal }),
                    h("div", { className: "field-hint" }, "Empty: no backup node."),
                    // Why Save refused the field (lib/rfed_backup.js
                    // backupFieldRefusal), until it is edited.
                    h("div", { className: "field-error", id: "cfg-backup-refusal", role: "alert" }),
                ),
                backup.using
                    ? h("div", { className: "field-hint", id: "cfg-backup-in-use" },
                        `Your RFed node cannot be reached right now, so Retichat is using your backup node ${backup.using.slice(0,16)}… It goes back to your RFed node once it answers again.`)
                    : null,
                h("div", { className: "settings-field" },
                    h("label", { htmlFor: "cfg-prop-override" }, "LXMF propagation override"),
                    h("input", { id: "cfg-prop-override", type: "text",
                        value: cfg.lxmfPropagationOverride || "",
                        placeholder: derivedProp.slice(0,16) + "… (derived)" }),
                    h("div", { className: "field-hint" },
                        "Leave empty to derive from the RFed node."),
                ),
            ),
        );

        // ---- Actions ----
        body.appendChild(
            h("div", { className: "btn-row" },
                h("button", { className: "btn btn-primary",
                    onClick: () => this._saveSettings() }, "Save & Reconnect"),
                h("button", { className: "btn btn-danger",
                    onClick: () => this._resetAll() }, "Reset All"),
            ),
        );

        this.root.appendChild(overlay);

        // Focus the field Settings was opened for (the exchange, from the
        // line under the status dot: _applyStatusDot), else the first input.
        // Focusing it here, on the modal's own timer, is what holds: one
        // focused by the opener was taken back by this timer.
        const focusId = this.state.settingsFocus;
        this.state.settingsFocus = null;
        setTimeout(() => (focusId ? sheet.querySelector(`#${focusId}`) : sheet.querySelector("input"))?.focus(), 150);
    },

    // ===== IDENTITY SCREEN =====
    //
    // One screen for every address, key and share link. Device Identity (this
    // browser's own LXMF identity) and Distro Identity (the identity shared
    // with your other devices) are deliberately separate groups — they are
    // different keys with different sharing rules, and mixing them is how the
    // distro contact link ended up advertising the wrong address.

    /** Consolidated Device + Distro identity screen. */
    _renderIdentityModal() {
        const close = () => {
            this.state.showIdentity = false;
            this.state.revealDeviceKey = false;
            this.state.revealDistroKey = false;
            this.render();
        };
        const { overlay, body } = this._modalShell("Identity", close);
        // Distro first: it is the address this client sends as and the one
        // people are given, so it is what the user comes here to read. The
        // device identity is underlying detail.
        body.appendChild(this._buildDistroIdentitySection());
        body.appendChild(this._buildDeviceIdentitySection());
        this.root.appendChild(overlay);
    },

    /** This browser's own identity: what senders address, and the backup key. */
    _buildDeviceIdentitySection() {
        const deliveryHash = RnsClient.ownHash || ownLxmfDestinationHash();
        const pubKey = IdMgr.pubKey;
        const contactUri = (deliveryHash && pubKey?.length === 128)
            ? `lxma://${deliveryHash}:${pubKey}`
            : null;

        const section = h("div", { className: "settings-section compact" },
            h("div", { className: "section-head" },
                h("h3", {}, "Device Identity"),
                h("span", { className: "section-note" }, "This browser"),
            ),
            kvRow("Address", deliveryHash, { empty: "unavailable" }),
            kvRow("Identity", IdMgr.hash),
            kvRow("Public key", pubKey),
            kvRow("Contact", contactUri, { empty: "needs public key" }),
            h("div", { className: "field-hint" },
                "The contact link carries this device's delivery address and public key — safe to share."),
        );

        section.appendChild(
            h("div", { className: "btn-row" },
                h("button", { className: "btn btn-secondary btn-sm",
                    onClick: () => {
                        this.state.revealDeviceKey = !this.state.revealDeviceKey;
                        this.render();
                    } },
                    this.state.revealDeviceKey ? "🙈 Hide private key" : "🔑 Back up private key"),
            ),
        );

        if (this.state.revealDeviceKey) {
            const priv = IdMgr.privKey ?? "";
            section.appendChild(h("div", { className: "secret-warning" },
                "⚠️ Anyone holding this key is this device. Store it somewhere safe; never share it."));
            // The key is the identity only: the delivery ratchets (OwnRatchets)
            // stay in this browser, and what senders sealed to them before a
            // restore elsewhere does not open there (James, 2026-10-17).
            section.appendChild(h("div", { className: "secret-warning" },
                "A restored key opens new messages. Messages sent to you before you restore it may not open."));
            section.appendChild(h("div", { className: "secret-value" }, priv || "unavailable"));
            if (priv) {
                section.appendChild(
                    h("div", { className: "btn-row" },
                        h("button", { className: "btn btn-secondary btn-sm",
                            onClick: () => { navigator.clipboard.writeText(priv).catch(() => {}); } },
                            "⧉ Copy private key"),
                    ),
                );
            }
        }

        return section;
    },

    /** The shared multi-device identity. Separate group, separate key, and a
     *  contact link built from the *delivery* address rather than the identity
     *  hash — the identity hash routes nowhere. */
    _buildDistroIdentitySection() {
        const section = h("div", { className: "settings-section compact" });
        section.appendChild(
            h("div", { className: "section-head" },
                h("h3", {}, "Distro Identity"),
                h("span", { className: "section-note" },
                    DistroManager.has ? "Shared across your devices" : "Not configured"),
            ),
        );

        if (!DistroManager.has) {
            section.appendChild(h("div", { className: "field-hint" },
                "One LXMF address shared by all your devices. Anything sent to it is fanned out by RFed to every registered device."));
            section.appendChild(
                h("div", { className: "btn-row" },
                    h("button", { className: "btn btn-primary btn-sm",
                        onClick: () => this._generateDistro() }, "✨ Generate"),
                    h("button", { className: "btn btn-secondary btn-sm",
                        onClick: () => this._showDistroImport() }, "📥 Import"),
                ),
            );
            // Receiving it from another device ("Add another device" there,
            // RFed SPEC §17.9). The transfer comes from that device's own
            // address, and the privacy filter drops it unseen unless that
            // device is a contact here (PrivacyFilter: strict, James
            // 2026-09-30), so say so where the user waits for it, and show
            // the address the other device sends to. Say which of its
            // addresses: a device that can send one holds a distro, and on
            // the phones the Distro address section, with its own Contact
            // link and "Give senders the contact link", comes first and
            // holds the "Add another device" button (Android
            // IdentityScreen.kt, iOS IdentityView.swift). A contact made
            // from that link allowlists the distro, which the transfer does
            // not come from (signed as the device: Android
            // RfedDistroClient.sendIdentityTo, iOS sendIdentity, this
            // page's _sendDistroViaLxmf). Only while the filter is on: off
            // (the web's default since 2026-10-01, James), nothing drops the
            // transfer, and only the step on the other device is said.
            section.appendChild(PrivacyFilter.on
                ? h("div", { className: "field-hint", id: "distro-receive-hint" },
                    "To receive it from another of your devices, first add that device as a contact here, " +
                    "by its own address: the Contact link under “This device” on its Identity screen " +
                    "(“Device Identity” on a web page), not its Distro address. The transfer comes from the device's own address, " +
                    "so a contact made from its Distro address does not let it through. " +
                    "Or turn the Privacy filter off in Settings. Otherwise the transfer is dropped and nothing appears. " +
                    "Then, on that device, choose “Add another device” and send to this device's address:")
                : h("div", { className: "field-hint", id: "distro-receive-steps" },
                    "To receive it from another of your devices, choose “Add another device” on that device " +
                    "and send to this device's address:"));
            section.appendChild(kvRow("This device", RnsClient.ownHash || ownLxmfDestinationHash(), { empty: "unavailable" }));
            return section;
        }

        section.appendChild(kvRow("Address", DistroManager.lxmfDeliveryHash));
        section.appendChild(kvRow("Identity", DistroManager.hash));
        section.appendChild(kvRow("Public key", DistroManager.pubKey));
        section.appendChild(kvRow("Contact", DistroManager.exportLxmaUri()));
        section.appendChild(h("div", { className: "field-hint" },
            "Give senders the contact link. Address is where distro mail is delivered; identity is the key's own hash and is not routable."));

        section.appendChild(
            h("div", { className: "btn-row" },
                h("button", { className: "btn btn-secondary btn-sm",
                    onClick: () => {
                        this.state.revealDistroKey = !this.state.revealDistroKey;
                        this.render();
                    } },
                    this.state.revealDistroKey ? "✕ Cancel" : "📤 Add another device"),
                h("button", { className: "btn btn-danger btn-sm",
                    onClick: () => this._forgetDistro() }, "🗑 Forget"),
            ),
        );

        // Adding a device is a transfer, never a copy-paste. The key is sent
        // encrypted to the other device's LXMF delivery address and never
        // rendered — a private key on screen is one screenshot, one shoulder
        // or one clipboard manager away from being someone else's.
        if (this.state.revealDistroKey) {
            section.appendChild(
                h("div", { className: "settings-field", style: { marginTop: "12px" } },
                    h("label", { htmlFor: "distro-lxmf-dest" }, "Send to this device's LXMF address"),
                    h("input", { id: "distro-lxmf-dest", type: "text",
                        placeholder: "32-char hex delivery address" }),
                    h("div", { className: "field-hint" },
                        "Sent encrypted to that address; the device is prompted to accept. It must already be a contact with a known public key."),
                ),
            );
            section.appendChild(
                h("div", { className: "btn-row" },
                    h("button", { className: "btn btn-primary btn-sm",
                        onClick: () => this._sendDistroViaLxmf() }, "📨 Send identity"),
                ),
            );
        }

        return section;
    },

    async _saveSettings() {
        const exchangeUrl = document.getElementById("cfg-exchange")?.value?.trim();
        // A new exchange URL that this page's Content-Security-Policy does
        // not let it connect to is refused, and nothing is saved: the page
        // would otherwise sit offline with nothing to say why (PagePolicy).
        // The reason shows under the field until it is edited.
        if (exchangeUrl && exchangeUrl !== RnsClient._cfg?.exchangeUrl) {
            const refusal = await PagePolicy.exchangeRefusal(exchangeUrl);
            if (refusal) {
                console.warn(`[settings] exchange URL ${exchangeUrl} refused: ${refusal}`);
                const el = document.getElementById("cfg-exchange-refusal");
                if (el) el.textContent = refusal;
                return;
            }
        }
        // The names apply on their own, when each field changes (§6); a
        // pending edit still in a focused field is applied here too.
        const names = [["cfg-announce-name", "setAnnounce"], ["cfg-message-name", "setMessage"], ["cfg-channel-name", "setChannel"]];
        for (const [id, setter] of names) {
            const el = document.getElementById(id);
            if (el) OwnNames[setter](el.value);
        }
        const rfedHash = document.getElementById("cfg-rfed")?.value?.trim();
        const propOverride = document.getElementById("cfg-prop-override")?.value?.trim();
        // The backup (app-links APPS-NEW-PROTOCOL-PLAN.md §7): its switch,
        // "Automatic backup node", and with it off the user's node, empty for
        // none. A node that is no node's identity hash, or is the RFed node
        // itself, is refused, and nothing is saved; the reason shows under
        // the field until it is edited.
        const backupOn = document.getElementById("cfg-backup-on")?.checked;
        const backupAutomatic = document.getElementById("cfg-backup-auto")?.checked !== false;
        const backupText = document.getElementById("cfg-backup-node")?.value?.trim();
        const backupSaved = backupOn !== undefined && backupText !== undefined;
        const home = backupSaved ? ((rfedHash !== undefined ? rfedHash : RnsClient._cfg?.rfedNodeHash) || DEFAULT_CONFIG.rfedNodeHash).toLowerCase() : null;
        const backupRefusal = backupSaved && !backupAutomatic ? backupFieldRefusal(backupText, home) : null;
        if (backupRefusal) {
            console.warn(`[settings] backup RFed node ${backupText} refused: ${backupRefusal}`);
            const el = document.getElementById("cfg-backup-refusal");
            if (el) el.textContent = backupRefusal;
            return;
        }
        // RFed.md §3.6: the node this device gives up is told to forget it,
        // on this connection, before the change; the next connection's hello
        // registers it at the new one (the plan's §3.6, iOS RfedNotifyRegistrar
        // deregisterFrom). Its answer, or its failure, is the event the
        // change waits for; the Settings sheet closes at once.
        const givenUp = rfedHash !== undefined && rfedHash !== (RnsClient._cfg?.rfedNodeHash ?? "") ? RnsClient._forgetAtNode("the user chose another RFed node") : Promise.resolve(false);
        // So is a backup node the change gives up (backup switched off, the
        // automatic choice switched, another one chosen, or another RFed
        // node), and the change is kept (RnsClient._backupSettingsChanged).
        const backupGivenUp = backupSaved
            ? RnsClient._backupSettingsChanged({ home, on: backupOn, automatic: backupAutomatic, chosen: nodeHash(backupText) })
            : Promise.resolve();
        this.state.showSettings = false;
        this.render();
        await givenUp;
        await backupGivenUp;
        if (exchangeUrl !== undefined) { RnsClient._cfg.exchangeUrl = exchangeUrl; sSet("exchangeUrl", exchangeUrl); }
        // rfedNodePubKey is deliberately not editable: it is learned from the
        // node's own announce (_catchRfedNodeAnnounce), and a hand-entered value
        // that disagrees with the announce silently breaks channel subscribe.
        if (rfedHash !== undefined) { RnsClient._cfg.rfedNodeHash = rfedHash; sSet("rfedNodeHash", rfedHash); }
        if (propOverride !== undefined) { RnsClient._cfg.lxmfPropagationOverride = propOverride; sSet("lxmfPropagationOverride", propOverride); }
        try { await RnsClient.reconnect("reconnect() for the saved settings"); } catch(e) { console.error(e); }
        this.render();
    },

    _resetAll() {
        if (confirm("Delete your identity and ALL messages? This cannot be undone.")) {
            // The attachment bytes (IndexedDB) go with the messages. All of
            // the client's storage goes: the session's, and the page's own
            // localStorage, or the next start would move the profile back from
            // it (LXMF_BEHAVIOUR.md §11.1). A session in the shared worker is
            // stopped too, its storage cleared there, and every tab reloads.
            const done = async () => {
                try { globalThis.localStorage?.clear(); } catch (e) {}
                if (!SESSION_HERE) {
                    await Session.view.call("Session.reset").catch((e) => console.warn(`[session] reset: ${e.message}`));
                } else {
                    IdMgr.forget();
                    localStorage.clear();
                    await localStorage.flushed?.();
                }
                location.reload();
            };
            // RFed.md §3.6, §7.3: each of its nodes, home and the backup, is
            // told to forget this device before its identity goes (the
            // plan's §3.6, §7). Their answers, or failures, are the event the
            // deletion waits for.
            RnsClient._forgetEverywhere("the identity is removed").finally(() => {
                Attachments.clear().then(done, (e) => {
                    console.error("[attachments] could not delete the stored attachments:", e?.message || e);
                    done();
                });
            });
        }
    },

    // ===== DISTRO IDENTITY MANAGEMENT =====

    async _generateDistro() {
        if (!confirm("Generate a new distro identity? This will create a new shared identity for receiving messages on multiple devices.")) return;
        try {
            const hash = await DistroManager.generate();
            console.log(`[distro] Generated new identity: ${hash}`);
            RnsClient._registerDistro();
            this.render();
        } catch(e) {
            alert("Failed to generate distro identity: " + e.message);
        }
    },

    _forgetDistro() {
        if (!confirm("Forget the current distro identity? You will no longer receive distro messages on this device. Other devices with the same identity are unaffected.")) return;
        RnsClient._unregisterDistro();
        DistroManager.forget();
        console.log("[distro] Identity forgotten");
        this.render();
    },

    async _showDistroImport() {
        const uri = prompt("Paste a rfed-distro-private-key:// URI or a 128-char hex private key:");
        if (!uri) return;
        try {
            // The prompt has always offered a bare hex key, but this only ever
            // called importUri(), which requires a scheme prefix and rejected it.
            const raw = uri.trim();
            const hash = /^[0-9a-fA-F]{128}$/.test(raw)
                ? await DistroManager.importHex(raw.toLowerCase())
                : await DistroManager.importUri(raw);
            console.log(`[distro] Imported identity: ${hash}`);
            RnsClient._registerDistro();
            this.render();
        } catch(e) {
            alert("Failed to import: " + e.message);
        }
    },

    async _sendDistroViaLxmf() {
        const destHash = document.getElementById("distro-lxmf-dest")?.value?.trim();
        if (!destHash || destHash.length !== 32) {
            alert("Enter a valid 32-char destination hash");
            return;
        }
        const contact = ContactStore.get(destHash);
        if (!contact || !contact.publicKey) {
            alert("Contact not found or public key not yet received. Add the contact first and wait for their announce.");
            return;
        }
        if (!DistroManager.has) {
            alert("No distro identity to send");
            return;
        }

        // Built and sent by the session (RnsClient.sendDistroIdentity).
        try {
            await RnsClient.sendDistroIdentity(destHash);
            alert("Distro identity sent! The recipient will be prompted to import it.");
        } catch(e) {
            alert("Failed to send: " + e.message);
            console.error("[distro] Send failed:", e);
        }
    },

    /** Add Contact modal */
    _renderAddContactModal() {
        let inputValue = "";

        const doAdd = () => {
            const raw = inputValue.trim();
            if (!raw) { alert("Enter a destination hash."); return; }
            let publicKey = null;
            let hash = raw.toLowerCase();

            // Parse lxma:// URI (contains public key). This carries a key
            // only — it is NOT a distro indicator; only the announce's
            // SF_RFED_DISTRO flag is (RFed SPEC §17.10).
            if (hash.startsWith("lxma://")) {
                hash = hash.slice(7); // Remove "lxma://"
                const colonIdx = hash.indexOf(":");
                if (colonIdx > -1) {
                    publicKey = hash.slice(colonIdx + 1);
                    hash = hash.substring(0, colonIdx);
                }
            }
            // Parse lxmf:// URI (no public key)
            else if (hash.startsWith("lxmf://")) {
                hash = hash.slice(7); // Remove "lxmf://"
                const colonIdx = hash.indexOf(":");
                if (colonIdx > -1) hash = hash.substring(0, colonIdx);
            }

            hash = hash.replace(/[^0-9a-f]/g, "");
            if (hash.length !== 32) {
                alert("Destination hash must be exactly 32 hex characters.\n\nGot: " + (hash || "(empty)") + " (" + hash.length + " chars)");
                return;
            }
            try {
                // The user added it: listed and allowlisted (iOS
                // createDirectChat, Android addContact).
                this._addContact(hash, publicKey);
                this._requestPathForContact(hash);
                this.state.showAddContact = false;
                this.render();
            } catch(e) { alert(e.message); }
        };

        const overlay = h("div", { className: "modal-overlay",
            onClick: (e) => { if (e.target === overlay) { this.state.showAddContact = false; this.render(); } },
        });

        const sheet = h("div", { className: "modal-sheet" });
        sheet.appendChild(
            h("div", { className: "modal-header" },
                h("h2", {}, "Add Contact"),
                h("button", { className: "icon-btn",
                    onClick: () => { this.state.showAddContact = false; this.render(); } }, "✕"),
            ),
        );

        const body = h("div", { className: "modal-body" });
        body.appendChild(
            h("div", { className: "settings-field" },
                h("label", { htmlFor: "add-hash" }, "Destination hash (32 hex characters)"),
                h("input", {
                    id: "add-hash", type: "text",
                    placeholder: "e.g. a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
                    onInput: (e) => { inputValue = e.target.value; },
                    onKeydown: (e) => { if (e.key === "Enter") doAdd(); },
                }),
                h("div", { className: "field-hint" },
                    "You can also paste an lxmf:// or lxma:// link from another Retichat user."),
            ),
        );
        // Its own appendChild: one call took both until 2026-10-02, and the
        // DOM's appendChild takes one node, so the buttons were never shown.
        body.appendChild(
            h("div", { className: "btn-row", style: { marginTop: "16px" } },
                h("button", { className: "btn btn-primary", onClick: doAdd }, "Add Contact"),
                h("button", { className: "btn btn-secondary",
                    onClick: () => { this.state.showAddContact = false; this.render(); } }, "Cancel"),
            ),
        );

        sheet.appendChild(body);
        overlay.appendChild(sheet);
        this.root.appendChild(overlay);

        setTimeout(() => document.getElementById("add-hash")?.focus(), 150);
    },

    /** Contact Info modal — edit name, delete chat */
    _renderContactInfoModal() {
        const c = ContactStore.get(this.state.contactInfoHash);
        if (!c) { this.state.showContactInfo = false; this.render(); return; }
        const name = ContactStore.name(c.destHash);
        const provided = ContactStore.providedName(c.destHash);
        const hue = avatarHue(name);

        const overlay = h("div", { className: "modal-overlay",
            onClick: (e) => { if (e.target === overlay) { this.state.showContactInfo = false; this.render(); } },
        });

        const sheet = h("div", { className: "modal-sheet" });
        sheet.appendChild(
            h("div", { className: "modal-header" },
                h("h2", {}, "Contact Info"),
                h("button", { className: "icon-btn",
                    onClick: () => { this.state.showContactInfo = false; this.render(); } }, "✕"),
            ),
        );

        const body = h("div", { className: "modal-body" });

        // Avatar + name header
        body.appendChild(
            h("div", { style: { display: "flex", alignItems: "center", gap: "14px", marginBottom: "20px" } },
                h("div", {
                    className: "contact-avatar",
                    style: { width: "52px", height: "52px", fontSize: "22px",
                        color: `hsl(${hue}, 50%, 65%)`,
                        background: `hsla(${hue}, 50%, 40%, 0.15)`,
                        borderColor: `hsla(${hue}, 50%, 65%, 0.2)` },
                }, name.charAt(0).toUpperCase()),
                h("div", { style: { flex: 1 } },
                    h("div", { style: { fontWeight: 700, fontSize: "17px" } }, name),
                    h("div", { style: { fontSize: "11px", color: "var(--text-muted)", fontFamily: "var(--font-mono)", marginTop: "2px" } },
                        c.destHash),
                ),
            ),
        );

        // Your own name for this contact (DISPLAY_NAMES.md §5.1). The field
        // holds only that name, never the one the contact provides — which is
        // the placeholder — so Save on an untouched field changes nothing, and
        // an emptied field clears the local name.
        body.appendChild(
            h("div", { className: "settings-section" },
                h("h3", {}, "Your name for this contact"),
                h("div", { className: "settings-field" },
                    h("input", {
                        id: "ci-display-name",
                        type: "text",
                        maxlength: "256",
                        value: c.localName ?? "",
                        placeholder: provided,
                        // Return saves, as the Save button does (iOS
                        // e138bbb). Not while an IME is composing: there
                        // Return picks the candidate.
                        onKeydown: (e) => {
                            if (e.key !== "Enter" || e.isComposing) return;
                            e.preventDefault();
                            this._saveContactInfo();
                        },
                    }),
                    h("div", { className: "field-hint" },
                        "Stored only on this device. Leave empty to show the name they provide."),
                ),
            ),
        );

        // No public key panel: the key is not something to read or act on, and
        // the state that does matter — still waiting for it — is already on the
        // chat header and the disabled composer.

        // A conversation with someone who is not a contact (a DM, a distro
        // message, the user's own distro sent copy): the user makes them one
        // here, explicitly, as Add Contact does (_addContact); nothing else
        // does (James, 2026-10-02). The line takes the button's place, so a
        // name typed above stays in its field. Each line sits in a
        // .settings-field, which is what styles a .field-hint (style.css).
        if (c.hidden) {
            const line = (text) => h("div", { className: "settings-field" }, h("div", { className: "field-hint" }, text));
            const addRow = h("div", { className: "settings-section", id: "ci-add-contact" },
                line("Not in your contacts."),
                h("button", { className: "btn btn-secondary btn-block",
                    onClick: () => {
                        this._addContact(c.destHash);
                        this._requestPathForContact(c.destHash);
                        addRow.replaceWith(h("div", { className: "settings-section", id: "ci-add-contact" }, line("Added to your contacts.")));
                    } }, "Add contact"),
            );
            body.appendChild(addRow);
        }

        // Actions
        body.appendChild(
            h("div", { className: "btn-row", style: { marginBottom: "8px" } },
                h("button", { className: "btn btn-primary",
                    onClick: () => this._saveContactInfo() }, "Save"),
            ),
        );

        // Delete button
        body.appendChild(
            h("div", { style: { marginTop: "8px" } },
                h("button", {
                    className: "btn btn-danger btn-block",
                    onClick: () => this._deleteContact(c),
                }, "🗑 Delete Conversation"),
            ),
        );

        sheet.appendChild(body);
        overlay.appendChild(sheet);
        this.root.appendChild(overlay);

        setTimeout(() => sheet.querySelector("input")?.focus(), 150);
    },

    _saveContactInfo() {
        const hash = this.state.contactInfoHash;
        if (!hash) return;
        const field = document.getElementById("ci-display-name");
        if (field) ContactStore.setLocalName(hash, field.value);
        this.state.showContactInfo = false;
        this.render();
    },

    _deleteContact(c) {
        const name = ContactStore.name(c.destHash);
        if (!confirm(`Delete conversation with "${name}" and all messages? This cannot be undone.`)) return;
        const hash = c.destHash;
        MsgStore.remove(hash);
        // LXMF_BEHAVIOUR.md §8.4: a message to them whose stamp is still
        // being made is not sent.
        RnsClient.stopStampsFor?.(hash, "its conversation was deleted");
        // A contact goes with its conversation, allowlisting and all. A
        // conversation with someone who is not a contact keeps their hidden
        // row (the key and names a group they are in or a channel they post
        // in still reads), and with no messages left it leaves the chat list
        // (ContactStore.chats), as deleting a chat on iOS or Android keeps
        // its contact row. Its allowlisting goes, unless a group the user
        // has joined lists them (James's group trust rule: "If the invite is
        // accepted, the other group members are considered allowed"): the
        // user's reply allowlisted a stranger (sendMessage), and once the
        // conversation is gone nothing on the web shows that row or can undo
        // it, so with the filter on their next DM would come back in. Until
        // 6b4141f the row was a contact and delete removed it, so the filter
        // dropped that DM; it still does. Read now: "Add contact" on the
        // same sheet may have made it a contact since the sheet was drawn.
        if (!ContactStore.get(hash)?.hidden) ContactStore.remove(hash);
        else if (!GroupStore.hasJoinedMember(hash)) ContactStore.disallow(hash);
        this.state.showContactInfo = false;
        if (this.state.activeHash === hash) this.state.activeHash = null;
        document.body.classList.remove("narrow-chat-open");
        this.render();
    },

    // ===== UNIFIED NEW CONVERSATION MODAL (matching iOS) =====

    /** Unified modal with segmented picker: Direct | Group | Channel */
    _renderNewConversationModal() {
        const tab = this.state.newConvTab || "direct";

        const overlay = h("div", { className: "modal-overlay",
            onClick: (e) => { if (e.target === overlay) { this.state.showNewConversation = false; this.render(); } },
        });

        const sheet = h("div", { className: "modal-sheet nc-sheet" });
        sheet.appendChild(
            h("div", { className: "modal-header" },
                h("h2", {}, "New Conversation"),
                h("button", { className: "icon-btn",
                    onClick: () => { this.state.showNewConversation = false; this.render(); } }, "✕"),
            ),
        );

        const body = h("div", { className: "modal-body nc-form-body", id: "nc-form-body" });

        body.appendChild(
            h("div", { className: "segmented-picker" },
                ...[
                    { key: "direct", label: "Direct" },
                    { key: "group", label: "Group" },
                    { key: "channel", label: "Channel" },
                ].map(t => h("button", {
                    className: "seg-btn" + (tab === t.key ? " active" : ""),
                    "data-tab": t.key,
                    onClick: () => this._switchConvTab(t.key),
                }, t.label)),
            ),
        );

        // Pinned input area (name/hash field)
        const formTop = h("div", { id: "nc-form-top", className: "nc-form-top" });
        body.appendChild(formTop);
        // Scrollable content (contacts, members list)
        const formScroll = h("div", { id: "nc-form-scroll", className: "nc-form-scroll" });
        body.appendChild(formScroll);
        // Fixed footer with action button
        const formFooter = h("div", { id: "nc-form-footer", className: "nc-form-footer" });
        body.appendChild(formFooter);

        this._fillConvTab(tab, formTop, formScroll, formFooter);

        sheet.appendChild(body);
        overlay.appendChild(sheet);
        this.root.appendChild(overlay);
    },

    /** Switch conversation tab without closing/reopening the modal. */
    _switchConvTab(key) {
        this.state.newConvTab = key;
        const picker = document.querySelector(".segmented-picker");
        if (picker) {
            picker.querySelectorAll(".seg-btn").forEach(btn => {
                const isActive = btn.getAttribute("data-tab") === key;
                btn.className = "seg-btn" + (isActive ? " active" : "");
            });
        }
        const top = document.getElementById("nc-form-top");
        const scroll = document.getElementById("nc-form-scroll");
        const footer = document.getElementById("nc-form-footer");
        if (top && scroll && footer) {
            clear(top);
            clear(scroll);
            clear(footer);
            this._fillConvTab(key, top, scroll, footer);
            const input = top.querySelector("input") || scroll.querySelector("input");
            if (input) setTimeout(() => input.focus(), 100);
        }
    },

    /** Fill top, scroll, and footer for the given tab. */
    _fillConvTab(tab, top, scroll, footer) {
        switch (tab) {
            case "direct":  this._renderDirectForm(top, scroll, footer); break;
            case "group":   this._renderGroupForm(top, scroll, footer); break;
            case "channel": this._renderChannelForm(top, scroll, footer); break;
        }
    },

    /** Direct tab: hash input (top), contact list (scroll), Add button (footer). */
    _renderDirectForm(top, scroll, footer) {
        let inputValue = "";

        const doAdd = () => {
            const raw = inputValue.trim();
            if (!raw) return;
            let publicKey = null;
            let hash = raw.toLowerCase();

            // Parse lxma:// URI (contains public key). This carries a key
            // only — it is NOT a distro indicator; only the announce's
            // SF_RFED_DISTRO flag is (RFed SPEC §17.10).
            if (hash.startsWith("lxma://")) {
                hash = hash.slice(7); // Remove "lxma://"
                const colonIdx = hash.indexOf(":");
                if (colonIdx > -1) {
                    publicKey = hash.slice(colonIdx + 1);
                    hash = hash.substring(0, colonIdx);
                }
            }
            // Parse lxmf:// URI (no public key)
            else if (hash.startsWith("lxmf://")) {
                hash = hash.slice(7); // Remove "lxmf://"
                const colonIdx = hash.indexOf(":");
                if (colonIdx > -1) hash = hash.substring(0, colonIdx);
            }

            hash = hash.replace(/[^0-9a-f]/g, "");
            if (hash.length !== 32) { alert("Destination hash must be exactly 32 hex characters."); return; }
            try {
                // The user added it: listed and allowlisted (iOS
                // createDirectChat, Android addContact).
                this._addContact(hash, publicKey);
                this._requestPathForContact(hash);
                this.state.showNewConversation = false;
                this.render();
            } catch(e) { alert(e.message); }
        };

        top.appendChild(
            h("div", { className: "settings-field" },
                h("label", { htmlFor: "nc-direct-hash" }, "Destination Hash"),
                h("input", {
                    id: "nc-direct-hash", type: "text",
                    placeholder: "32-char hex hash or lxma:// URI…",
                    style: { fontFamily: "var(--font-mono)" },
                    onInput: (e) => { inputValue = e.target.value; },
                    onKeydown: (e) => { if (e.key === "Enter") doAdd(); },
                }),
                h("div", { className: "field-hint" }, "Paste a destination hash or lxmf:///lxma:// link."),
            ),
        );

        const contacts = ContactStore.listed();
        if (contacts.length > 0) {
            scroll.appendChild(
                h("div", { className: "settings-section" },
                    h("h3", {}, "Contacts"),
                    ...contacts.map(c => h("div", {
                        className: "group-member-row",
                        style: { display: "flex", alignItems: "center", gap: "10px", padding: "8px 0", cursor: "pointer", borderBottom: "1px solid var(--border)" },
                        onClick: () => {
                            this.state.showNewConversation = false;
                            this.state.activeHash = c.destHash;
                            this.render();
                        },
                    },
                        h("div", { className: "contact-avatar", style: { width: "32px", height: "32px", fontSize: "14px", flexShrink: 0, color: `hsl(${avatarHue(ContactStore.name(c.destHash))}, 50%, 65%)`, background: `hsla(${avatarHue(ContactStore.name(c.destHash))}, 50%, 40%, 0.15)`, borderColor: `hsla(${avatarHue(ContactStore.name(c.destHash))}, 50%, 65%, 0.2)` } }, ContactStore.name(c.destHash).charAt(0).toUpperCase()),
                        h("div", { style: { flex: 1 } },
                            h("div", { style: { fontSize: "14px", fontWeight: 500 } }, ContactStore.name(c.destHash)),
                            h("div", { style: { fontSize: "11px", color: "var(--text-muted)", fontFamily: "var(--font-mono)" } }, c.destHash.slice(0,16) + "…"),
                        ),
                    )),
                ),
            );
        }

        footer.appendChild(
            h("button", { className: "btn btn-primary btn-block", onClick: doAdd }, "Add Contact"),
        );
    },

    /** Group tab: name input (top), member list (scroll), Create button (footer). */
    _renderGroupForm(top, scroll, footer) {
        let groupNameInput = "";

        const doCreate = () => {
            // Greyed until the start finishes, Enter in the name too
            // (_groupActionsReady).
            if (!this._groupActionsReady()) return;
            const name = groupNameInput.trim();
            if (!name) { alert("Enter a group name."); return; }
            const selected = [];
            scroll.querySelectorAll(".group-member-check:checked").forEach(cb => selected.push(cb.value));
            if (selected.length === 0) { alert("Select at least one member."); return; }
            // As D on a device that holds D (GROUPS-DISTRO-DESIGN.md §8.5),
            // its members allowed and its invites sent (RnsClient.createGroup).
            // Made by the session (in the shared worker, a call:
            // LXMF_BEHAVIOUR.md §11.1, which says itself how the invites went).
            const opened = ({ group, sending }) => {
                sending?.catch?.(e => console.warn("Group invite send failed:", e.message));
                this.state.showNewConversation = false;
                this.openChat(group.groupId);
            };
            const created = RnsClient.createGroup(name, selected);
            if (typeof created?.then === "function") created.then(opened, (e) => alert("The group could not be made: " + e.message));
            else opened(created);
        };

        top.appendChild(
            h("div", { className: "settings-field" },
                h("label", { htmlFor: "nc-group-name" }, "Group Name"),
                h("input", {
                    id: "nc-group-name", type: "text",
                    placeholder: "e.g. Family, Work, Project…",
                    onInput: (e) => { groupNameInput = e.target.value; },
                    onKeydown: (e) => { if (e.key === "Enter") doCreate(); },
                }),
            ),
        );

        const contacts = ContactStore.listed();
        scroll.appendChild(
            h("div", { className: "settings-section" },
                h("h3", {}, "Members"),
                h("div", { className: "field-hint", style: { marginBottom: "8px" } }, "Select contacts to invite. You'll be added automatically."),
                ...(contacts.length === 0
                    ? [h("p", { style: { color: "var(--text-muted)", fontSize: "13px" } }, "No contacts yet. Add contacts first.")]
                    : contacts.map(c => h("label", { className: "group-member-row", style: { display: "flex", alignItems: "center", gap: "10px", padding: "8px 0", cursor: "pointer", borderBottom: "1px solid var(--border)" } },
                        h("input", { type: "checkbox", className: "group-member-check", value: c.destHash }),
                        h("div", { className: "contact-avatar", style: { width: "32px", height: "32px", fontSize: "14px", flexShrink: 0, color: `hsl(${avatarHue(ContactStore.name(c.destHash))}, 50%, 65%)`, background: `hsla(${avatarHue(ContactStore.name(c.destHash))}, 50%, 40%, 0.15)`, borderColor: `hsla(${avatarHue(ContactStore.name(c.destHash))}, 50%, 65%, 0.2)` } }, ContactStore.name(c.destHash).charAt(0).toUpperCase()),
                        h("div", { style: { flex: 1 } },
                            h("div", { style: { fontSize: "14px", fontWeight: 500 } }, ContactStore.name(c.destHash)),
                            h("div", { style: { fontSize: "11px", color: "var(--text-muted)", fontFamily: "var(--font-mono)" } }, c.destHash.slice(0,16) + "…"),
                        ),
                        c.publicKey ? null : h("span", { style: { fontSize: "11px", color: "var(--warning)" } }, "⏳"),
                    ))),
            ),
        );

        footer.appendChild(
            h("button", { className: "btn btn-primary btn-block", "data-group-action": "", disabled: !this._groupActionsReady(), onClick: doCreate }, "Create Group"),
        );
    },

    /** Channel tab: name input + sub-picker Public|Private (top),
     *  info (scroll), Join button (footer).
     *
     *  One field holds the full "<root>.<name>". Public uses the root
     *  "public"; a private root defaults to 16 random hex characters
     *  (crypto.getRandomValues) and stays editable, so a shared private name
     *  can be typed or pasted whole. The rules live in lib/channel_name.js and
     *  match the iOS and Android forms. */
    _renderChannelForm(top, scroll, footer) {
        const rfedNodeHash = RnsClient.cfg?.rfedNodeHash || "";
        const hasRfed = rfedNodeHash.length === 32;
        const vis = this.state.channelVis || "public";
        const mode = () => this.state.channelVis || "public";

        let inp, hintEl, errorEl, regenBtn, joinBtn;
        // The field as the form last left it: typeChannelName compares an
        // input event's value with it to see what was typed where.
        let prevValue = "";

        /** Re-derive the hint, the error line and Join from the field. */
        const refresh = () => {
            if (!inp) return;
            const m = mode();
            const v = validateChannelName(inp.value, m);
            if (hintEl) hintEl.textContent = visibilityHint(m);
            if (errorEl) {
                // An untouched "public." or "<root>." needs no scolding.
                errorEl.textContent = v.ok || v.code === "name-empty" ? "" : v.error;
                errorEl.style.display = errorEl.textContent ? "" : "none";
            }
            if (regenBtn) regenBtn.style.display = m === "private" ? "" : "none";
            if (joinBtn) joinBtn.disabled = !hasRfed || !v.ok;
        };

        const setValue = (value, caret = value.length) => {
            inp.value = value;
            prevValue = value;
            try { inp.setSelectionRange(caret, caret); } catch (_) {}
            refresh();
        };

        const applyPrefix = (m) => {
            this.state.channelVis = m;
            if (inp) setValue(applyVisibility(inp.value, m));
            const subPicker = document.querySelector(".channel-vis-picker");
            if (subPicker) {
                subPicker.querySelectorAll(".seg-btn").forEach(btn => {
                    const isActive = btn.getAttribute("data-vis") === m;
                    btn.className = "seg-btn" + (isActive ? " active" : "");
                });
            }
            refresh();
        };

        const doJoin = () => {
            if (!inp) return;
            const v = validateChannelName(inp.value, mode());
            if (!v.ok) { refresh(); return; }
            RnsClient.joinChannel(v.name).then((channel) => {
                this.state.showNewConversation = false;
                this.openChat(channel.channelName, false);
            }).catch(e => alert("Failed to join channel: " + e.message));
        };

        inp = h("input", {
            id: "nc-channel-name", type: "text",
            value: initialChannelValue(vis),
            placeholder: vis === "private" ? "root.general…" : "public.general…",
            autocapitalize: "off", autocomplete: "off", spellcheck: "false",
            onInput: (e) => {
                // The character rule (letters, digits, "." and "-"), and a
                // "." typed into a Private name part moves its root out.
                const el = e.target;
                const caretFrom = el.selectionStart ?? el.value.length;
                const caret = filterChannelChars(el.value.slice(0, caretFrom)).length;
                const r = typeChannelName({ old: prevValue, value: el.value, caret, mode: mode() });
                if (r.value !== el.value) {
                    setValue(r.value, r.caret);
                } else {
                    prevValue = el.value;
                    refresh();
                }
            },
            onPaste: (e) => {
                const text = e.clipboardData?.getData("text");
                if (text == null) return;
                e.preventDefault();
                const el = e.target;
                const r = pasteChannelName({
                    value: el.value,
                    selStart: el.selectionStart,
                    selEnd: el.selectionEnd,
                    pasted: text,
                    mode: mode(),
                });
                setValue(r.value, r.caret);
            },
            onKeydown: (e) => { if (e.key === "Enter") doJoin(); },
        });
        // The value property, not only the attribute: setValue/refresh read it.
        inp.value = inp.getAttribute("value");
        prevValue = inp.value;

        // Channel name input
        top.appendChild(
            h("div", { className: "settings-field" },
                h("label", { htmlFor: "nc-channel-name" }, "Channel Name"),
                inp,
            ),
        );

        // Smaller Public | Private sub-picker below the input
        top.appendChild(
            h("div", { className: "segmented-picker segmented-picker-sm channel-vis-picker" },
                ...[
                    { vis: "public", label: "Public" },
                    { vis: "private", label: "Private" },
                ].map(t => h("button", {
                    className: "seg-btn" + (vis === t.vis ? " active" : ""),
                    "data-vis": t.vis,
                    onClick: () => applyPrefix(t.vis),
                }, t.label)),
            ),
        );

        hintEl = h("div", { className: "field-hint" }, visibilityHint(vis));
        errorEl = h("div", { className: "field-hint", style: { color: "var(--danger)", display: "none" } });
        regenBtn = h("button", {
            className: "btn btn-sm",
            style: { display: vis === "private" ? "" : "none", marginTop: "6px" },
            onClick: () => setValue(regenerateRoot(inp.value)),
        }, "Regenerate prefix");
        top.appendChild(h("div", {}, hintEl, errorEl, regenBtn));

        if (hasRfed) {
            scroll.appendChild(
                h("div", { className: "settings-field" },
                    h("label", {}, "RFed Node"),
                    h("div", { style: { fontSize: "12px", fontFamily: "var(--font-mono)", color: "var(--text-muted)", wordBreak: "break-all" } }, rfedNodeHash),
                ),
            );
        }

        joinBtn = h("button", { className: "btn btn-primary btn-block", onClick: doJoin,
            disabled: true, title: hasRfed ? "" : "Configure an RFed node in Settings first" },
            "Join / Create");
        footer.appendChild(joinBtn);
        refresh();
    },

    /** Group Info modal — shows members, allow accept/decline/leave */
    /** A Group Info member row's label (§5.3): the resolver, "You" for every
     *  self address of the group shown (GROUPS-DISTRO-DESIGN.md §9.2: this
     *  device, and in a group listing the user's D, D and its known
     *  siblings). */
    _groupMemberLabel(hash) {
        const mine = RnsClient._groupSelf(GroupStore.get(this.state.groupInfoId));
        return hash === ownLxmfDestinationHash() || mine.has(hash) ? "You" : ContactStore.name(hash);
    },

    _paintMemberAvatar(avatar, name) {
        avatar.textContent = name.charAt(0).toUpperCase();
        avatar.style.color = `hsl(${avatarHue(name)}, 50%, 65%)`;
        avatar.style.background = `hsla(${avatarHue(name)}, 50%, 40%, 0.15)`;
        avatar.style.borderColor = `hsla(${avatarHue(name)}, 50%, 65%, 0.2)`;
    },

    /** Relabel the open Group Info modal's member rows in place when a name
     *  arrives (a 0xD1, an announce, a rename) while it is open (§5.3). */
    _refreshGroupInfoNames() {
        if (!this.state.showGroupInfo) return;
        for (const row of this.root.querySelectorAll(".modal-sheet [data-member-hash]")) {
            const name = this._groupMemberLabel(row.getAttribute("data-member-hash"));
            const label = row.querySelector(".member-name");
            if (!label || label.textContent === name) continue;
            label.textContent = name;
            const avatar = row.querySelector(".member-avatar");
            if (avatar) this._paintMemberAvatar(avatar, name);
        }
    },

    _renderGroupInfoModal() {
        const g = GroupStore.get(this.state.groupInfoId);
        if (!g) { this.state.showGroupInfo = false; this.render(); return; }
        const isPending = g.groupStatus === "pending";
        // GROUPS-DISTRO-DESIGN.md §8.7: only "Delete from this device" in a
        // group whose D this device no longer holds.
        const formerDistro = RnsClient.groupFormerDistroText(g);
        // Accept, Decline and Leave are greyed, with no text, until the start
        // finishes (_groupActionsReady). "Delete from this device" never is:
        // it is local only and needs no client (_deleteGroupFromDevice).
        const greyed = !this._groupActionsReady();

        const overlay = h("div", { className: "modal-overlay",
            onClick: (e) => { if (e.target === overlay) { this.state.showGroupInfo = false; this.render(); } },
        });

        const sheet = h("div", { className: "modal-sheet" });
        sheet.appendChild(
            h("div", { className: "modal-header" },
                h("h2", {}, isPending ? "📩 Group Invite" : "👥 Group Info"),
                h("button", { className: "icon-btn",
                    onClick: () => { this.state.showGroupInfo = false; this.render(); } }, "✕"),
            ),
        );

        const body = h("div", { className: "modal-body" });

        // Group name header
        body.appendChild(
            h("div", { style: { marginBottom: "16px" } },
                h("div", { style: { fontSize: "18px", fontWeight: 700 } }, g.groupName || "Group"),
                h("div", { style: { fontSize: "12px", color: "var(--text-muted)", fontFamily: "var(--font-mono)", marginTop: "4px" } },
                    `ID: ${g.groupId.slice(0,16)}…`),
            ),
        );

        if (formerDistro) {
            body.appendChild(
                h("div", { style: { marginBottom: "16px" } },
                    h("p", { style: { fontSize: "13px" } }, formerDistro),
                    h("button", { className: "btn btn-danger btn-block",
                        onClick: () => { this.state.showGroupInfo = false; this.render(); this._deleteGroupFromDevice(g.groupId); } },
                        "Delete from this device"),
                ),
            );
        }

        // Pending actions
        if (isPending && !formerDistro) {
            body.appendChild(
                h("div", { className: "btn-row", style: { marginBottom: "16px" } },
                    h("button", { className: "btn btn-primary", "data-group-action": "", disabled: greyed,
                        onClick: () => { this.state.showGroupInfo = false; this.render(); this._acceptGroupInvite(g.groupId).catch((e) => console.error(`[retichat] 👥 Accepting group ${g.groupId.slice(0,8)} failed: ${e?.stack ?? e}`)); } },
                        "✅ Accept Invite"),
                    h("button", { className: "btn btn-danger", "data-group-action": "", disabled: greyed,
                        onClick: () => { this.state.showGroupInfo = false; this.render(); this._declineGroupInvite(g.groupId); } },
                        "❌ Decline"),
                ),
            );
        }

        // Members list
        body.appendChild(
            h("div", { className: "settings-section" },
                h("h3", {}, `Members (${g.members?.size ?? 0})`),
                ...[...g.members.entries()].map(([hash, status]) => {
                    const displayName = this._groupMemberLabel(hash);
                    const statusLabel = status === "accepted" ? "" :
                        status === "invited" ? " ⏳" :
                        status === "left" ? " 🚪" : "";
                    const avatar = h("div", {
                        className: "contact-avatar member-avatar",
                        style: { width: "28px", height: "28px", fontSize: "12px" },
                    });
                    this._paintMemberAvatar(avatar, displayName);
                    return h("div", {
                        "data-member-hash": hash,
                        style: { display: "flex", alignItems: "center", gap: "10px", padding: "6px 0", borderBottom: "1px solid var(--border)" },
                    },
                        avatar,
                        h("div", { style: { flex: 1, fontSize: "13px" } },
                            h("span", { className: "member-name" }, displayName), statusLabel),
                        h("div", { style: { fontSize: "10px", color: "var(--text-muted)", fontFamily: "var(--font-mono)" } },
                            hash.slice(0,10) + "…"),
                    );
                }),
            ),
        );

        // Leave button (only for active groups)
        if (!isPending && !formerDistro) {
            body.appendChild(
                h("div", { style: { marginTop: "16px" } },
                    h("button", { className: "btn btn-danger btn-block", "data-group-action": "", disabled: greyed,
                        onClick: () => { this.state.showGroupInfo = false; this.render(); this._leaveGroup(g.groupId); } },
                        "🚪 Leave Group"),
                ),
            );
        }

        sheet.appendChild(body);
        overlay.appendChild(sheet);
        this.root.appendChild(overlay);
    },

    // ===== CHANNEL MODALS =====

    /** Channel Info modal */
    _renderChannelInfoModal() {
        const ch = ChannelStore.get(this.state.channelInfoName);
        if (!ch) { this.state.showChannelInfo = false; this.render(); return; }

        const overlay = h("div", { className: "modal-overlay",
            onClick: (e) => { if (e.target === overlay) { this.state.showChannelInfo = false; this.render(); } },
        });

        const sheet = h("div", { className: "modal-sheet" });
        sheet.appendChild(
            h("div", { className: "modal-header" },
                h("h2", {}, "📡 Channel Info"),
                h("button", { className: "icon-btn",
                    onClick: () => { this.state.showChannelInfo = false; this.render(); } }, "✕"),
            ),
        );

        const body = h("div", { className: "modal-body" });

        // Channel name. The full "<root>.<name>" is how a channel is shared
        // (for a private channel it is the invite), so it is shown whole and
        // selectable, with Copy and Share; the hash cannot be joined by and
        // stays secondary. Rules: lib/channel_name.js channelShareText/Hint.
        const fullName = channelShareText(ch.channelName);
        const copyBtn = h("button", { className: "btn btn-secondary btn-sm channel-copy-name",
            title: "Copy the full channel name" }, "⧉ Copy name");
        copyBtn.addEventListener("click", () => {
            navigator.clipboard.writeText(fullName).then(() => {
                copyBtn.classList.add("copied");
                copyBtn.textContent = "✓ Copied";
                setTimeout(() => { copyBtn.classList.remove("copied"); copyBtn.textContent = "⧉ Copy name"; }, 1200);
            }).catch(() => alert("Could not copy. Select the name and copy it instead."));
        });
        const shareBtn = typeof navigator.share === "function"
            ? h("button", { className: "btn btn-secondary btn-sm channel-share-name",
                title: "Share the full channel name",
                onClick: () => { navigator.share({ text: fullName }).catch(() => {}); } }, "↗ Share")
            : null;
        body.appendChild(
            h("div", { style: { marginBottom: "16px" } },
                h("div", { className: "channel-full-name" }, fullName),
                h("div", { className: "channel-share-hint" }, channelShareHint(fullName)),
                h("div", { className: "btn-row channel-name-actions" }, copyBtn, shareBtn),
                h("div", { style: { fontSize: "12px", color: "var(--text-muted)", fontFamily: "var(--font-mono)", marginTop: "8px", wordBreak: "break-all" } },
                    `Hash: ${ch.channelHash}`),
            ),
        );

        // Info
        body.appendChild(
            h("div", { className: "settings-section" },
                h("h3", {}, "Details"),
                h("div", { className: "settings-row" },
                    h("span", { className: "row-label" }, "RFed Node"),
                    h("span", { className: "row-value", style: { fontFamily: "var(--font-mono)", fontSize: "12px" } },
                        ch.rfedNodeHash?.slice(0,16) + "…" || "default"),
                ),
            ),
        );

        // Leave button
        body.appendChild(
            h("div", { style: { marginTop: "16px" } },
                h("button", { className: "btn btn-danger btn-block",
                    onClick: () => {
                        if (!confirm(`Leave #${ch.channelName}?`)) return;
                        RnsClient.leaveChannel(ch.channelName).then(() => {
                            this.state.showChannelInfo = false;
                            if (this.state.activeHash === ch.channelName) this.state.activeHash = null;
                            document.body.classList.remove("narrow-chat-open");
                            this.render();
                        }).catch(e => alert("Failed: " + e.message));
                    } },
                    "🚪 Leave Channel"),
            ),
        );

        sheet.appendChild(body);
        overlay.appendChild(sheet);
        this.root.appendChild(overlay);
    },

    // ===== IN-PLACE DOM UPDATES =====
    // Avoid full re-renders for events not initiated by the user:
    // proofs, incoming messages, and contact list refreshes.
    // This preserves scroll position and composer focus.
    // (Message rows are appended by _syncOpenChatMessages, above.)

    /** Update a message status icon in-place without re-rendering.
     *  Finds the msg-row by data-msg-id and updates its status span. */
    _updateMsgStatusDOM(contactHash, msgId, newStatus, record = null) {
        const row = document.querySelector(`.msg-row[data-msg-id="${msgId}"]`);
        if (!row) return;
        // A send's bar goes once it is no longer sending (a stamp being made
        // for its copy leaves it: the transfer goes on), and a failed one
        // says why when it knows.
        if (newStatus !== "sending" && newStatus !== "stamping") row.querySelector(".msg-progress")?.remove();
        if (newStatus === "failed" && record?.sendError && !row.querySelector(".msg-send-error")) {
            row.querySelector(".msg-meta")?.before(h("div", { className: "msg-attach-note msg-send-error" }, `Not sent: ${record.sendError}`));
        }
        // §11.1: an unconfirmed send says so and offers Send again; once it
        // is anything else, that goes.
        const unconfirmed = row.querySelector(".msg-unconfirmed");
        const stored = newStatus === UNCONFIRMED ? (record ?? this._chatRecords(this.state.activeHash ?? contactHash).find(m => m.id === msgId)) : null;
        if (stored) {
            const built = this._buildUnconfirmed(stored);
            if (unconfirmed) unconfirmed.replaceWith(built);
            else row.querySelector(".msg-meta")?.before(built);
        } else unconfirmed?.remove();
        // Remove old status span if present
        const oldStatus = row.querySelector(".msg-status");
        if (oldStatus) oldStatus.remove();
        // Add new status span
        const icon = this._statusIcon(newStatus);
        if (icon) {
            const meta = row.querySelector(".msg-meta");
            if (meta) {
                const span = document.createElement("span");
                span.className = `msg-status ${newStatus}`;
                span.setAttribute("data-msg-status", newStatus);
                if (newStatus === "stamping") span.title = this._statusTitle?.(newStatus).title ?? "";
                span.textContent = icon;
                meta.appendChild(span);
            }
        }
        // §8.5: the time and Cancel follow the mark.
        this._stampControlsSoon?.();
    },

    /** Bring every outgoing bubble of the open chat to its record's status,
     *  patching only those that differ. A status change comes with its own
     *  event (msg null, in _wire); this runs on every other message event
     *  too, so a change that came without one is not left on screen until
     *  the chat is rebuilt. Until 2026-10-01 a channel post's "sent" was
     *  followed only by channel-send-complete, which adds rows that are
     *  missing and leaves the others, and its bubble kept "sending". */
    _syncOpenChatStatuses() {
        const id = this.state.activeHash;
        const list = id ? document.getElementById("msg-list") : null;
        if (!list) return;
        const rows = new Map([...list.querySelectorAll(".msg-row[data-msg-id]")].map(el => [el.getAttribute("data-msg-id"), el]));
        for (const m of this._chatRecords(id)) {
            if (m.dir !== "out") continue;
            const row = rows.get(m.id);
            if (!row) continue;
            const onScreen = row.querySelector(".msg-status")?.getAttribute("data-msg-status") ?? "";
            const status = this._shownStatus?.(m) ?? m.status;
            const want = this._statusIcon(status) ? status : "";
            if (onScreen !== want) this._updateMsgStatusDOM(id, m.id, status, m);
        }
    },

    // ===== REACTIVE WIRING =====

    _wire() {
        // The channel on screen (RnsClient.channelOnScreen): a post that
        // comes in while it is open moves it to the top of the chat list.
        RnsClient.channelOnScreen = (name) => this.state.activeHash === name && Boolean(ChannelStore.get(name));

        // The announce interval came round: the date markers' day may have
        // turned with nothing else happening (an idle tab left open across
        // midnight). The page's one interval, not a timer of its own.
        RnsClient.onTick(() => this._checkDayTurn());

        // Status dot (and the blocked-exchange line) updates
        RnsClient.onStatus(() => {
            this._checkDayTurn();
            this._applyStatusDot();
            this._syncGroupActions();
        });
        // The status dot pulses while the session works in the background.
        RnsClient.onBusy(() => this._applyBusy());

        // Incoming messages & proofs. Everything here is a targeted DOM patch:
        // a full render() would reset the open chat (scroll, draft, in-flight
        // interaction) and tear down any open modal, which is exactly what the
        // user notices when a distro message or a path response lands.
        RnsClient.onMessage((msg, peerHash) => {
            if (this.state.view !== "main") return;
            this._checkDayTurn();
            const inActiveChat = this.state.activeHash === peerHash;

            // Proof-only event (msg is null): update status icons in place.
            if (!msg) {
                if (!inActiveChat) return;
                // Update both DM, group, and channel messages
                if (GroupStore.isGroupChat(peerHash)) {
                    const msgs = GroupMsgStore.get(peerHash);
                    for (const m of msgs) {
                        if (m.dir !== "out") continue;
                        this._updateMsgStatusDOM(peerHash, m.id, this._shownStatus?.(m) ?? m.status, m);
                    }
                } else if (ChannelStore.get(peerHash)) {
                    const msgs = ChannelMsgStore.get(peerHash);
                    for (const m of msgs) {
                        if (m.dir !== "out") continue;
                        this._updateMsgStatusDOM(peerHash, m.id, this._shownStatus?.(m) ?? m.status, m);
                    }
                } else {
                    const msgs = MsgStore.get(peerHash);
                    for (const m of msgs) {
                        if (m.dir !== "out") continue;
                        this._updateMsgStatusDOM(peerHash, m.id, this._shownStatus?.(m) ?? m.status, m);
                    }
                }
                return;
            }

            // A channel left on another device of the distro (RFed SPEC
            // §17.12): it is gone here too, so its chat closes if it is the
            // one open, as the user's own leave closes it (the Leave button).
            // A group left on another device of the distro (GROUPS-DISTRO-
            // DESIGN.md §11.2) closes the same way.
            if ((msg.kind === "channel-left" || msg.kind === "group-left") && msg.synced) {
                if (inActiveChat) {
                    this.state.activeHash = null;
                    document.body.classList.remove("narrow-chat-open");
                    this.render();
                }
                return;
            }

            // A reaction (REACTIONS-DESIGN.md §3): the chips of the bubble it
            // changed, in the open chat, and nothing else: no new row, no
            // unread, the chat list's order unchanged.
            if (msg.kind === "reaction") {
                if (inActiveChat) this._repaintReactions(peerHash, msg.id);
                return;
            }

            // A channel pull started or completed: only the open channel's
            // "Load earlier messages" control follows. The posts it brings each
            // come with their own event (channel-receive), below, so this one
            // leaves the list, the sidebar and the scroll position alone.
            if (msg.kind === "channel-pull-start" || msg.kind === "channel-pull-complete") {
                if (inActiveChat) this._syncChannelLoadMore();
                return;
            }

            // New message (DM, distro, group or channel): show the bubbles
            // that aren't on screen yet, each at its place in the
            // conversation's order, and repaint the sidebar for preview and
            // ordering. Both are safe with a modal open, so unlike before a
            // message arriving mid-dialog is no longer dropped from the UI.
            // The list is followed down only when a message arrived at its
            // bottom; one pulled late goes in above, and the reader's view
            // stays where it was (_holdView).
            const appended = this._syncOpenChatMessages();
            // And the bubbles already on screen show their records' status.
            this._syncOpenChatStatuses();
            // A channel post can carry a new Channel Display Name for a
            // sender whose earlier posts are on screen.
            if (inActiveChat) this._refreshNameLabels();
            this._refreshSidebar();
            if (inActiveChat && appended) {
                requestAnimationFrame(() => this._scrollChatBottom());
            }
        });

        // A send's transfer moved: its bar follows, in the open chat only.
        RnsClient.onSendProgress((convHash, msgId, progress) => {
            if (this.state.view !== "main" || this.state.activeHash !== convHash) return;
            this._checkDayTurn();
            this._updateMsgProgressDOM(msgId, progress);
        });

        // An attachment could not be saved to IndexedDB: its bubble says so.
        RnsClient.onAttachmentState((convHash, msgId) => {
            if (this.state.view !== "main") return;
            this._repaintMsgRow(convHash, msgId);
        });

        // Contact list changes — announces and path responses land here. The
        // open chat keeps its message list and draft; only the header line and
        // the composer's enabled state follow the newly learned public key.
        ContactStore.onChange(() => {
            if (this.state.view !== "main") return;
            this._checkDayTurn();
            this._refreshSidebar();
            this._syncOpenChatChrome();
            this._refreshGroupInfoNames();
        });

        // Group list changes — membership and invite state are structural, so
        // the open group chat is rebuilt (draft and scroll preserved).
        GroupStore.onChange(() => {
            if (this.state.view !== "main") return;
            this._refreshSidebar();
            if (this.state.activeHash && GroupStore.isGroupChat(this.state.activeHash)) {
                this._rebuildDetail();
            }
        });

        // The distro held here changes (generated, imported, forgotten): a
        // D-group's state follows it (RnsClient.groupFormerDistroText), so
        // an open group chat is drawn again (its draft kept, even when the
        // composer gives way: _restoreComposerFocus), and the group info
        // when it is open.
        DistroManager.onChange(() => {
            if (this.state.view !== "main") return;
            if (this.state.showGroupInfo) this.render();
            else if (this.state.activeHash && GroupStore.isGroupChat(this.state.activeHash)) this._rebuildDetail();
        });

        // Channel list changes — same logic
        ChannelStore.onChange(() => {
            if (this.state.view !== "main") return;
            this._refreshSidebar();
            if (this.state.activeHash && ChannelStore.get(this.state.activeHash)) {
                this._rebuildDetail();
            }
        });
    },
};

// The session's shared worker runs the session; a tab is a window onto it
// (SessionViewBridge), or, where it runs the session itself, as before.
if (IN_SESSION_WORKER) SessionWorker.start();
else {
    if (Session.mode === "view") SessionViewBridge.install();
    App.start();
}

// =========================================================================
//  E2E TEST HELPERS — run in browser console: RetichatTest.help()
// =========================================================================
// The session's shared worker ends this file here: what follows is the
// page's (its test helpers).
if (IN_SESSION_WORKER) await new Promise(() => {});
window.RetichatTest = {
    // ---- Headless harness surface (see test-harnesses/distro-pipeline) ----
    // Everything below drives the real RnsClient; nothing touches the DOM.
    harness: Harness,
    get ready() { return Harness.ready; },
    get inbox() { return Harness.inbox; },
    get events() { return Harness.events; },
    get errors() { return Harness.errors; },

    /** The live App and RnsClient, for the one class of assertion the
     *  harness surface above cannot make: that an arriving message actually
     *  reaches the screen, and does so without rebuilding the open chat. */
    app: App,
    client: RnsClient,

    /** Identity + destination hashes this node answers on. */
    identity() {
        return {
            identityHash: IdMgr.hash,
            publicKey: IdMgr.pubKey,
            lxmfDest: ownLxmfDestinationHash(),
            status: RnsClient.status,
            exchangeUrl: RnsClient._cfg?.exchangeUrl ?? null,
        };
    },

    /** Announce lxmf.delivery now, due or not (LXMF_BEHAVIOUR.md §4.1). */
    announce() { RnsClient._announce(true); return true; },

    /** Register a peer's public key so we can address it without an announce.
     *  With no key supplied, request the path the way the UI add-contact flow
     *  does — otherwise the peer's key only arrives on its next scheduled
     *  announce, which can be minutes away. */
    addPeer(destHash, publicKeyHex) {
        destHash = destHash.toLowerCase().replace(/[^0-9a-f]/g, "");
        // As the Add Contact flow does: listed and allowlisted, so the
        // privacy filter, when it is on, keeps the peer's messages.
        App._addContact(destHash, publicKeyHex || null);
        if (!publicKeyHex) App._requestPathForContact(destHash);
        return ContactStore.get(destHash);
    },

    /** The privacy filter (Settings "Privacy filter"): with no argument,
     *  whether it is on; with a boolean, turn it on or off (persisted, as
     *  the toggle does) and return the new state. It is off unless turned
     *  on (since 2026-10-01, James): a stage that needs a stranger's
     *  message dropped turns it on first, and debug.html?privacy=1 does it
     *  before the page boots (privacy=0 stores it off). Drops are recorded
     *  as Harness events of kind "privacy-drop" ({src, path, at:
     *  "source"|"message"}), the group model's included. */
    privacyFilter(on) {
        if (on !== undefined) PrivacyFilter.set(on);
        return PrivacyFilter.on;
    },

    /** True once a received message contains `marker` (optionally via "direct"|"distro"). */
    got(marker, via) { return Harness.received(marker, via); },

    // ---- Distro ----
    distro() {
        return {
            has: DistroManager.has,
            hash: DistroManager.has ? DistroManager.hash : null,
            pubKey: DistroManager.has ? DistroManager.pubKey : null,
            lxmfDeliveryHash: DistroManager.has ? DistroManager.lxmfDeliveryHash : null,
        };
    },
    async adoptDistro(privHex) {
        await DistroManager.importHex(privHex);
        await RnsClient._registerDistro();
        return this.distro();
    },
    async generateDistro() {
        const hash = await DistroManager.generate();
        await RnsClient._registerDistro();
        return { hash, privHex: DistroManager.exportHex(), ...this.distro() };
    },
    registerDistro() { return RnsClient._registerDistro(); },
    pullDistro() { return RnsClient._pullDistroMessages(); },

    // ---- Channels and the distro (RFed SPEC §17.12) ----
    // Harness events: "channel-own-post" {channel, src, ts, via: "distro" |
    // "device"} when a post of the user's own (a sibling's, or this
    // device's not stored here) is stored as outgoing; "distro-channel-sync-
    // sent" {op, channel, at, how} when the propagation node proved a
    // membership message this device uploaded (never at queueing: one that
    // is lost or cut, by the exchange, its link closing (a link replaced
    // while STALE, at its own close) or the connection stopping, is Harness
    // error "distro-channel-sync"
    // instead while what it carried is still owed, and goes again when the
    // propagation link next comes up; one whose message was proved, replaced
    // or dropped meanwhile raises nothing, _distroOwedOutcome; and one never
    // proved logs a §1 line at 5 s, _uploadForDistro);
    // "distro-sent-copy" {to, how}, the same for a §17.11 sent-copy (error
    // "distro-sent-copy"); "distro-channel-sync"
    // {result: "joined" | "left" | "recorded"
    // | "echo" | "stale" | "dropped", op, channel, at, rule, reason} for each
    // one it received.
    /** The channels this device holds. */
    channels() {
        return ChannelStore.getAll().map(c => ({ channelName: c.channelName, channelHash: c.channelHash, isSubscribed: c.isSubscribed }));
    },
    /** The user's join and leave, as the New Channel form and the Leave
     *  button make them: a distro holder's goes to its other devices. */
    joinChannel(name) { return RnsClient.joinChannel(name).then(c => ({ channelName: c.channelName, channelHash: c.channelHash })); },
    leaveChannel(name) { return RnsClient.leaveChannel(name).then(() => true); },
    /** A post, as the composer sends it; resolves once rfed has it. */
    postChannel(name, text) {
        return RnsClient.sendChannelMessage(name, text).then(m => ({ id: m.id, srcHash: m.srcHash, timestamp: m.timestamp }));
    },
    /** A channel's stored records, oldest first. */
    channelMessages(name) {
        return ChannelMsgStore.get(name).map(m => ({ id: m.id, dir: m.dir, content: m.content, status: m.status, srcHash: m.srcHash ?? null, timestamp: m.timestamp, wentOut: m.wentOut === true }));
    },
    /** The lxmf.delivery hash this device signs its channel posts with: the
     *  distro's when it holds one, otherwise its own. */
    channelPoster() {
        const poster = RnsClient.sendingIdentity();
        return poster.identity ? addressHexOf(poster.identity.publicKey, "lxmf.delivery") : null;
    },
    /** §17.12 rule 5's record: channel hash → {op, at}. */
    channelMembership() { return JSON.parse(JSON.stringify(ChannelMembershipStore.rows)); },
    /** What this device still owes the distro, oldest first, each kept until
     *  the RFed node's [true] proves its Distro Sync (lib/distro_outbox.js). */
    distroOwed() {
        return DistroOutboxStore.list().map(e => ({ id: e.id, kind: e.kind, distro: e.distro, label: e.label,
            ...(e.kind === "channel" ? { op: e.op, name: e.name, at: e.at } : e.kind === "group" ? { op: e.op, groupId: e.groupId } : { to: e.to }) }));
    },

    // ---- Attachments (test-harnesses/staging/lib/attach.mjs HOOK_CONTRACT) ----
    // client.attachmentsFor(msgId) reads each attachment of a stored message
    // back from the attachment store: [{name, size, sha256, mime, field}].
    /** One /get fetch from the propagation node, as a user's pull. */
    fetchPropagated() { return RnsClient._fetchPropagatedMessages(); },

    // ---- One active tab (D11) ----
    /** "active" when this tab holds the identity's lock, else "inactive". */
    tab() { return ActiveTab.held ? "active" : "inactive"; },
    /** Press "Use here" (reloads the page, which then takes over). */
    useHere() { return ActiveTab.useHere(); },

    help() {
        console.log(`
RetichatTest commands:
  .state()        — show connection state, contacts, messages
  .contacts()     — list all contacts with public keys
  .messages(hash) — show messages for contact (or all if no hash)
  .send(hash,msg) — send a test message to contact hash
  .ping(hash)     — check if contact has public key
  .raw()          — the endpoint's, the interface's and LXMF's own state

Harness (headless):
  .ready          — promise resolving when the interface is online
  .identity()     — own identity + destination hashes
  .inbox          — received messages [{srcHash, content, via, id, lxmfHash}]
  .client.attachmentsFor(msgId) — a message's attachments, read back from storage
  .fetchPropagated() — one /get fetch from the propagation node
  .got(marker)    — true if a message containing marker arrived
  .addPeer(h,pk)  — add a peer (allowlisted), optionally with its public key
  .privacyFilter([on]) — read, or turn on/off, the privacy filter (off unless turned on)
  .distro()       — distro identity state
  .generateDistro() / .adoptDistro(privHex) / .pullDistro()
  .channels() / .joinChannel(name) / .leaveChannel(name) — the channel list and the user's join/leave
  .postChannel(name, text) / .channelMessages(name) — a post as the composer sends it, and the stored records
  .channelPoster() / .channelMembership() — the posting hash, and the §17.12 membership record
  .distroOwed()       — what the distro is still owed (§17.11 copies, §17.12 messages) until proved
  .tab()          — "active" | "inactive" (one active tab per identity)
  .useHere()      — take over from the active tab (reloads this one)
        `);
    },

    state() {
        const s = {
            status: RnsClient.status,
            exchangeBlocked: RnsClient.exchangeBlocked,
            exchangeStopped: RnsClient.exchangeStopped,
            connType: RnsClient.connType,
            ownHash: RnsClient.ownHash,
            lxmfDest: RnsClient._lxmf?.addressHex,
            interface: RnsClient._iface?.interfaceId?.slice(0,12),
            registered: RnsClient._iface?.isRegistered,
            exchange: RnsClient._iface?.isUp ? "up" : RnsClient._iface?.isDown ? "down" : "starting",
            tab: ActiveTab.held ? "active" : "inactive",
            contacts: ContactStore.getAll().length,
            // Link state per RFed aspect, and anything parked waiting for the
            // next announce. A failed link used to be invisible; its state is
            // shown here.
            rfedLinks: Object.fromEntries(RnsClient._rfedLinkState),
            rfedPending: [...RnsClient._rfedPending.keys()],
        };
        console.table(s);
        return s;
    },

    contacts() {
        const all = ContactStore.getAll();
        const rows = all.map(c => ({
            destHash: c.destHash.slice(0,12) + '...',
            displayName: ContactStore.name(c.destHash),
            localName: c.localName, messageName: c.messageName, announceName: c.announceName,
            legacyName: c.legacyName, hidden: !!c.hidden, nameOnly: !!c.nameOnly,
            allowlisted: c.allowlisted === true,
            hasPublicKey: !!c.publicKey,
            pkPreview: c.publicKey?.slice(0,12) + '...' || 'NONE',
            lastSeen: c.lastSeen ? new Date(c.lastSeen).toLocaleString() : 'never',
        }));
        console.table(rows);
        return rows;
    },

    messages(hash) {
        if (hash) {
            const msgs = MsgStore.get(hash);
            console.log(`${msgs.length} messages for ${hash.slice(0,12)}...`);
            msgs.forEach(m => console.log(`  [${m.dir}] "${m.content?.slice(0,60)}" status=${m.status}`));
            return msgs;
        }
        const all = ContactStore.getAll();
        for (const c of all) {
            const msgs = MsgStore.get(c.destHash);
            if (msgs.length) {
                console.log(`--- ${ContactStore.name(c.destHash)} (${c.destHash.slice(0,12)}...) : ${msgs.length} msgs ---`);
                msgs.slice(-3).forEach(m => console.log(`  [${m.dir}] "${m.content?.slice(0,60)}"`));
            }
        }
        return 'see console';
    },

    send(destHash, content) {
        destHash = destHash.toLowerCase().replace(/[^0-9a-f]/g, '');
        const contact = ContactStore.get(destHash);
        if (!contact) return `Contact ${destHash.slice(0,12)}... not found. Add it first.`;
        if (!contact.publicKey) return `No public key for ${destHash.slice(0,12)}.... Wait for announce.`;
        try {
            const stored = RnsClient.sendMessage(contact, content || 'E2E test ' + Date.now());
            if (stored.status === 'queued') return 'Queued — sends when initialization finishes';
            if (stored.status === 'failed') return 'Failed — the exchange is down';
            return 'Sent — check console';
        } catch(e) {
            console.error('Send failed:', e.message);
            return 'Error: ' + e.message;
        }
    },

    ping(destHash) {
        destHash = destHash.toLowerCase().replace(/[^0-9a-f]/g, '');
        const c = ContactStore.get(destHash);
        if (!c) return { error: 'not a contact', hint: 'Add this destHash as a contact first' };
        return {
            destHash: c.destHash.slice(0,12) + '...',
            displayName: ContactStore.name(c.destHash),
            hasPublicKey: !!c.publicKey,
            publicKey: c.publicKey?.slice(0,12) + '...' || null,
            lastSeen: c.lastSeen ? new Date(c.lastSeen).toLocaleString() : 'never',
            lastSeenMs: c.lastSeen || 0,
        };
    },

    raw() {
        const endpoint = RnsClient._endpoint;
        const iface = RnsClient._iface;
        const links = endpoint ? endpoint.links() : [];
        const raw = {
            ownHash: RnsClient.ownHash,
            lxmfAddress: RnsClient._lxmf?.addressHex ?? null,
            interfaceId: iface?.interfaceId ?? null,
            interfaceRegistered: iface?.isRegistered ?? false,
            interfaceUp: iface?.isUp ?? false,
            interfaceDown: iface?.isDown ?? false,
            interfaceStopped: iface?.stoppedReason ?? null,
            lastSend: iface?.lastSend ?? null,
            links: links.map((link) => ({ id: toHex(link.id ?? []).slice(0, 12), state: link.state, rtt: link.rtt ?? null })),
        };
        console.log(raw);
        return raw;
    },
};
console.log('[retichat] 🧪 RetichatTest helpers loaded. Type RetichatTest.help()');
