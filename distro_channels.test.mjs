/**
 * CHANNELS AND THE DISTRO — RFed-rust SPEC.md §17.12, RFed-spec/Channel.md
 * "Distro holders", LXMF-rust/DISPLAY_NAMES.md §4.2 (James, 2026-10-03);
 * since RFed version 3, RFed-spec-next RFed.md §3.4 (pushes), §4 (channels)
 * and §5.5 (Distro Sync).
 *
 * Until then (Retichat-js 24d83e6) the web signed every channel post with
 * the device, so a post made on the user's phone showed on the laptop as a
 * stranger's, each device had to join each channel itself, and rfed's echo
 * of an own post, pulled after a reload, was stored a second time as an
 * incoming post. Now:
 *   1. a device holding distro D signs its posts as D; subscribing and
 *      pulls stay the device's, on its own rfed.link;
 *   2. a post from the device or from D is the user's own: stored as
 *      outgoing and "sent", no contact row, never counted as a sender, and
 *      every post is deduplicated by (source, timestamp) against what is
 *      stored, across reloads;
 *   3. the user's join or leave goes to D's other devices as one membership
 *      message C, and each applies it with its own device key, in the order
 *      §17.12 rule 5 gives;
 *   4. the Channel Display Name rule keeps its state per posting identity
 *      and learns from D's posts only the value the device would send.
 *
 * Everything runs the shipped method bodies from app.js (test_app_source.mjs)
 * over the real stores (ChannelStore, ChannelMsgStore, DistroSeen built from
 * app.js; ChannelPostNames, ChannelSenderNames, ChannelMembership from lib/),
 * with real identities (lib/reticulum), the real channel envelope
 * (lib/rfed_channel.js), real LXMF packing and reading (lib/lxmf), real
 * encryption and lib/rfed.js's forms. RFed is played at its seams, on a
 * stand-in rfed.link shaped as lib/reticulum's Link (state, request() giving
 * a request whose "delivered" event and `response` the node's side decides,
 * handle(), identify(), close() and the "closed" event): a post's
 * `/channel/publish [channel, post, stamp]` is taken and answered `[true]`,
 * and its fan-out pushed to each device as `/channel/delivery [channel,
 * post]`, through the handlers the shipped _servePushes gives the link
 * (_onRfedLinkPush); C goes as Distro Sync, `/distro/sync` (the mark, the
 * message sealed for D, a stamp), proved by the node's answer `[true]`, and
 * its fan-out is pushed to each device as `/lxmf/delivery` (_onRfedLinkPush,
 * _handleDistroBlob) or pulled with `/distro/pull`. Several devices of one
 * distro share nothing but those hand-offs.
 * distro_channels_page.test.mjs runs the real page.
 *
 * Run: node --test distro_channels.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { readFile } from "node:fs/promises";
import { isDeepStrictEqual } from "node:util";
import { Identity, LinkState, ReticulumError } from "./lib/reticulum/index.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { addressHexOf, sha256, truncatedHash } from "./lib/hashes.js";
import {
    Field, PayloadRefused, StampMaker, Validity, isDeliveryNotification, notificationTicketOf, packMessage, readMessage, validityOf,
} from "./lib/lxmf/index.js";
import { receivedRecord } from "./lib/retichat_message.js";
import { DISTRO_SENT_TYPE, distroControlType, distroSentCopyFromFields, reactionField, sentHashFromFields } from "./lib/message_fields.js";
import { setSentHash } from "./lib/retichat_field.js";
import { isRefusal, refuseAsPython } from "./lib/msgpack_keys.js";
import { groupEntriesOfPayload, readGroupSync } from "./lib/group_sync.js";
import { readHead, skipValue } from "./lib/msgpack_raw.js";
import { channelHash, channelLxmPack, channelLxmUnpack } from "./lib/rfed_channel.js";
import { ChannelPostNames, ChannelSenderNames } from "./lib/name_ledger.js";
import * as DN from "./lib/display_name.js";
import { sentTimeMs } from "./lib/day_markers.js";
import { ChannelPublishes, CHANNEL_PUBLISH_PATH } from "./lib/channel_publish.js";
import {
    ChannelMembership, DISTRO_CHANNEL_TYPE, channelSyncDisposition, channelSyncFields, joinNameAccepted,
    readChannelSync, supersedes,
} from "./lib/channel_sync.js";
import { DistroUploads } from "./lib/distro_upload.js";
import { DistroOutbox, UnprovedUploads, channelSyncEntryId, sentCopyEntryId } from "./lib/distro_outbox.js";
import { sealForSync } from "./lib/distro_sync.js";
import { KnownSiblings } from "./lib/group_distro.js";
import * as Rfed from "./lib/rfed.js";
import {
    app, build, compile, constValue, fn, install, methodBody, methodName, memoryStorage, withoutBackup,
    failOnSilentThrows,
} from "./test_app_source.mjs";

failOnSilentThrows();

const lxmfHash = (identity) => addressHexOf(identity.publicKey, "lxmf.delivery");
const quiet = { log() {}, warn() {}, error() {} };
const RFED = "ab".repeat(16);
const CH = "public.distro";
const H = 3_600_000;
/** LXMF's terms at the RFed node, as its lxmf.propagation announce gives
 *  them: a Distro Sync is stamped at the cost less the flexibility
 *  (RFed.md §5.5; lib/rfed.js propagationAsks). */
const TERMS = { cost: 8, flexibility: 2, limit: 256_000 };
/** A device's answer to a push it now holds, and to one it could not keep
 *  (RFed.md §3.4; lib/rfed.js pushAnswer). */
const KEPT = Rfed.pushAnswer(true);
const NOT_KEPT = Rfed.pushAnswer(false);
/** The stand-in stamp of a Distro Sync: 32 bytes, from what it is made over
 *  (LXMF's stamper is _computePropagationStamp's, not these tests'). */
const stampOf = (material) => Buffer.from(sha256(Buffer.from(material)));

/** The channel hash (hex) of each channel these tests name, worked out once:
 *  lib/rfed_channel.js channelHash is asynchronous. */
const CHANNEL_HASHES = new Map();
for (const name of [CH, "public.tea", "public.other", "public.coffee", "public.bait", "public.never-here", "public.yyy",
    "public.x", "public.Test", "public.elsewhere"]) {
    CHANNEL_HASHES.set(name, toHex(await channelHash(name)));
}
const chHex = (name) => {
    assert.ok(CHANNEL_HASHES.has(name), `no channel hash worked out for #${name}`);
    return CHANNEL_HASHES.get(name);
};

// The timers these tests run on, kept before any test replaces the global
// ones (the test of what the exchange's return arms does).
const realSetTimeout = globalThis.setTimeout;
const realClearTimeout = globalThis.clearTimeout;

/** The cryptography the shipped code starts and does not wait for itself
 *  (packing, sealing, opening, signing, checking: WebCrypto, which answers
 *  on a later turn of the event loop). settle() waits for it. */
const pending = new Set();
function track(promise) {
    pending.add(promise);
    const done = () => pending.delete(promise);
    promise.then(done, done);
    return promise;
}
/** `f`, each of its calls tracked (track()). */
const tracked = (f) => (...args) => {
    const result = f(...args);
    return result && typeof result.then === "function" ? track(result) : result;
};
const tick = () => new Promise((resolve) => realSetTimeout(resolve, 0));

/** Every macrotask queued before this one has run, and every piece of
 *  cryptography the shipped code started meanwhile has ended: the
 *  fire-and-forget sends (C, a post's "sent") have finished their hops. A
 *  step still pending after 20 s fails the test rather than hang it. */
async function settle() {
    await tick();
    while (pending.size) {
        let timer;
        const bound = new Promise((_, reject) => {
            timer = realSetTimeout(() => reject(new Error("settle(): a cryptographic step is still pending after 20 s")), 20_000);
        });
        try {
            await Promise.race([Promise.allSettled([...pending]), bound]);
        } finally {
            realClearTimeout(timer);
        }
        await tick();
    }
}

/** The clock app.js reads (Date.now), set by the test. With `tick`, every
 *  read moves it on by 1 ms, as a real clock moves between two reads. */
function fakeClock(t, start = 1_790_000_000_000, { tick = false } = {}) {
    const real = Date.now;
    const clock = { now: start };
    Date.now = tick ? () => clock.now++ : () => clock.now;
    t.after(() => { Date.now = real; });
    return clock;
}

/** A method whose parameters destructure, or whose defaults hold a comma
 *  (which compile() does not split), or whose own local has the name of an
 *  import in `env`, compiled over `env` with its own parameter list, in a
 *  scope of its own. */
function installExact(self, env, signature) {
    // A default may read the object too (`endpoint = this._endpoint`).
    const params = signature.slice(signature.indexOf("(") + 1, signature.lastIndexOf(")")).replaceAll("this.", "self.");
    const body = methodBody(signature).replaceAll("this.", "self.");
    const names = Object.keys(env);
    const make = new Function(...names, "self", `return ${signature.startsWith("async ") ? "async " : ""}function (${params}) {${body}};`);
    self[methodName(signature)] = (...args) => make(...names.map((n) => env[n]), self)(...args);
}

/** The few events a stand-in link and its requests give (as lib/reticulum's
 *  do: listeners in the order added, `once` for the next one only). */
class Events {
    constructor() { this._listeners = new Map(); }
    on(name, fn) {
        this._listeners.set(name, [...(this._listeners.get(name) ?? []), fn]);
        return () => this.off(name, fn);
    }
    once(name, fn) {
        const off = this.on(name, (...args) => { off(); fn(...args); });
        return off;
    }
    off(name, fn) { this._listeners.set(name, (this._listeners.get(name) ?? []).filter((f) => f !== fn)); }
    emit(name, ...args) { for (const fn of this._listeners.get(name) ?? []) fn(...args); }
}

/** What each Distro Sync carried, opened with the key of the distro it is
 *  for (its first 16 bytes), by the sealed bytes (hex). A message is opened
 *  when it is sealed (the device's sealForSync), so a test reads it at once. */
const OPENED = new Map();

/**
 * One device: its own identity and storage, the shipped methods, and, when
 * `distro` is given, that distro held. `ownName` is its Channel Display
 * Name. RFed is played at the seams (see the header). rfed.link is a
 * stand-in (rfedLink below), up from the start with the node's hello
 * accepted, unless `linkUp` is false; `establish()` brings a new one up, as
 * the run after its hello sends what is owed on it (_runAfterHello:
 * _sendDistroOutbox(link, "hello")); `closeLink()` takes the current one
 * down, as its "closed" listener (_ensureRfedLink) cuts what waits on it;
 * `link.state = LinkState.STALE` makes it STALE, and `recover()` brings it
 * back, as its "active" listener flushes. The node answers each Distro Sync
 * sent as one packet `[true]` at once (`proofs: "auto"`), and otherwise when
 * the test says (`prove()`, `answer()`, `fail()`; a request Resource, one
 * over `linkLimits.mdu`, is held by the node once the test says so,
 * `delivered()`), and a post's /channel/publish with `node.publish` (null:
 * not yet). What goes through _rfedRequest (subscribe, unsubscribe, the
 * pulls) is answered at once; `holdUnsubscribe` keeps each
 * /channel/unsubscribe unanswered until `release()`. The exchange is up
 * unless `exchange.down` says it is: a request sent while it is down is
 * refused, nothing of it sent (PostInterface: the send fails at once,
 * `no-interface`), heard on a later task as lib/reticulum's failures are;
 * `exchangeBack()` is its return, as _followExchange's "up" after a "down"
 * runs it (James, 2026-10-06). `reportLost()` is the exchange's report that
 * packets it took were lost (PostInterface "lost"). joinChannel and
 * leaveChannel resolve once the C they owe the distro is owed: the page
 * packs and seals it after the action itself (lib/lxmf, lib/distro_sync.js
 * are asynchronous). A page reload is a second device() on the same `me`
 * and `storage`.
 */
async function device(distro, { label = "device", ownName = null, holdUnsubscribe = false, proofs = "auto",
    linkUp = true, me = null, storage = memoryStorage() } = {}) {
    me ??= await Identity.create();
    const { sGet, sSet } = storage;
    const names = { get: sGet, set: sSet };
    const events = [];
    const ui = [];
    const contacts = new Set();
    const rows = new Map();     // ContactStore's rows, by address
    const Harness = {
        event: (kind, detail) => events.push({ kind, detail }),
        error: (where, e) => events.push({ kind: "error", detail: { where, message: e?.message ?? String(e) } }),
    };
    const ChannelStore = build("ChannelStore", { sGet, sSet, channelHash });
    ChannelStore.init();
    const ChannelMsgStore = build("ChannelMsgStore", { sGet, sSet });
    const DistroSeen = build("DistroSeen", { sGet, sSet });
    DistroSeen.init();
    const DistroManager = { has: false, identity: null, lxmfDeliveryHash: null, pubKey: null };
    // Every distro this device held, by its address: a Distro Sync's
    // message is opened with its own distro's key (opened()).
    const heldDistros = new Map();
    const hold = (identity) => {
        if (identity) heldDistros.set(lxmfHash(identity), identity);
        Object.assign(DistroManager, identity
            ? { has: true, identity, lxmfDeliveryHash: lxmfHash(identity), pubKey: toHex(identity.publicKey) }
            : { has: false, identity: null, lxmfDeliveryHash: null, pubKey: null });
    };
    hold(distro);
    const logged = [];      // the error and warn lines of the shipped code
    const log = {
        log() {},
        warn: (...args) => logged.push(["warn", args.join(" ")]),
        error: (...args) => logged.push(["error", args.join(" ")]),
    };
    /** The LXMF message a Distro Sync carried for its distro (the address,
     *  then the part encrypted to it), as that distro's devices read it:
     *  null for a distro this device never held, undefined while it is not
     *  opened yet (learnSealed). */
    const opened = (sealed) => {
        const bytes = Buffer.from(sealed);
        if (!heldDistros.has(bytes.subarray(0, 16).toString("hex"))) return null;
        return OPENED.get(bytes.toString("hex"));
    };
    /** Open `sealed` with the key of the distro it is for, and keep it (OPENED). */
    const learnSealed = async (sealed) => {
        const bytes = Buffer.from(sealed);
        const key = bytes.toString("hex");
        if (OPENED.has(key)) return OPENED.get(key);
        const holder = heldDistros.get(bytes.subarray(0, 16).toString("hex"));
        if (!holder) return null;
        const part = await holder.decrypt(bytes.subarray(16));
        const packed = part ? Buffer.concat([bytes.subarray(0, 16), Buffer.from(part.plaintext)]) : null;
        OPENED.set(key, packed);
        return packed;
    };
    const env = {
        Buffer, msgpack, toHex, fromHex, Rfed, Identity, LinkState, console: log, sGet, sSet,
        Field, Validity, PayloadRefused, StampMaker, isDeliveryNotification, notificationTicketOf,
        packMessage: tracked(packMessage), readMessage: tracked(readMessage), validityOf: tracked(validityOf),
        receivedRecord: tracked(receivedRecord), addressHexOf, sha256, reactionField, setSentHash, DISTRO_SENT_TYPE,
        distroSentCopyFromFields, distroControlType, sentHashFromFields, isRefusal, refuseAsPython,
        readChannelSync, readGroupSync, groupEntriesOfPayload,
        DISTRO_ATTACHMENT_PLACEHOLDER: constValue("DISTRO_ATTACHMENT_PLACEHOLDER"),
        IdMgr: { has: true, id: me, hash: me.hashHex },
        DistroManager, DistroSeen, Harness, ActiveTab: { held: true },
        // A row per address this device keeps, hidden (keep), with the key a post gave it.
        ContactStore: {
            keep: (h) => {
                contacts.add(h);
                if (!rows.has(h)) rows.set(h, { publicKey: null });
                return rows.get(h);
            },
            get: (h) => rows.get(h) ?? null, _save() {}, touch() {}, acceptMessageName() {},
        },
        MsgStore: { add: () => assert.fail("no direct message here"), get: () => [] },
        // No ratchet is kept for a poster here (PeerRatchets, _rememberLxmfKey).
        PeerRatchets: { load: () => null },
        ChannelStore, ChannelMsgStore,
        ChannelSenderNamesStore: new ChannelSenderNames(names), ChannelPostNamesStore: new ChannelPostNames(names),
        ChannelMembershipStore: new ChannelMembership(names), KnownSiblingsStore: new KnownSiblings(names),
        DistroOutboxStore: new DistroOutbox(names), channelSyncEntryId, sentCopyEntryId,
        // Sealed as the page seals it, and opened then as D's devices open it (opened()).
        sealForSync: (identity, packed) => track((async () => {
            const result = await sealForSync(identity, packed);
            await learnSealed(result.sealed);
            return result;
        })()),
        channelHash: tracked(channelHash), channelLxmPack: tracked(channelLxmPack), channelLxmUnpack: tracked(channelLxmUnpack),
        channelSyncFields, channelSyncDisposition, CHANNEL_PUBLISH_PATH, OwnNames: { channel: ownName },
        ownLxmfDestinationHash: () => lxmfHash(me), sentTimeMs,
    };
    const links = [];       // every rfed.link this device had, oldest first
    const syncs = [];       // each Distro Sync this device sent, oldest first (rfedLink)
    const proofKeys = [];   // their request ids (hex): what prove() answers
    const uploads = [];     // the LXMF message each of them carried, as its distro's devices open it
    const stamps = [];      // what each Distro Sync's stamp was made over, and at what worth
    const requests = [];    // [path, data] of each request rfed answered through _rfedRequest, in order
    const published = [];   // each post's wire form, channel | post, from its /channel/publish
    const pathRequests = [];    // the addresses this device asked the network for: an announce it wants
    const registrations = [];   // each registration under the distro the page asked for (_registerDistro)
    const held = [];
    const waiting = [];     // what waits for rfed.link to come up (_rfedLinkFor)
    // The §1 watch's timers, run by the test (fireTimers), never by a clock.
    const timers = [];
    const exchange = { down: false };
    const refused = [];     // what the exchange refused while it was down: nothing of it was sent
    /** What decides a request's form: one over `mdu` bytes goes as a request
     *  Resource (lib/reticulum decides, RETICULUM_BEHAVIOUR.md §9.1). */
    const linkLimits = { mdu: 100_000 };
    /** What the node answers a post's /channel/publish (null: it has not
     *  answered) and a hello on a link the shipped _ensureRfedLink made (it
     *  lists nothing), and the pages /distro/pull and /channel/pull bring,
     *  in turn (then an empty page). */
    const node = { publish: [true], hello: [true, [], [], [], [], 0, null], distroPages: [], channelPages: [] };
    const conclude = (request, how, value) => {
        if (request.answered) return false;
        request.answered = how;
        request.state = how === "answered" ? "answered" : "failed";
        if (how === "answered") {
            // As the link reads a response: the data decoded from its msgpack.
            const raw = msgpack.encode(value);
            request.resolve({ data: msgpack.decode(raw), raw, request });
        } else {
            request.reject(value);
        }
        return true;
    };
    /** The node's answer `value` to `request` (true when it was still waiting). */
    const answer = (request, value) => conclude(request, "answered", value);
    /** `request` fails by its own events, `why` (true when it was still waiting). */
    const fail = (request, why) => conclude(request, "failed", new ReticulumError("failed", why));
    /** The node holds `request`: its "delivered", once (lib/reticulum
     *  PendingRequest). A request packet is delivered as it is handed on; a
     *  request Resource once the node has proved it, which the test says. */
    const delivered = (request) => {
        if (request.delivered || request.answered) return;
        request.delivered = true;
        request.state = "delivered";
        request.upload?.resolve();
        request.emit("delivered", request);
    };
    let sentCount = 0;
    /**
     * A request on the stand-in rfed.link `link` (lib/reticulum Link.request,
     * as the shipped code uses it): given at once; a packet, whose id is its
     * truncated hash and whose `packetHash` (bytes) is what the exchange's
     * loss report names, or a request Resource over the MDU, whose id is the
     * request's and whose `upload` is its Resource (`done` settles when the
     * node has proved it); its "delivered" and its `response` come on later
     * tasks, as the library's do.
     */
    const sendRequest = (link, path, data, options = {}) => {
        const bytes = Buffer.from(data instanceof msgpack.Raw ? data.bytes : msgpack.encode(data));
        const value = Rfed.decode(bytes);
        const resource = bytes.length > linkLimits.mdu;
        const packetHash = Buffer.from(sha256(Buffer.concat([Buffer.from(`${label}:${link.name}:${++sentCount}:`), bytes])));
        const request = Object.assign(new Events(), {
            link, path, bytes, value, resource, options, answered: false, delivered: false, state: "sent",
            sentAs: resource ? "resource" : "packet",
            id: (resource ? Buffer.from(truncatedHash(bytes)) : packetHash.subarray(0, 16)).toString("hex"),
            packetHash: resource ? null : packetHash,
        });
        request.idHex = request.id;
        request.response = new Promise((resolve, reject) => { request.resolve = resolve; request.reject = reject; });
        request.response.catch(() => {});
        if (resource) {
            request.upload = {};
            request.upload.done = new Promise((resolve, reject) => Object.assign(request.upload, { resolve, reject }));
            request.upload.done.catch(() => {});
        }
        link.requests.push(request);
        if (link.state === LinkState.CLOSED) {
            queueMicrotask(() => conclude(request, "failed", new ReticulumError("closed", "the link is closed; nothing was sent")));
            return request;
        }
        if (path === Rfed.PATH.DISTRO_SYNC) {
            // /distro/sync bin: the mark, the message for the distro, the stamp (RFed.md §5.5).
            const v = Buffer.from(value);
            const sealed = v.subarray(Rfed.SYNC_MARK.length, v.length - 32);
            Object.assign(request, { mark: v.subarray(0, Rfed.SYNC_MARK.length), sealed, stamp: v.subarray(v.length - 32), packed: opened(sealed) });
        }
        if (exchange.down) {
            // Refused: nothing of it was sent, and the send says so (a
            // Resource's own failure says why its request failed).
            refused.push(request);
            const refusal = new ReticulumError("no-interface", "the exchange with the PHP node is down");
            queueMicrotask(() => {
                if (!resource) return conclude(request, "failed", refusal);
                request.upload.reject(refusal);
                return conclude(request, "failed", new ReticulumError("failed", `the request could not be delivered: ${refusal.message}`));
            });
            return request;
        }
        if (path === Rfed.PATH.DISTRO_SYNC) {
            link.syncs.push(request);
            syncs.push(request);
            proofKeys.push(request.id);
            const at = uploads.push(request.packed) - 1;
            if (request.packed === undefined) {
                // Sealed elsewhere than this page's sealForSync: opened now.
                track(learnSealed(request.sealed).then((packed) => { request.packed = packed; uploads[at] = packed; }));
            }
        } else if (path === CHANNEL_PUBLISH_PATH) {
            published.push(Buffer.concat([value[0], value[1]]));
        }
        if (!resource) {
            const auto = path === Rfed.PATH.DISTRO_SYNC ? (proofs === "auto" ? [true] : null)
                : path === CHANNEL_PUBLISH_PATH ? node.publish : path === Rfed.PATH.HELLO ? node.hello : [true];
            queueMicrotask(() => {
                delivered(request);
                if (auto) queueMicrotask(() => answer(request, auto));
            });
        }
        return request;
    };
    /**
     * A stand-in rfed.link (lib/reticulum's Link, as the shipped code uses
     * it): `state`, request() (above), handle() for the node's pushes,
     * identify(), close() and its "closed". Each rfed.link answers the
     * node's pushes as the page has it answer them (_servePushes); a link
     * the shipped _ensureRfedLink opens (`shipped`) is given them there.
     */
    const rfedLink = (name, { shipped = false } = {}) => {
        const link = Object.assign(new Events(), {
            name, shipped, state: LinkState.ACTIVE, rtt: 0.04, closeReason: null, identified: null,
            idHex: toHex(sha256(Buffer.from(`${label}:${name}`))).slice(0, 32),
            requests: [],   // every request sent on it, oldest first
            syncs: [],      // its Distro Syncs
            handlers: new Map(),    // the paths it answers the node on, and how
            request: (path, data, options) => sendRequest(link, path, data, options),
            handle(path, handler) {
                if (handler === null) link.handlers.delete(path);
                else link.handlers.set(path, handler);
                return Promise.resolve();
            },
            identify(identity) {
                link.identified = identity;
                return Promise.resolve();
            },
            close() {
                closed(link, { code: "closed", reason: "closed by this end", byThisEnd: true });
                return Promise.resolve();
            },
        });
        if (!shipped) self._servePushes(link);
        return link;
    };
    /**
     * `link` closes: it fails each request still waiting for its answer, and
     * then says "closed" (lib/reticulum Link), which rfed.link's "closed"
     * listener (_ensureRfedLink) takes as below: no answer to a Distro Sync
     * on it can come now. A link the shipped _ensureRfedLink made
     * (shippedRfedLinks) is taken by that listener itself.
     */
    const closed = (link, reason) => {
        if (link.state === LinkState.CLOSED) return;
        link.state = LinkState.CLOSED;
        link.closeReason = reason;
        for (const request of link.requests) conclude(request, "failed", new ReticulumError("closed", `the link closed: ${reason.reason}`));
        link.emit("closed", reason);
        if (link.shipped) return;
        if (self._rfedLinks.get("link") === link) self._rfedLinks.delete("link");
        if (self._rfedHello?.link === link) self._rfedHello = null;
        self._distroUploads.cut("rfed.link closed before the node answered it", link);
        self._rfedSubscriptionPromises.clear();
    };
    /** The node's `[true]` to the Distro Sync `key` (the newest when none is
     *  named): true when that request was still waiting for its answer. */
    const prove = (key = proofKeys.at(-1)) => {
        const request = syncs.find((s) => s.id === key);
        return !!request && answer(request, [true]);
    };
    /**
     * The exchange's report that packets it took will never leave, or were
     * lost (PostInterface "lost", RETICULUM_BEHAVIOUR.md §5.7), each named by
     * its packet hash (bytes or hex) or by its request's id: lib/reticulum
     * fails each request packet named that it handed on and that still waits
     * for its answer, `lost`, with `unsent` for one that never left the
     * device, unless its sender asked it not to (failOnLost false); the page
     * hears the report, the packets' full hashes in hex (_onPacketsLost).
     */
    const reportLost = ({ packetHashes = [], reason = "the exchange failed", unsent = [] }) => {
        const hexOf = (h) => (typeof h === "string" ? h : toHex(h));
        const all = links.flatMap((link) => link.requests);
        const never = new Set(unsent.map(hexOf));
        const hashes = [];
        const neverLeft = [];
        for (const named of packetHashes.map(hexOf)) {
            const request = all.find((r) => (r.packetHash && toHex(r.packetHash) === named) || r.id === named);
            const hash = request?.packetHash ? toHex(request.packetHash) : named;
            const left = !never.has(named) && !never.has(hash);
            hashes.push(hash);
            if (!left) neverLeft.push(hash);
            if (!request || request.resource || request.state !== "delivered" || request.options.failOnLost === false) continue;
            conclude(request, "failed", Object.assign(
                new ReticulumError("lost", left ? "the request packet was reported lost" : "the request packet never left"), { unsent: !left }));
        }
        self._onPacketsLost({ hashes, reason, unsent: neverLeft });
    };
    /** What the page holds of its endpoint here (lib/reticulum Endpoint):
     *  path requests, the keys it knows (those the page handed it,
     *  remember()), its links (the lib/lxmf ones: none), and rfed.link as the
     *  shipped _ensureRfedLink opens it (shippedRfedLinks), PENDING until the
     *  test brings it up. */
    const remembered = new Map();   // the keys the page handed the endpoint, by address
    const endpoint = {
        requestPath: async (hash) => { pathRequests.push(toHex(hash)); },
        known: (hash) => remembered.get(toHex(hash)) ?? null,
        remember: ({ publicKey, name }) => track((async () => {
            const known = { hashHex: addressHexOf(publicKey, name), identity: await Identity.fromPublicKey(Uint8Array.from(publicKey)) };
            remembered.set(known.hashHex, known);
            return known;
        })()),
        links: () => [],
        stop() {},
        openLink: (hash, options) => {
            const link = rfedLink(`link${links.length + 1}`, { shipped: true });
            Object.assign(link, { state: LinkState.PENDING, openedTo: toHex(hash), options });
            links.push(link);
            return link;
        },
    };
    const self = {
        ...withoutBackup(),
        ownHash: lxmfHash(me),
        _cfg: { rfedNodeHash: RFED },
        _endpoint: endpoint,
        _pathAskedAt: new Map(),
        _rfedLinks: new Map(), _rfedReopenArmed: new Set(["link"]), _rfedHello: null, _rfedNode: null, _rfedLxmfTerms: { ...TERMS },
        _rfedSubscriptionPromises: new Map(), _rfedUnsubscribes: new Map(), _rfedOpenedChannelHashes: new Set(),
        _rfedPullState: new Map(), _rfedLinkGeneration: 1,
        _pendingTickets: new Map(), _pendingTimeouts: new Map(), _lossWatch: new Map(), _liveSends: new Set(),
        _distroUploads: new DistroUploads({
            now: () => Date.now(), log,
            setTimer: (fn, ms) => { const timer = { fn, ms, cleared: false }; timers.push(timer); return timer; },
            clearTimer: (timer) => { timer.cleared = true; },
        }),
        _distroBlobs: Promise.resolve(),
        _onMsg: [(m, peer) => ui.push({ kind: m?.kind ?? null, synced: m?.synced ?? null, peer })],
        _channelPublishes: new ChannelPublishes(), _rfedSendChain: Promise.resolve(), channelOnScreen: () => null,
        // RFed answers each request made through _rfedRequest at once: a
        // subscribe or unsubscribe `[true]`, a pull its next page.
        _rfedRequest: async (path, packed) => {
            requests.push([path, Rfed.decode(packed)]);
            if (path === Rfed.PATH.CHANNEL_UNSUBSCRIBE && holdUnsubscribe) await new Promise((resolve) => held.push(resolve));
            if (path === Rfed.PATH.DISTRO_PULL) return node.distroPages.shift() ?? [true, [], false];
            if (path === Rfed.PATH.CHANNEL_PULL) return node.channelPages.shift() ?? [true, [], false];
            return [true];
        },
        // The link a post goes on: the one that is up, or the next to come up.
        _rfedLinkFor: async () => self._rfedCarrier() ?? new Promise((resolve) => waiting.push(resolve)),
        openChannel: async () => {},
        // Hearing from home is the backup's matter (RFed.md §7), not this file's.
        _heardOn() {},
        _distroOutboxInFlight: new Map(), _propComingUps: 0, _distroUnproved: new UnprovedUploads(),
        // LXMF's stamper, played: a build yields here, as a stamp does.
        _computePropagationStamp: async (material, target) => {
            stamps.push({ material: Buffer.from(material), target });
            return stampOf(material);
        },
        _exchangeIsDown: () => false,
        _registerDistro: async () => { registrations.push(DistroManager.lxmfDeliveryHash); return true; },
    };
    // As the node's lxmf.propagation announce leaves them (_rfedLxmfTerms, and kept for the node).
    sSet("rfedLxmfTerms", { node: RFED, ...TERMS });
    install(self, env, [
        "sendingIdentity()",
        "async sendChannelMessage(channelName, content)",
        "async _publishChannelPost(channelName, outMsg, poster, { again = false } = {})",
        "_setChannelPostStatus(channelName, msgId, status)",
        "async _handleChannelPacket(packetData)",
        "_servePushes(link)",
        "_onRfedLinkPush(link, path, data)",
        "async joinChannel(channelName)",
        "async leaveChannel(channelName)",
        "_leaveChannelHere(ch, synced = false)",
        "_ensureChannelSubscribed(channel)",
        "async _subscribeChannel(channelName, rfedNodeHash)",
        "async _unsubscribeChannel(channelName, rfedNodeHash)",
        "async _rfedAsk(path, packedValue)",
        "_rfedRefusalClosesLink(read, what)",
        "_closeRefusedRfedLink(key, what)",
        "_rfedPostCost()",
        "_askRfedAnnounce(why)",
        "_syncChannelMembership(op, ch)",
        "_sendDistroChannelSync(op, ch, atMs)",
        "async _sendDistroSentCopy(recipientHex, title, content, sent = null)",
        "async _sealForDistroSync(packed, label)",
        "_oweDistro(entry)",
        "_rfedCarrier()",
        "async _sendDistroOutbox(link, trigger)",
        "_distroAttemptOpen(entry, link)",
        "_unprovedSince(entry, comingUp)",
        "async _uploadOwed(link, entry, comingUp = null)",
        "_stillOwed(entry)",
        "_dropMembershipOwedToOtherDistros()",
        "_distroOwedOutcome(entry, how, error)",
        "async _sendDistroNeverLeft(trigger)",
        "_distroOwedNeverLeft(entry, error)",
        "async _buildDistroSync(entry, distroKey)",
        "_distroSealed(entry, distroKey)",
        "_askRfedPropagationAnnounce(why)",
        "_uploadForDistro(link, syncData, entry)",
        "_onDistroSyncRefused(entry, read)",
        "_handleDistroBlob(distroHash, blob)",
        "async _handleDistroBlobNow(distroHash, blob)",
        "async _recordOfRead(message, method)",
        "_recordOf(event)",
        "async _identityFor(sourceHex)",
        "_knownIdentity(sourceHex)",
        "_requestKeptWhenLost(link, path, data, options, heardLost)",
        "async _handleDistroChannelSync(marker, facts)",
        "_learnDistroSibling(d, by, what)",
    ]);
    for (const signature of [
        // Its own `channelHash` (a destructured local) is the import's name.
        "_applyDistroChannelSync(change, byHex)",
        "async _oweDistroMessage({ fields, title = \"\", content = \"\", label, entry })",
        "_onPacketsLost({ hashes = [], reason, unsent = [] })",
        "_requestPath(hex, what = hex.slice(0, 12))",
        "async _rememberLxmfKey(publicKey, endpoint = this._endpoint)",
    ]) installExact(self, env, signature);
    // The user's join and leave owe C once its packing and sealing end
    // (_sendDistroChannelSync does not wait for them): each resolves once
    // what it owes is owed, as when the page owed it within the action.
    const owing = new Set();
    const owe = self._oweDistroMessage;
    self._oweDistroMessage = (arg) => {
        const owed = owe(arg);
        owing.add(owed);
        const done = () => owing.delete(owed);
        owed.then(done, done);
        return owed;
    };
    for (const name of ["joinChannel", "leaveChannel"]) {
        const action = self[name];
        self[name] = async (...args) => {
            const result = await action(...args);
            await Promise.allSettled([...owing]);
            return result;
        };
    }
    /** A new rfed.link is up, the node's hello accepted on it: what is owed
     *  goes on it, as the run after that hello sends it (_runAfterHello). A
     *  connection that disconnect() stopped has a new endpoint by then. */
    const establish = async (name = `link${links.length + 1}`) => {
        self._endpoint ??= endpoint;
        const link = rfedLink(name);
        links.push(link);
        self._rfedLinks.set("link", link);
        waiting.splice(0).forEach((resolve) => resolve(link));
        await self._sendDistroOutbox(link, "hello");
        return link;
    };
    /** The current rfed.link closes, as its "closed" listener takes it. */
    const closeLink = (link = self._rfedLinks.get("link")) => {
        closed(link, { code: "closed", reason: "closed by the other end", byThisEnd: false });
        return link;
    };
    /** A STALE rfed.link heard from again: ACTIVE, and its "active"
     *  listener flushes what is owed on it (_ensureRfedLink). */
    const recover = async (link = self._rfedLinks.get("link")) => {
        link.state = LinkState.ACTIVE;
        if (self._rfedCarrier() === link) await self._sendDistroOutbox(link, "recovered");
    };
    /** The exchange answers again, as _followExchange's "up" after a "down" runs it: what never left the device goes. */
    const exchangeBack = async () => {
        exchange.down = false;
        await self._sendDistroNeverLeft("exchange back");
    };
    if (linkUp) {
        const link = rfedLink("link1");
        links.push(link);
        self._rfedLinks.set("link", link);
    }
    return {
        label, me, hash: lxmfHash(me), self, env, storage, ChannelStore, ChannelMsgStore, DistroManager, hold, node,
        links, syncs, proofKeys, uploads, stamps, requests, published, pathRequests, registrations,
        events, ui, contacts, logged, timers, prove, answer, fail, delivered, establish, closeLink, recover,
        exchange, refused, exchangeBack, opened, reportLost, linkLimits, endpoint,
        makeLink: rfedLink,
        /** The rfed.link this device has now (up or STALE), or null. */
        link: () => self._rfedLinks.get("link") ?? null,
        /** What this device still owes the distro (lib/distro_outbox.js). */
        owed: () => env.DistroOutboxStore.list().map((e) => (e.kind === "channel" ? [e.kind, e.op, e.name, e.at] : [e.kind, e.to])),
        sentEvents: () => events.filter((e) => e.kind === "distro-channel-sync-sent").map((e) => [e.detail.op, e.detail.channel]),
        /** Run the §1 watch's timers that are due and not cleared. */
        fireTimers: () => timers.splice(0).filter((timer) => !timer.cleared).forEach((timer) => timer.fn()),
        release: () => held.splice(0).forEach((resolve) => resolve()),
        channels: () => ChannelStore.getAll().map((c) => c.channelName).sort(),
        record: (name) => env.ChannelMembershipStore.get(chHex(name)),
        syncEvents: () => events.filter((e) => e.kind === "distro-channel-sync").map((e) => e.detail.result),
    };
}

/** The node pushes `data` on `path` to device `d` (RFed.md §3.4) on its
 *  rfed.link (a link of its own when none is up), as a request the link
 *  answers with the handler it has for the path (_servePushes): what `d`
 *  answers, as the node reads it, or null when it sends no answer. */
async function push(d, path, data) {
    const link = d.link() ?? d.makeLink("push");
    const handler = link.handlers.get(path);
    if (!handler) return null;
    const raw = msgpack.encode(data);
    const answer = await handler({
        path, data: msgpack.decode(raw), raw, requestId: new Uint8Array(16).fill(0xee), requestedAt: Date.now() / 1000,
        link, remoteIdentity: null,
    });
    return answer === undefined ? null : msgpack.decode(msgpack.encode(answer));
}

/** RFed's distro fan-out of one LXMF packing to `devices`, in that order:
 *  each gets the message as LXMF uploads it for D, [D | D-encrypted(src |
 *  sig | payload)], pushed as /lxmf/delivery. Returns what each answered. */
async function fanOut(distro, packed, devices) {
    const D = Buffer.from(lxmfHash(distro), "hex");
    const message = Buffer.concat([D, Buffer.from(await distro.encrypt(Buffer.from(packed).subarray(16)))]);
    const answers = [];
    for (const d of devices) answers.push(await push(d, Rfed.PATH.LXMF_DELIVERY, message));
    return answers;
}

/** RFed's channel fan-out of a post, in its wire form channel | post, to
 *  `devices`: each gets /channel/delivery [channel, post]. */
async function deliver(wire, devices) {
    const answers = [];
    for (const d of devices) answers.push(await push(d, Rfed.PATH.CHANNEL_DELIVERY, [wire.subarray(0, 16), wire.subarray(16)]));
    return answers;
}

/** A membership message as any client could build it: `fields` as given,
 *  source `source`'s address, signed by `signer`, to D. */
async function craftC(distro, { fields, source = distro, signer = source, timestampMs = Date.now(), content = "" }) {
    const message = await packMessage({
        source: signer,
        destinationHash: fromHex(lxmfHash(distro)),
        sourceHash: fromHex(lxmfHash(source)),
        timestamp: timestampMs / 1000,
        title: "",
        content,
        fields,
    });
    return Buffer.from(message.packed);
}

/** The raw msgpack heads of a packed LXMF message's fields, by key. */
function rawFields(packed) {
    const b = Buffer.from(packed).subarray(96);
    const top = readHead(b, 0);
    let pos = top.end;
    for (let i = 0; i < 3; i++) pos = skipValue(b, pos);
    const map = readHead(b, pos);
    pos = map.end;
    const out = new Map();
    for (let i = 0; i < map.count; i++) {
        const key = readHead(b, pos);
        pos = skipValue(b, pos);
        out.set(key.int, { at: pos, head: readHead(b, pos), bytes: b.subarray(pos, skipValue(b, pos)) });
        pos = skipValue(b, pos);
    }
    return out;
}

// ═════════════════════════════════════════════════════════════════════════
//  lib/channel_sync.js — the membership message's form and rules 4 and 5
// ═════════════════════════════════════════════════════════════════════════

test("C's fields: an empty 0x0C, the type, [op, name, at_ms] as a native array with an integer time, the sending device", async () => {
    const device = "AB".repeat(16);
    const fields = channelSyncFields("join", "public.tea", 1_790_000_000_123, device);
    assert.deepEqual([...fields.keys()], [0x0C, 0xFB, 0xFC, 0xFD]);
    const packed = Buffer.from(msgpack.encode(fields));
    // The bytes: an empty bin, a str, an array of three, a str.
    const b = packed;
    const heads = [];
    let pos = readHead(b, 0).end;
    for (let i = 0; i < 4; i++) {
        const key = readHead(b, pos);
        pos = skipValue(b, pos);
        heads.push([key.int, readHead(b, pos)]);
        pos = skipValue(b, pos);
    }
    const [ticket, type, data, meta] = heads.map(([, h]) => h);
    assert.deepEqual([ticket.kind, ticket.raw.length], ["bin", 0], "0x0C an empty bin (c4 00), never nil or a str");
    assert.deepEqual([type.kind, Buffer.from(type.raw).toString()], ["str", DISTRO_CHANNEL_TYPE]);
    assert.deepEqual([data.kind, data.count], ["array", 3], "0xFC a native array, never a bin of packed msgpack");
    let p = data.end;
    const op = readHead(b, p); p = skipValue(b, p);
    const name = readHead(b, p); p = skipValue(b, p);
    const at = readHead(b, p);
    assert.deepEqual([op.kind, Buffer.from(op.raw).toString(), name.kind, Buffer.from(name.raw).toString()], ["str", "join", "str", "public.tea"]);
    assert.deepEqual([at.kind, at.int], ["int", 1_790_000_000_123], "at_ms an integer: a JS number above 32 bits would go as a float 64");
    assert.deepEqual([meta.kind, Buffer.from(meta.raw).toString()], ["str", device.toLowerCase()]);
    for (const [args, why] of [[["rejoin", "public.x", 1, device], "op"], [["join", "", 1, device], "name"],
        [["join", "public.x", -1, device], "negative at_ms"], [["join", "public.x", 1.5, device], "fractional at_ms"],
        [["join", "public.x", 1, "nope"], "device address"]]) {
        assert.throws(() => channelSyncFields(...args), Error, why);
    }
});

test("readChannelSync: a usable marker, from str or bin, with any integer width; elements after the third ignored", async () => {
    const enc = (s) => new TextEncoder().encode(s);
    const payload = (fields) => Buffer.from(msgpack.encode([1.5, Buffer.alloc(0), Buffer.alloc(0), fields]));
    const by = "cd".repeat(16);
    assert.deepEqual(readChannelSync(payload(channelSyncFields("leave", "4cdc4115.tea", 42, by))),
        { byHex: by, sync: { op: "leave", name: "4cdc4115.tea", atMs: 42 }, problem: null });
    const bin = new Map([[0xFB, enc(DISTRO_CHANNEL_TYPE)], [0xFC, [enc("join"), enc("public.tea"), 7, "extra"]], [0xFD, enc(by.toUpperCase())]]);
    assert.deepEqual(readChannelSync(payload(bin)), { byHex: by, sync: { op: "join", name: "public.tea", atMs: 7 }, problem: null });
    const noMeta = new Map([[0xFB, DISTRO_CHANNEL_TYPE], [0xFC, ["join", "public.tea", 2n ** 40n]]]);
    assert.deepEqual(readChannelSync(payload(noMeta)), { byHex: "", sync: { op: "join", name: "public.tea", atMs: 2 ** 40 }, problem: null });
});

test("readChannelSync: no marker for other types and other shapes; an unusable 0xFC is a marker with no change", async () => {
    const payload = (fields) => Buffer.from(msgpack.encode([1.5, Buffer.alloc(0), Buffer.alloc(0), fields]));
    assert.equal(readChannelSync(payload(new Map([[0xFB, "rfed.distro.sent"], [0xFC, ["join", "public.x", 1]]]))), null);
    assert.equal(readChannelSync(payload(new Map([[0xFC, ["join", "public.x", 1]]]))), null);
    assert.equal(readChannelSync(payload(new Map())), null);
    assert.equal(readChannelSync(Buffer.from(msgpack.encode([1.5, Buffer.alloc(0), Buffer.alloc(0)]))), null);
    assert.equal(readChannelSync(Buffer.from([0xc1])), null);
    assert.equal(readChannelSync("not bytes"), null);

    const unusable = (data, why) => {
        const r = readChannelSync(payload(new Map([[0xFB, DISTRO_CHANNEL_TYPE], [0xFC, data], [0xFD, "ee".repeat(16)]])));
        assert.equal(r.sync, null, why);
        assert.equal(r.byHex, "ee".repeat(16), why);
        assert.equal(typeof r.problem, "string", why);
    };
    // CHECK_THESE_THINGS_FIRST.md §11: the array packed and wrapped in a bin.
    unusable(Buffer.from(msgpack.encode(["join", "public.x", 1])), "0xFC as a bin holding packed msgpack");
    unusable(Date.now(), "a scalar 0xFC");
    unusable(["join", "public.x"], "two elements");
    unusable(["rejoin", "public.x", 1], "an op that is neither join nor leave");
    unusable([1, "public.x", 1], "an op that is not text");
    unusable(["join", "", 1], "an empty name");
    unusable(["join", Buffer.from([0xff, 0xfe]), 1], "a name that is not UTF-8");
    unusable(["join", "public.x", -5], "a negative at_ms");
    // The old packer wrote this ms time as a float 64 (cb): an integer to JS, a
    // float to LXMF-rust, which refuses it. Refused here too, from the bytes
    // (lib/reticulum's msgpack writes it so only when asked: float64).
    unusable(["join", "public.x", msgpack.float64(1_790_000_000_000)], "an at_ms sent as a float");
    unusable(["join", "public.x", 1.5], "a fractional at_ms");
    unusable(["join", "public.x", null], "a nil at_ms");
    assert.equal(readChannelSync(payload(new Map([[0xFB, DISTRO_CHANNEL_TYPE]]))).problem, "it carries no 0xFC");
});

/** A C payload whose at_ms is the 64-bit `value` (a BigInt) written as
 *  `type`: 0xd3 (int 64, as the web wrote it before the switch, still read)
 *  or 0xcf (uint 64, as the web writes it now, lib/reticulum's smallest form,
 *  and as rmpv and umsgpack write it: switch decision 2). The placeholder is
 *  written as uint 64. */
function payloadAt(value, type) {
    const placeholder = 0x7fff_ffff_ffff_ffffn;
    const fields = new Map([[0xFB, DISTRO_CHANNEL_TYPE], [0xFC, ["join", "public.tea", placeholder]], [0xFD, "cd".repeat(16)]]);
    const b = Buffer.from(msgpack.encode([1.5, Buffer.alloc(0), Buffer.alloc(0), fields]));
    const at = b.indexOf(Buffer.from("cf7fffffffffffffff", "hex"));
    assert.notEqual(at, -1);
    b[at] = type;
    b.writeBigUInt64BE(value, at + 1);
    return b;
}

test("readChannelSync: at_ms is an integer from 0 to 2^53 − 1 in any integer encoding; from 2^53 up it is no at_ms (§17.12 rule 4)", async () => {
    const INT64 = 0xd3, UINT64 = 0xcf;
    const atMs = (value, type) => readChannelSync(payloadAt(value, type));
    // The same value in int 64 (the old web's form) and in uint 64 (today's web's and a phone's) is one action.
    assert.deepEqual(atMs(1_790_000_000_123n, INT64), atMs(1_790_000_000_123n, UINT64));
    assert.equal(atMs(1_790_000_000_123n, UINT64).sync.atMs, 1_790_000_000_123, "uint 64, as rmpv writes it");
    assert.equal(atMs(2n ** 53n - 1n, UINT64).sync.atMs, 2 ** 53 - 1, "2^53 − 1 as uint 64");
    assert.equal(atMs(2n ** 53n - 1n, INT64).sync.atMs, 2 ** 53 - 1, "2^53 − 1 as int 64");
    // Review of a448e98: these were read, rounded (2^53 + 1 as 2^53), and
    // applied, where the phones keep them exact; a join at 2^53 + 1 and a
    // leave at 2^53 were then ordered one way here and the other there.
    for (const [value, type, why] of [[2n ** 53n, UINT64, "2^53 as uint 64"], [2n ** 53n + 1n, UINT64, "2^53 + 1 as uint 64"],
        [2n ** 53n, INT64, "2^53 as int 64"], [2n ** 53n + 1n, INT64, "2^53 + 1 as int 64"], [2n ** 64n - 1n, UINT64, "2^64 − 1"],
        [2n ** 64n - 1n, INT64, "−1 as int 64"]]) {
        const r = atMs(value, type);
        assert.deepEqual([r.sync, r.problem], [null, "its at_ms is not an integer from 0 to 2^53 − 1"], why);
    }
});

test("rule 4: a C whose at_ms is above 2^53 − 1 is dropped, whatever its encoding, and never applied", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const b = await device(distro);
    const typed = (at) => new Map([[0x0C, Buffer.alloc(0)], [0xFB, DISTRO_CHANNEL_TYPE], [0xFC, ["join", "public.tea", at]], [0xFD, "cc".repeat(16)]]);
    let ts = Date.now();
    assert.deepEqual(await fanOut(distro, await craftC(distro, { fields: typed(2n ** 53n + 1n), timestampMs: ++ts }), [b]), [NOT_KEPT]);
    assert.deepEqual(await fanOut(distro, await craftC(distro, { fields: typed(2n ** 63n + 5n), timestampMs: ++ts }), [b]), [NOT_KEPT], "uint 64");
    assert.deepEqual(b.channels(), []);
    assert.equal(b.record("public.tea"), null, "nothing recorded for rule 5 either");
    assert.deepEqual(b.events.filter((e) => e.kind === "distro-channel-sync").map((e) => e.detail.rule), [4, 4]);
    assert.deepEqual(await fanOut(distro, await craftC(distro, { fields: typed(2n ** 53n - 1n), timestampMs: ++ts }), [b]), [KEPT]);
    assert.deepEqual(b.channels(), ["public.tea"], "2^53 − 1 is applied");
});

test("joinNameAccepted: exactly the names the New Channel form joins", async () => {
    for (const ok of ["public.tea", "public.tea-time.2", "4cdc4115.nametest-096499", "0123456789abcdef.x", "public.café"]) {
        assert.equal(joinNameAccepted(ok), true, ok);
    }
    for (const no of ["public.Test", "Test", "My Channel", "public.", ".tea", "public..tea", "public.tea.", " public.tea",
        "public.tea ", "public.my channel", "PUBLIC.tea", "public.café", "", null, 7]) {
        assert.equal(joinNameAccepted(no), false, String(no));
    }
});

test("supersedes: a later time wins; at an equal time a leave replaces a join, never the other way", async () => {
    assert.equal(supersedes({ op: "join", atMs: 5 }, null), true);
    assert.equal(supersedes({ op: "join", atMs: 6 }, { op: "leave", at: 5 }), true);
    assert.equal(supersedes({ op: "leave", atMs: 4 }, { op: "join", at: 5 }), false);
    assert.equal(supersedes({ op: "leave", atMs: 5 }, { op: "join", at: 5 }), true);
    assert.equal(supersedes({ op: "join", atMs: 5 }, { op: "leave", at: 5 }), false);
    assert.equal(supersedes({ op: "join", atMs: 5 }, { op: "join", at: 5 }), false);
    assert.equal(supersedes({ op: "leave", atMs: 5 }, { op: "leave", at: 5 }), false);
});

test("the disposition takes rules 1-5 in order: the first that drops ends it", async () => {
    const own = "aa".repeat(16), other = "bb".repeat(16);
    const marker = (op, name, atMs, byHex = other) => ({ byHex, sync: { op, name, atMs }, problem: null });
    const facts = (extra = {}) => ({ fromDistro: true, signedByDistro: true, ownDeviceHex: own,
        channelHashOf: (n) => `hash:${n}`, recordOf: () => null, ...extra });
    assert.deepEqual(channelSyncDisposition(marker("join", "public.x", 1, own), facts({ fromDistro: false, signedByDistro: false })),
        { verdict: "drop", rule: 1, reason: "its source is not this device's distro" }, "rule 1 before rule 3");
    assert.equal(channelSyncDisposition(marker("join", "public.x", 1, own), facts({ signedByDistro: false })).rule, 2, "rule 2 before rule 3");
    assert.deepEqual(channelSyncDisposition({ byHex: own, sync: null, problem: "x" }, facts()), { verdict: "echo" }, "rule 3 before rule 4");
    assert.deepEqual(channelSyncDisposition({ byHex: other, sync: null, problem: "bad" }, facts()), { verdict: "drop", rule: 4, reason: "bad" });
    assert.equal(channelSyncDisposition(marker("join", "public.Test", 1), facts()).rule, 4, "a join held to the join rules");
    assert.deepEqual(channelSyncDisposition(marker("leave", "public.Test", 1), facts()),
        { verdict: "apply", op: "leave", name: "public.Test", atMs: 1, channelHash: "hash:public.Test" }, "a leave is not");
    const stale = channelSyncDisposition(marker("join", "public.x", 4), facts({ recordOf: (h) => (h === "hash:public.x" ? { op: "leave", at: 5 } : null) }));
    assert.equal(stale.verdict, "stale");
    assert.deepEqual(stale.recorded, { op: "leave", at: 5 });
});

test("ChannelMembership: the user's action is stamped after any record held, and the record persists", async () => {
    const storage = memoryStorage();
    const names = { get: storage.sGet, set: storage.sSet };
    const log = new ChannelMembership(names);
    assert.equal(log.stampLocal("c1", "join", 1000), 1000, "no record: the clock");
    assert.equal(log.stampLocal("c1", "leave", 2000), 2000, "a later clock");
    log.record("c1", "join", 9_000);
    assert.equal(log.stampLocal("c1", "leave", 2500), 9_001, "a clock behind the record: one more than it");
    assert.deepEqual(new ChannelMembership(names).get("c1"), { op: "leave", at: 9_001 }, "persisted");
    assert.equal(new ChannelMembership(names).get("c2"), null);
});

// ═════════════════════════════════════════════════════════════════════════
//  1. Posting identity: the distro signs; the device subscribes
// ═════════════════════════════════════════════════════════════════════════

test("a device holding a distro posts as the distro: source, prelude key and signature are D's; the record and the echo key too", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    const post = await a.self.sendChannelMessage(CH, "as the distro");
    const wire = a.published[0];
    // RFed.md §4.2: /channel/publish [channel, post, stamp or nil] on
    // rfed.link, the post's wire form split after its 16-byte channel.
    const hex = (v) => (v === null ? null : Buffer.from(v).toString("hex"));
    const [publish] = a.link().requests;
    assert.equal(publish.path, Rfed.PATH.CHANNEL_PUBLISH);
    assert.deepEqual(publish.value.map(hex), [chHex(CH), hex(wire.subarray(16)), null],
        "the channel, the post, and no stamp: the node asks none");
    const unpacked = await channelLxmUnpack(CH, wire);
    assert.equal(unpacked.sourceHash.toString("hex"), lxmfHash(distro), "the post's source is D");
    assert.equal(Buffer.from(unpacked.senderPubKey).toString("hex"), toHex(distro.publicKey), "D's key in the prelude");
    assert.equal(unpacked.signatureValidated, true, "signed by D (channelLxmUnpack checks it)");
    const [record] = a.ChannelMsgStore.get(CH).filter((m) => m.dir === "out");
    assert.deepEqual([record.srcHash, record.timestamp, record.status], [lxmfHash(distro), unpacked.tsMs, "sent"],
        "the record holds the post's identity: D and the timestamp it was packed with");
    assert.equal(post.id, record.id);
    // rfed's echo of it, pushed as /channel/delivery: dropped against the
    // record (in memory, then stored), and answered held.
    assert.deepEqual(await deliver(wire, [a]), [KEPT]);
    assert.equal(a.ChannelMsgStore.get(CH).filter((m) => m.dir !== "system").length, 1, "no second bubble");
    // The cost the node's announce gives (§2), or a VIP's own from its hello
    // (§3.2, 0: none asked), is what the post is stamped at.
    a.self._rfedNode = { cost: 2 };
    await a.self.sendChannelMessage(CH, "stamped");
    assert.equal(Buffer.from(a.link().requests[1].value[2]).length, 32, "a stamp at the announced cost");
    a.self._rfedHello = { link: a.link(), answer: { vipCost: 0 }, at: Date.now() };
    await a.self.sendChannelMessage(CH, "as a VIP");
    assert.equal(a.link().requests[2].value[2], null, "none for a VIP the node asks none of");
});

test("rfed's echo of a post as the distro, before rfed answers, makes it sent: the echo key is the posting identity's", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    a.node.publish = null;                  // rfed's answer has not come
    let outcome = null;
    a.self.sendChannelMessage(CH, "echoed first").then(() => { outcome = "sent"; }, (e) => { outcome = e.message; });
    await settle();
    assert.equal(outcome, null);
    assert.deepEqual(await deliver(a.published[0], [a]), [KEPT]);
    await settle();
    assert.equal(outcome, "sent", "the post's own publish is decided by the echo");
    assert.equal(a.ChannelMsgStore.get(CH).find((m) => m.dir === "out").status, "sent");
    assert.equal(a.ChannelMsgStore.get(CH).filter((m) => m.dir !== "system").length, 1);

    // The echo key gone from memory (the set keeps the last 1000 of 2000
    // once full) while the publish is still tracked: the stored post decides
    // it all the same, so it cannot be failed later by the request's budget.
    let second = null;
    Date.now = ((n) => () => n)(Date.now() + 1000);
    a.self.sendChannelMessage(CH, "echoed after a busy pull").then(() => { second = "sent"; }, (e) => { second = e.message; });
    await settle();
    a.self._chanSeenIds = new Set();
    assert.deepEqual(await deliver(a.published[1], [a]), [KEPT]);
    await settle();
    assert.equal(second, "sent");
    assert.equal(a.self._channelPublishes._posts.size, 0, "nothing left tracked");
});

test("without a distro the device posts as itself, and a distro taken up later makes the next post D's", async (t) => {
    const clock = fakeClock(t);
    const a = await device(null);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    await a.self.sendChannelMessage(CH, "as the device");
    assert.equal((await channelLxmUnpack(CH, a.published[0])).sourceHash.toString("hex"), a.hash);
    const distro = await Identity.create();
    a.hold(distro);
    clock.now += 1000;
    await a.self.sendChannelMessage(CH, "as the distro now");
    assert.equal((await channelLxmUnpack(CH, a.published[1])).sourceHash.toString("hex"), lxmfHash(distro));
});

// RFed version 3 keys a subscriber by the identity its rfed.link identified
// with (RFed.md §3.1, §4.1): the requests carry no key and no signature, so
// the device's own identify is what makes a subscription the device's.
test("subscribing and unsubscribing stay the device's: RFed keys a subscriber by the identity rfed.link identified with, the device's", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    const ch = a.ChannelStore.join(CH, RFED, chHex(CH));
    await a.self._ensureChannelSubscribed(ch);
    await a.self._leaveChannelHere(ch);
    const hex = (v) => (v instanceof Uint8Array ? Buffer.from(v).toString("hex") : v);
    assert.deepEqual(a.requests.map(([path, data]) => [path, Array.isArray(data) ? data.map(hex) : hex(data)]), [
        [Rfed.PATH.CHANNEL_SUBSCRIBE, [ch.channelHash, false]],
        [Rfed.PATH.CHANNEL_UNSUBSCRIBE, ch.channelHash],
    ], "[channel, wake false] and the channel: no key, no signature, no distro in them");
    // The link's identify is the device's identity only, never the
    // distro's or the posting identity, and so are the two requests.
    const establish = methodBody("_ensureRfedLink()");
    assert.match(establish, /link\.identify\(IdMgr\.id\)/);
    assert.doesNotMatch(establish, /DistroManager\.identity|sendingIdentity/);
    for (const sig of ["async _subscribeChannel(channelName, rfedNodeHash)", "async _unsubscribeChannel(channelName, rfedNodeHash)"]) {
        assert.doesNotMatch(methodBody(sig), /DistroManager|sendingIdentity/, sig);
    }
});

// ═════════════════════════════════════════════════════════════════════════
//  2. Own posts and deduplication
// ═════════════════════════════════════════════════════════════════════════

test("a sibling's post as the distro is the user's own: outgoing and sent, no contact row, not counted as a sender", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { ownName: "Ann" });
    const b = await device(distro);
    for (const d of [a, b]) d.ChannelStore.join(CH, RFED, chHex(CH));
    await a.self.sendChannelMessage(CH, "first, with my name");
    clock.now += 1000;
    const sibling = await channelLxmPack(CH, distro, "from the phone", DN.ABSENT, Date.now());
    assert.equal(await a.self._handleChannelPacket(sibling.wire), true);
    const posts = a.ChannelMsgStore.get(CH).filter((m) => m.dir !== "system");
    assert.deepEqual(posts.map((m) => [m.dir, m.content, m.status, m.srcHash, m.timestamp]), [
        ["out", "first, with my name", "sent", lxmfHash(distro), posts[0].timestamp],
        ["out", "from the phone", "sent", lxmfHash(distro), sibling.tsMs],
    ], "the user's bubble, \"sent\" (it came from RFed), never \"delivered\"");
    assert.equal(a.contacts.size, 0, "no contact row for the distro");
    assert.deepEqual(a.events.filter((e) => e.kind === "channel-own-post").map((e) => e.detail.via), ["distro"]);
    // §4.2 rule 2: a sibling is no new reader, so the next post does not
    // carry the name again.
    clock.now += 1000;
    await a.self.sendChannelMessage(CH, "second");
    assert.equal((await channelLxmUnpack(CH, a.published[1])).displayName.state, "absent");
    // The same post again (pushed, then pulled): stored once.
    assert.equal(await a.self._handleChannelPacket(sibling.wire), true);
    assert.equal(a.ChannelMsgStore.get(CH).filter((m) => m.content === "from the phone").length, 1);
});

test("a post this device signed with its own key before it held the distro is its own too; D's posts are another's once D is given up", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    const old = await channelLxmPack(CH, a.me, "from before the distro", DN.ABSENT, Date.now() - 5000);
    assert.equal(await a.self._handleChannelPacket(old.wire), true);
    assert.equal(a.ChannelMsgStore.held(CH, a.hash, old.tsMs)?.dir, "out", "this device's own address");
    a.hold(null);
    const later = await channelLxmPack(CH, distro, "D, after this device gave it up", DN.nameState("Dee"), Date.now());
    assert.equal(await a.self._handleChannelPacket(later.wire), true);
    const record = a.ChannelMsgStore.held(CH, lxmfHash(distro), later.tsMs);
    assert.deepEqual([record.dir, record.status], ["in", "delivered"], "another poster's");
    assert.ok(a.contacts.has(lxmfHash(distro)));
});

test("rfed's echo of an own post after a reload is dropped against the stored post, which it makes sent; never a second, incoming bubble", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    // The post went; the tab was reloaded before rfed answered.
    a.node.publish = null;
    a.self.sendChannelMessage(CH, "posted before the reload");
    await settle();
    assert.equal(a.published.length, 1);
    assert.equal(a.ChannelMsgStore.get(CH).find((m) => m.dir === "out").status, "sending");
    // The reload: this tab's memory is new, its storage is not.
    a.self._chanSeenIds = new Set();
    a.self._channelPublishes = new ChannelPublishes();
    clock.now += 60_000;
    // rfed's echo, deferred and pulled now: /channel/pull channel, a page
    // [true, [post, ...], more] whose posts come without their channel
    // (RFed.md §3.5, §4.4).
    install(a.self, a.env, ["async pullChannel(channelName)"]);
    a.node.channelPages.push([true, [a.published[0].subarray(16)], false]);
    assert.equal(await a.self.pullChannel(CH), false, "nothing more is queued");
    const [pullPath, pulled] = a.requests.at(-1);
    assert.deepEqual([pullPath, Buffer.from(pulled).toString("hex")], [Rfed.PATH.CHANNEL_PULL, chHex(CH)]);
    const posts = a.ChannelMsgStore.get(CH).filter((m) => m.dir !== "system");
    assert.deepEqual(posts.map((m) => [m.dir, m.status]), [["out", "sent"]], "one bubble, the user's, sent: RFed holds it");
    assert.ok(a.ui.some((e) => e.kind === null && e.peer === CH), "the bubble is told of its status");
});

// RFed.md §3.4: the device's answer to a push is the node's proof of
// delivery, so it says what happened (_onRfedLinkPush, lib/rfed.js
// answerPush): an echo dropped against its record is a post this device
// holds.
test("a /channel/delivery push is answered by what became of it: [true] for a post held, [false, \"failed\"] for one not kept, [false, \"invalid\"] for data not the standard's", async (t) => {
    fakeClock(t);
    const a = await device(null);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    const post = await channelLxmPack(CH, await Identity.create(), "hello", DN.ABSENT, Date.now() - 1000);
    assert.deepEqual(await deliver(post.wire, [a, a]), [KEPT, KEPT], "stored, then held already");
    const elsewhere = await channelLxmPack("public.elsewhere", await Identity.create(), "not here", DN.ABSENT, Date.now());
    assert.deepEqual(await deliver(elsewhere.wire, [a]), [NOT_KEPT], "a channel this device has not joined");
    assert.deepEqual(await push(a, Rfed.PATH.CHANNEL_DELIVERY, [post.wire.subarray(0, 8), post.wire.subarray(16)]), Rfed.PUSH_INVALID, "a channel of 8 bytes");
    // Decision 1 (switch-tests/SWITCH_ANSWERS.md): a request on a path that is
    // no push gets no answer; the node's request times out (RFed.md §3.4).
    assert.equal(await push(a, "/delivery", post.wire), null, "no push of the standard's: no answer");
    assert.equal(a.ChannelMsgStore.get(CH).length, 1);
});

test("a stranger's post pulled again after a reload is stored once", async (t) => {
    fakeClock(t);
    const a = await device(null);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    const stranger = await Identity.create();
    const post = await channelLxmPack(CH, stranger, "hello", DN.ABSENT, Date.now() - 1000);
    assert.equal(await a.self._handleChannelPacket(post.wire), true);
    a.self._chanSeenIds = new Set();
    assert.equal(await a.self._handleChannelPacket(post.wire), true, "held");
    assert.equal(a.ChannelMsgStore.get(CH).length, 1);
});

test("ChannelMsgStore keeps one post per (source, timestamp), and two posts of this device never share one", async (t) => {
    const clock = fakeClock(t);
    const a = await device(null);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    const first = a.ChannelMsgStore.add(CH, { dir: "in", content: "x", status: "delivered", srcHash: "aa", timestamp: 5 });
    assert.equal(a.ChannelMsgStore.add(CH, { dir: "in", content: "x again", status: "delivered", srcHash: "aa", timestamp: 5 }).id, first.id);
    a.ChannelMsgStore.add(CH, { dir: "in", content: "y", status: "delivered", srcHash: "bb", timestamp: 5 });
    a.ChannelMsgStore.add(CH, { dir: "system", content: "You joined", status: "delivered" });
    a.ChannelMsgStore.add(CH, { dir: "system", content: "You joined", status: "delivered" });
    assert.deepEqual(a.ChannelMsgStore.get(CH).map((m) => m.content), ["x", "y", "You joined", "You joined"]);
    // Two posts in one millisecond: the second takes the next one.
    await Promise.all([a.self.sendChannelMessage(CH, "one"), a.self.sendChannelMessage(CH, "two")]);
    const ts = await Promise.all(a.published.map(async (w) => (await channelLxmUnpack(CH, w)).tsMs));
    assert.deepEqual(ts, [clock.now, clock.now + 1]);
    assert.deepEqual(a.ChannelMsgStore.get(CH).filter((m) => m.dir === "out").map((m) => [m.content, m.status]), [["one", "sent"], ["two", "sent"]]);
});

// The record's identity is the one the post is packed with (review of
// 69ff01e, 2026-10-03): ChannelMsgStore.add stamps its own Date.now() on a
// record that has none, which is another millisecond whenever the
// next-free-millisecond loop moved on or the clock did, and every other test
// here freezes the clock.

test("two posts in one millisecond, then a reload: rfed's echo of each is dropped against its record", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    await Promise.all([a.self.sendChannelMessage(CH, "one"), a.self.sendChannelMessage(CH, "two")]);
    assert.equal(a.published.length, 2);
    // The reload: memory is new, storage is not; rfed's echoes are pulled.
    a.self._chanSeenIds = new Set();
    a.self._channelPublishes = new ChannelPublishes();
    for (const wire of a.published) assert.equal(await a.self._handleChannelPacket(wire), true);
    const posts = a.ChannelMsgStore.get(CH).filter((m) => m.dir !== "system");
    assert.deepEqual(posts.map((m) => [m.content, m.dir, m.status]), [["one", "out", "sent"], ["two", "out", "sent"]],
        "two bubbles, each the user's, sent");
});

test("with a clock that moves between reads, an own post's record keeps the timestamp it is packed with, and its echo after a reload is dropped", async (t) => {
    fakeClock(t, 1_790_000_000_000, { tick: true });
    const distro = await Identity.create();
    const a = await device(distro);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    await a.self.sendChannelMessage(CH, "one");
    const [record] = a.ChannelMsgStore.get(CH).filter((m) => m.dir === "out");
    assert.deepEqual([record.srcHash, record.timestamp], [lxmfHash(distro), (await channelLxmUnpack(CH, a.published[0])).tsMs]);
    a.self._chanSeenIds = new Set();
    a.self._channelPublishes = new ChannelPublishes();
    assert.equal(await a.self._handleChannelPacket(a.published[0]), true);
    assert.deepEqual(a.ChannelMsgStore.get(CH).filter((m) => m.dir !== "system").map((m) => [m.content, m.dir, m.status]),
        [["one", "out", "sent"]], "one bubble");
});

test("a post that fails with the exchange down takes an identity of its own, the next free millisecond, and keeps it", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    a.ChannelStore.join(CH, RFED, chHex(CH));
    await a.self.sendChannelMessage(CH, "sent");
    a.self._exchangeIsDown = () => true;
    await a.self.sendChannelMessage(CH, "failed");
    a.self._exchangeIsDown = () => false;
    await a.self.sendChannelMessage(CH, "sent again");
    const D = lxmfHash(distro);
    const own = () => a.ChannelMsgStore.get(CH).filter((m) => m.dir === "out")
        .map((m) => [m.content, m.status, m.srcHash === D ? "D" : m.srcHash, m.timestamp - clock.now]);
    assert.deepEqual(own(), [["sent", "sent", "D", 0], ["failed", "failed", "D", 1], ["sent again", "sent", "D", 2]],
        "one identity each: the failed post holds the millisecond it took");
    assert.deepEqual(await Promise.all(a.published.map(async (w) => (await channelLxmUnpack(CH, w)).tsMs - clock.now)), [0, 2]);
    // A reload, and rfed's echoes pulled: each lands on its own record.
    a.self._chanSeenIds = new Set();
    a.self._channelPublishes = new ChannelPublishes();
    for (const wire of a.published) assert.equal(await a.self._handleChannelPacket(wire), true);
    assert.deepEqual(own(), [["sent", "sent", "D", 0], ["failed", "failed", "D", 1], ["sent again", "sent", "D", 2]],
        "nothing stored twice, and the failed post stays failed");
});

// ═════════════════════════════════════════════════════════════════════════
//  4. The Channel Display Name rule across the distro's devices
//     (DISPLAY_NAMES.md §9, "Posting as the distro": the four tests)
// ═════════════════════════════════════════════════════════════════════════

/** Devices A and B holding one distro, and reader R, all in CH. `post(d,
 *  text)` posts from d and fans it out to all three; returns the name
 *  state the post carried. */
async function threeInAChannel(t, { aName, bName }) {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { label: "A", ownName: aName });
    const b = await device(distro, { label: "B", ownName: bName });
    const r = await device(null, { label: "R" });
    for (const d of [a, b, r]) d.ChannelStore.join(CH, RFED, chHex(CH));
    const post = async (d, text) => {
        clock.now += 60_000;
        await d.self.sendChannelMessage(CH, text);
        const wire = d.published.at(-1);
        assert.deepEqual(await deliver(wire, [a, b, r]), [KEPT, KEPT, KEPT]);
        return (await channelLxmUnpack(CH, wire)).displayName;
    };
    const readerSees = () => r.env.ChannelSenderNamesStore.get(CH, lxmfHash(distro));
    return { a, b, r, post, readerSees, clock, distro };
}

test("§4.2: a device with no name never clears its sibling's name, and the reader keeps it", async (t) => {
    const { a, b, post, readerSees } = await threeInAChannel(t, { aName: "Ann", bName: null });
    const sent = [];
    for (let i = 0; i < 3; i++) {
        sent.push(["A", (await post(a, `a${i}`)).state, readerSees()]);
        sent.push(["B", (await post(b, `b${i}`)).state, readerSees()]);
    }
    assert.deepEqual(sent, [
        ["A", "name", "Ann"], ["B", "absent", "Ann"],
        ["A", "absent", "Ann"], ["B", "absent", "Ann"],
        ["A", "absent", "Ann"], ["B", "absent", "Ann"],
    ]);
});

test("§4.2: two devices with the same name include it once within 24 hours", async (t) => {
    const { a, b, post, readerSees } = await threeInAChannel(t, { aName: "Ann", bName: "Ann" });
    const states = [];
    for (let i = 0; i < 3; i++) {
        states.push((await post(a, `a${i}`)).state);
        states.push((await post(b, `b${i}`)).state);
    }
    assert.deepEqual(states, ["name", "absent", "absent", "absent", "absent", "absent"]);
    assert.equal(readerSees(), "Ann");
});

test("§4.2: two devices with different names include theirs on their own triggers, not on every post", async (t) => {
    const { a, b, post, readerSees, clock } = await threeInAChannel(t, { aName: "Ann", bName: "Bob" });
    const sent = [];
    for (let i = 0; i < 3; i++) {
        sent.push(["A", (await post(a, `a${i}`)).state, readerSees()]);
        sent.push(["B", (await post(b, `b${i}`)).state, readerSees()]);
    }
    assert.deepEqual(sent, [
        ["A", "name", "Ann"], ["B", "name", "Bob"],
        ["A", "absent", "Bob"], ["B", "absent", "Bob"],
        ["A", "absent", "Bob"], ["B", "absent", "Bob"],
    ], "each device's first post as D carries its name; after that neither repeats it");
    // A trigger of A's own, the 24-hour refresh, brings Ann back.
    clock.now += 24 * H;
    assert.deepEqual([(await post(a, "a day later")).state, readerSees()], ["name", "Ann"]);
});

test("§4.2: when both devices have unset their names, one clear is sent", async (t) => {
    const { a, b, post, readerSees } = await threeInAChannel(t, { aName: "Ann", bName: "Ann" });
    await post(a, "a0");
    await post(b, "b0");
    a.env.OwnNames.channel = null;
    b.env.OwnNames.channel = null;
    const states = [];
    for (let i = 1; i < 4; i++) {
        states.push((await post(a, `a${i}`)).state);
        states.push((await post(b, `b${i}`)).state);
    }
    assert.deepEqual(states, ["clear", "absent", "absent", "absent", "absent", "absent"]);
    assert.equal(readerSees(), null, "the reader shows D with no channel name");
});

test("§4.2: a device that has a name never learns a sibling's clear: it keeps its record and does not repeat its name", async (t) => {
    const { a, b, post, readerSees } = await threeInAChannel(t, { aName: "Ann", bName: "Ann" });
    assert.deepEqual([(await post(a, "a0")).state, (await post(b, "b0")).state], ["name", "absent"]);
    // A's name is unset: A clears it once (rule: unset after including).
    a.env.OwnNames.channel = null;
    assert.deepEqual([(await post(a, "a1")).state, readerSees()], ["clear", null]);
    // B still holds "Ann". A's clear is not what B would send (§4.2 "a clear
    // while it has one"), so B's record stays "Ann", and B's next post is
    // decided on B's own triggers alone: none has fired.
    assert.equal(b.env.ChannelPostNamesStore.included(CH, lxmfHash(b.DistroManager.identity)).lastDigest, DN.digestHex("Ann"));
    assert.deepEqual([(await post(b, "b1")).state, readerSees()], ["absent", null],
        "D's posts show no channel name until a device's own trigger includes one");
});

// DISPLAY_NAMES.md §4.2 records "the post's time". 9f058e9 recorded
// min(post's time, this device's clock) instead; the review of 9f058e9
// (2026-10-03) put the web back on the spec text, which the phones build
// from: a sibling's clock running ahead delays a name by its lead, and
// never shows readers a false one.
test("§4.2: what is learned is recorded at the post's time, as the spec says, even when the sibling's clock runs ahead", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const b = await device(distro, { label: "B", ownName: "Ann" });
    b.ChannelStore.join(CH, RFED, chHex(CH));
    const D = lxmfHash(distro);
    // B included "Ann" an hour ago.
    clock.now -= H;
    await b.self.sendChannelMessage(CH, "an hour ago");
    clock.now += H;
    assert.equal((await channelLxmUnpack(CH, b.published[0])).displayName.state, "name");
    // Sibling A, its clock 10 minutes ahead, posts "Ann" now: B learns it,
    // at the post's time.
    const t0 = clock.now;
    const aheadBy = 10 * 60_000;
    const fromA = await channelLxmPack(CH, distro, "from A", DN.nameState("Ann"), t0 + aheadBy);
    assert.equal(await b.self._handleChannelPacket(fromA.wire), true);
    assert.deepEqual(b.env.ChannelPostNamesStore.included(CH, D), { lastDigest: DN.digestHex("Ann"), lastIncludedAt: t0 + aheadBy },
        "the post's time (DISPLAY_NAMES §4.2), not this device's clock");
    // So a reader B has never seen, posting 2 minutes later by B's clock,
    // is counted from that time: B's next post carries no name yet.
    clock.now = t0 + 2 * 60_000;
    assert.equal(await b.self._handleChannelPacket((await channelLxmPack(CH, await Identity.create(), "hello", DN.ABSENT, clock.now)).wire), true);
    clock.now = t0 + 3 * 60_000;
    await b.self.sendChannelMessage(CH, "within A's lead");
    assert.deepEqual((await channelLxmUnpack(CH, b.published.at(-1))).displayName, DN.ABSENT);
    // A reader new after that time is rule 2's, as for any post.
    clock.now = t0 + aheadBy + 60_000;
    assert.equal(await b.self._handleChannelPacket((await channelLxmPack(CH, await Identity.create(), "hi", DN.ABSENT, clock.now)).wire), true);
    clock.now += 1;
    await b.self.sendChannelMessage(CH, "to the newcomer");
    assert.deepEqual((await channelLxmUnpack(CH, b.published.at(-1))).displayName, DN.nameState("Ann"));

    // The unit: the post's time, whatever this device's clock reads.
    const storage = memoryStorage();
    const posts = new ChannelPostNames({ get: storage.sGet, set: storage.sSet });
    assert.equal(posts.learn(CH, D, DN.nameState("Ann"), 500, "Ann"), true);
    assert.equal(posts.included(CH, D).lastIncludedAt, 500);
    assert.equal(posts.learn(CH, D, DN.nameState("Ann"), 2_000, "Ann"), true);
    assert.equal(posts.included(CH, D).lastIncludedAt, 2_000);
    assert.doesNotMatch(methodBody("async _handleChannelPacket(packetData)"), /ChannelPostNamesStore\.learn\([^)]*Date\.now\(\)/,
        "learn is not handed this device's clock");
});

test("§4.2: the rule's state is per posting identity, and what the device included before 2026-10-03 becomes the device's", async (t) => {
    fakeClock(t);
    const storage = memoryStorage();
    const names = { get: storage.sGet, set: storage.sSet };
    storage.sSet("channel_post_names_v1", { [CH]: { lastDigest: DN.digestHex("Ann"), lastIncludedAt: Date.now() - 1000,
        lastNewSenderAt: 0, senders: ["ff".repeat(16)] } });
    const posts = new ChannelPostNames(names);
    assert.equal(posts.adoptLegacy("dd".repeat(16)), true);
    assert.equal(posts.adoptLegacy("dd".repeat(16)), false, "once");
    assert.equal(posts.decide(CH, "dd".repeat(16), "Ann", Date.now()).state, "absent", "the device's own state carried over");
    assert.equal(posts.decide(CH, "d1".repeat(16), "Ann", Date.now()).state, "name", "a distro starts from none: readers never had its name");
    assert.deepEqual(new ChannelPostNames(names).channels[CH].senders, ["ff".repeat(16)], "the senders seen are kept");
    assert.equal("lastDigest" in new ChannelPostNames(names).channels[CH], false);
});

test("§4.2: learning takes only a post later than the record, and only for the posting identity it came from", async (t) => {
    const clock = fakeClock(t);
    const storage = memoryStorage();
    const posts = new ChannelPostNames({ get: storage.sGet, set: storage.sSet });
    const D = "d1".repeat(16);
    posts.recordIncluded(CH, D, DN.nameState("Ann"), 100);
    assert.equal(posts.learn(CH, D, DN.CLEAR, 50, null), false, "an older post, pulled late, is not what readers last got");
    assert.equal(posts.learn(CH, D, DN.CLEAR, 100, null), false, "nor one at the same time");
    assert.equal(posts.included(CH, D).lastDigest, DN.digestHex("Ann"));
    assert.equal(posts.learn(CH, D, DN.CLEAR, 150, null), true);
    assert.deepEqual(posts.included(CH, D), { lastDigest: DN.EMPTY_DIGEST, lastIncludedAt: 150 });
    assert.equal(posts.learn(CH, D, DN.ABSENT, 200, null), false, "a post with no key 0 tells nothing");

    // In the app: this device's own post from before it held D, carrying its
    // name, says nothing about what readers had from D.
    const distro = await Identity.create();
    const a = await device(distro, { ownName: "Ann" });
    a.ChannelStore.join(CH, RFED, chHex(CH));
    const old = await channelLxmPack(CH, a.me, "as the device, named", DN.nameState("Ann"), Date.now() - 1000);
    assert.equal(await a.self._handleChannelPacket(old.wire), true);
    clock.now += 1000;
    await a.self.sendChannelMessage(CH, "first as D");
    assert.deepEqual((await channelLxmUnpack(CH, a.published[0])).displayName, DN.nameState("Ann"), "D's first post carries the name");
});

test("§4.2: the page gives the state saved before 2026-10-03 to this device once its identity is loaded", async () => {
    // What the session does once its identity is loaded, before it connects
    // (sessionStartsWork; LXMF_BEHAVIOUR.md §11.1: it runs where the session
    // runs) gives it to this device's delivery hash.
    const adopted = [];
    fn("sessionStartsWork", "", {
        GroupStore: { migrateOwnMemberHash() {}, getAll: () => [] }, ContactStore: { allowHeldGroupMembers() {} },
        ChannelPostNamesStore: { adoptLegacy: (hash) => adopted.push(hash) },
        ownLxmfDestinationHash: () => "d0".repeat(16), IdMgr: { hash: "e0".repeat(16) }, DistroManager: { lxmfDeliveryHash: "f0".repeat(16) },
    })();
    assert.deepEqual(adopted, ["d0".repeat(16)], "to this device's own delivery hash");

    // A page that runs the session: IdMgr.load() says whether the identity
    // is loaded, and App.start goes no further when it is not: none stored,
    // or one stored that does not open.
    const start = methodBody("async start()");
    const load = start.indexOf("const loaded = await IdMgr.load();");
    const notLoaded = start.indexOf("if (!loaded) {", load);
    const adopt = start.indexOf("if (SESSION_HERE) sessionStartsWork();");
    assert.ok(load !== -1 && notLoaded > load && adopt > notLoaded, "after the identity is loaded");
    assert.match(start.slice(notLoaded, start.indexOf("\n", notLoaded)), /\breturn; \}$/, "and only when it is");
    assert.ok(adopt < start.indexOf("ActiveTab.start("), "before anything connects or posts");
    // App._enterApp, once the welcome screen has made or imported the identity (_showIdCreated).
    const enter = methodBody("async _enterApp()");
    assert.ok(enter.includes("if (SESSION_HERE) sessionStartsWork();")
        && enter.indexOf("sessionStartsWork();") < enter.indexOf("ActiveTab.start("), "a new identity: before anything connects or posts");
    // The session's shared worker: once, after the identity is loaded and
    // opens, before it connects.
    const session = methodBody("startSession()");
    const loaded = session.indexOf("if (!(await IdMgr.load())) return;");
    const opens = session.indexOf("if (IdMgr.loadError || DistroManager.loadError) {", loaded);
    const there = session.indexOf("this.started = true;\n            sessionStartsWork();", opens);
    assert.ok(session.trimStart().startsWith("if (this.started) return this._lockAgain();"), "the worker: once");
    assert.ok(loaded !== -1 && opens > loaded && there > opens, "the worker: after the identity is loaded");
    assert.match(session.slice(opens, there), /\n\s*return;\n\s*\}/, "and only when it opens");
    assert.ok(there < session.indexOf("ActiveTab.start("), "the worker: before anything connects or posts");
    // There and nowhere else.
    assert.deepEqual(app.split("\n").filter((line) => /\bsessionStartsWork\b/.test(line) && !/^\s*(?:\/\/|\/?\*)/.test(line)).map((line) => line.trim()),
        ["function sessionStartsWork() {", "sessionStartsWork();", "if (SESSION_HERE) sessionStartsWork();", "if (SESSION_HERE) sessionStartsWork();"],
        "made once, and run by the worker, App.start and App._enterApp alone");
});

// ═════════════════════════════════════════════════════════════════════════
//  3. Membership sync (§17.12)
// ═════════════════════════════════════════════════════════════════════════

test("the user's join sends one C to the distro: D to D, signed by D, the marker, no title, content or name", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    await a.self.joinChannel("public.tea");
    await settle();
    assert.equal(a.uploads.length, 1, "one message per change");
    const packed = a.uploads[0];
    const D = lxmfHash(distro);
    assert.deepEqual([packed.subarray(0, 16).toString("hex"), packed.subarray(16, 32).toString("hex")], [D, D]);
    const payload = packed.subarray(96);
    const hashed = Buffer.concat([packed.subarray(0, 32), payload]);
    assert.ok(await distro.verify(Buffer.concat([hashed, Buffer.from(sha256(hashed))]), packed.subarray(32, 96)), "signed by D");
    const [, title, content, fields] = msgpack.decode(payload);
    assert.deepEqual([Buffer.from(title).length, Buffer.from(content).length], [0, 0]);
    assert.deepEqual([...fields.keys()], [0x0C, 0xFB, 0xFC, 0xFD], "no 0xD1: a message to one's own devices carries no name");
    assert.deepEqual(readChannelSync(payload), { byHex: a.hash, sync: { op: "join", name: "public.tea", atMs: clock.now }, problem: null });
    const raw = rawFields(packed);
    assert.equal(raw.get(0xFC).head.kind, "array");
    // Clients older than §17.12 take C for a delivery notification and drop
    // it: an empty 0x0C and no content, the form their readers (the old
    // web's own, until the switch) take for one. lib/lxmf
    // takes only a ticket of ours for one (LXMF_BEHAVIOUR.md §9).
    assert.deepEqual([fields.get(0x0C) instanceof Uint8Array, fields.get(0x0C).length, Buffer.from(content).length], [true, 0, 0]);
    assert.deepEqual(a.record("public.tea"), { op: "join", at: clock.now }, "recorded for rule 5");
    // RFed.md §5.5: it goes as Distro Sync, /distro/sync on rfed.link, one
    // bin: the mark, the message as LXMF would upload it for D (D's address,
    // then the part encrypted to D), and LXMF's stamp over mark and message
    // at the cost the node's lxmf.propagation announce asks, less its
    // flexibility.
    const [sync] = a.syncs;
    assert.deepEqual([sync.path, sync.link], [Rfed.PATH.DISTRO_SYNC, a.link()]);
    assert.deepEqual(sync.bytes, Buffer.from(Rfed.distroSync(Buffer.concat([Rfed.SYNC_MARK, sync.sealed, sync.stamp]))));
    assert.equal(sync.sealed.subarray(0, 16).toString("hex"), D, "the message for D, as LXMF would upload it");
    assert.deepEqual(Buffer.concat([sync.sealed.subarray(0, 16), Buffer.from((await distro.decrypt(sync.sealed.subarray(16))).plaintext)]), packed,
        "encrypted to D");
    assert.deepEqual(a.stamps, [{ material: Buffer.concat([Rfed.SYNC_MARK, sync.sealed]), target: TERMS.cost - TERMS.flexibility }]);
    assert.deepEqual(sync.stamp, stampOf(a.stamps[0].material));
    assert.deepEqual(a.events.filter((e) => e.kind === "distro-channel-sync-sent").map((e) => [e.detail.op, e.detail.how]), [["join", "packet"]],
        "said sent at the node's [true]: a request of one packet");
});

// C is sent once the node has it (review of 69ff01e, 2026-10-03;
// CHECK_THESE_THINGS_FIRST §14): until then the log said "propagated" and
// the Harness event fired when the packet was queued. Since RFed version 3
// the node's answer [true] to its Distro Sync is that proof (RFed.md §5.5).

test("C is said sent when the node answers its Distro Sync [true], never when the request is sent", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel("public.tea");
    await settle();
    assert.equal(a.uploads.length, 1, "sent");
    const sent = () => a.events.filter((e) => e.kind === "distro-channel-sync-sent").map((e) => [e.detail.op, e.detail.how]);
    assert.deepEqual(sent(), [], "not sent while unanswered");
    assert.equal(a.syncs[0].answered, false, "its answer is waited for");
    assert.equal(a.self._lossWatch.has(toHex(a.syncs[0].packetHash)), true, "and the exchange's report of its packet");
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(sent(), [["join", "packet"]]);
    assert.deepEqual(a.logged, [], "a proof in time is no §1 violation");
    assert.equal(a.timers.length, 1);
    assert.equal(a.timers[0].cleared, true, "the §1 watch stopped at the proof");
    assert.equal(a.self._lossWatch.size, 0, "nothing of it is watched any more");
});

test("C whose packet the exchange lost is reported lost, never said sent, not sent again on that link, and still owed: it goes once when the link next comes up", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.ChannelStore.join("public.tea", RFED, chHex("public.tea"));
    await a.self.leaveChannel("public.tea");
    await settle();
    assert.equal(a.uploads.length, 1);
    a.reportLost({ packetHashes: [a.syncs[0].packetHash], reason: "the exchange failed" });
    await settle();
    assert.deepEqual(a.sentEvents(), []);
    assert.deepEqual(a.events.filter((e) => e.kind === "error").map((e) => [e.detail.where, e.detail.message]),
        [["distro-channel-sync", "its packet was lost (the exchange failed)"]]);
    assert.equal(a.uploads.length, 1, "no second upload of its own accord (DESIGN_PRINCIPLES §3)");
    assert.deepEqual(a.channels(), [], "the leave stands here whatever became of C");
    assert.deepEqual(a.owed(), [["channel", "leave", "public.tea", clock.now]], "still owed: the node never proved it");
    // The link coming up is the event that sends it, once, the same message.
    await a.establish();
    assert.equal(a.uploads.length, 2);
    assert.deepEqual(a.uploads[1], a.uploads[0], "the LXMF message packed when the user acted, not a new one");
    assert.deepEqual(a.syncs[1].sealed, a.syncs[0].sealed, "sealed for the distro once, when it was owed: the same bytes");
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.sentEvents(), [["leave", "public.tea"]]);
    assert.deepEqual(a.owed(), [], "proved: owed no more");
});

test("a proof that comes after C was reported lost is the truth: C is owed no more and does not go again", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel("public.tea");
    await settle();
    a.reportLost({ packetHashes: [a.syncs[0].packetHash], reason: "the exchange failed" });
    await settle();
    assert.equal(a.owed().length, 1);
    // The node had it after all: its proof still comes.
    assert.equal(a.prove(), true);
    await settle();
    assert.ok(a.logged.some(([level, line]) => level === "warn" && line.includes("proved after all")));
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.sentEvents(), [["join", "public.tea"]], "said sent: the node has it");
    await a.establish();
    assert.equal(a.uploads.length, 1, "nothing goes again");
});

test("§1: 5 s with no proof of C is said then, and a proof after that is logged with its time; neither decides it", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel("public.tea");
    await settle();
    assert.deepEqual(a.timers.map((timer) => timer.ms), [5_001]);
    a.fireTimers();
    assert.deepEqual(a.logged.map(([level, line]) => [level, /Too slow: the propagation node has not proved the join of #public\.tea/.test(line)]),
        [["error", true]]);
    assert.deepEqual(a.events.filter((e) => e.kind === "distro-channel-sync-sent"), [], "said, not decided");
    clock.now += 6_000;
    a.prove();
    await settle();
    assert.ok(a.logged.some(([level, line]) => level === "error" && line.includes("proved the join of #public.tea (§17.12) 6000 ms after its upload")),
        "a late success is a failure, and logged as one");
    assert.deepEqual(a.events.filter((e) => e.kind === "distro-channel-sync-sent").map((e) => e.detail.op), ["join"], "the proof decides it");
});

test("rfed.link going down while C was built: nothing left, C stays owed, and goes once on the next link", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    let mined = 0;
    a.self._computePropagationStamp = async (material) => {
        if (mined++ === 0) a.closeLink();   // closed while the first stamp was mined
        return stampOf(material);
    };
    await a.self.joinChannel("public.tea");
    await settle();
    assert.deepEqual(a.links.map((l) => [l.name, l.state, l.syncs.length]), [["link1", LinkState.CLOSED, 0]], "never onto a closed link");
    assert.deepEqual(a.events.filter((e) => e.kind === "error"), [], "nothing left, so nothing was lost");
    assert.equal(a.owed().length, 1);
    await a.establish();
    await settle();
    assert.deepEqual(a.links.map((l) => [l.name, l.state, l.syncs.length]), [["link1", LinkState.CLOSED, 0], ["link2", LinkState.ACTIVE, 1]]);
    assert.deepEqual(a.sentEvents(), [["join", "public.tea"]]);
    assert.deepEqual(a.owed(), []);
});

test("C over the link MDU goes as a request Resource: its answer's §1 watch starts once the node holds it, and the node's [true] makes it sent", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.linkLimits.mdu = 10;
    await a.self.joinChannel("public.tea");
    await settle();
    assert.equal(a.uploads.length, 1);
    const [sync] = a.syncs;
    assert.equal(sync.resource, true, "a request Resource, not a packet");
    // What the exchange says of its first advertisement is lib/reticulum's
    // Resource's to take now (the page kept that packet's hash itself until
    // the switch); the request's own events decide it here.
    const sent = () => a.events.filter((e) => e.kind === "distro-channel-sync-sent").map((e) => e.detail.how);
    assert.deepEqual(sent(), [], "not while the Resource moves");
    assert.deepEqual(a.timers, [], "no 5 s watch while it moves: its progress has its own (§1, bulk transfers)");
    a.delivered(sync);                      // the node proved the Resource: it holds the request
    assert.deepEqual(a.timers.map((timer) => [timer.ms, timer.cleared]), [[5_001, false]], "the answer's §1 watch starts then");
    assert.deepEqual(sent(), [], "the Resource's proof is not the answer");
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(sent(), ["resource"]);
    assert.deepEqual(a.owed(), []);
    assert.equal(a.timers[0].cleared, true, "stopped at the answer");
});

// ─────────────────────────────────────────────────────────────────────────
// What the distro is owed is never lost before it leaves (review of
// 9f058e9, 2026-10-03). Until then C, and the §17.11 sent-copy, waited in
// memory for the propagation link (_whenPropagationLinkUp): rejected at once
// when the propagation node's key was not known yet, rejected by
// disconnect() (a tab taken over, a settings reconnect), gone with a closed
// tab, so a sibling never learned of the join or leave. Now each is written
// to lib/distro_outbox.js when the user acts and kept until the node's
// [true] proves it; rfed.link coming up (a hello accepted on a new link,
// "recovered") sends what is owed. No timer, no retry loop.
// ─────────────────────────────────────────────────────────────────────────

/** The real disconnect() over a device's state: what a takeover by another
 *  tab, or a settings reconnect, runs. It closes the device's rfed.link. */
function disconnectOf(d) {
    Object.assign(d.self, {
        _annTimer: null, _unhookPageLifecycle() {}, _rfedLinkPromises: new Map(),
        _rfedServiceReady: new Set(), _rfedServiceWaiters: new Map(), _pathAskedAt: new Map(), _groupLinks: new Map(), _groupLinkPromises: new Map(),
        _groupPeerReady: new Set(), _groupPeerWaiters: new Map(), _groupPathsRequested: new Set(), _groupFallbacks: new Map(),
        _iface: null, _exchangeRefusalWatch: null, _setStatus() {},
    });
    return compile("disconnect()", { clearInterval() {}, clearTimeout() {}, console: quiet })(d.self);
}

test("with no rfed.link up (not yet, or the node's announce not yet heard), C is owed, kept in storage, and goes when the link comes up", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false, proofs: "manual" });
    await a.self.joinChannel("public.tea");
    await settle();
    assert.equal(a.uploads.length, 0, "no link: nothing left, and no link was started");
    assert.deepEqual(a.owed(), [["channel", "join", "public.tea", clock.now]]);
    assert.equal(a.storage.data.has("distro_outbox_v1"), true, "in storage, not only in this page's memory");
    assert.deepEqual(a.events.filter((e) => e.kind === "error"), [], "nothing failed: it waits for its event");
    await a.establish();
    assert.equal(a.uploads.length, 1);
    assert.deepEqual(readChannelSync(a.uploads[0].subarray(96)).sync, { op: "join", name: "public.tea", atMs: clock.now });
    assert.deepEqual(a.owed(), [["channel", "join", "public.tea", clock.now]], "owed until the node proves it");
    a.prove();
    await settle();
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.sentEvents(), [["join", "public.tea"]]);
});

test("a later join or leave of a channel replaces the C still owed for it: only the newest action goes", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false });
    const b = await device(distro);
    b.ChannelStore.join(CH, RFED, chHex(CH));
    await a.self.joinChannel(CH);
    clock.now += 10;
    await a.self.leaveChannel(CH);
    clock.now += 10;
    await a.self.joinChannel("public.other");
    clock.now += 10;
    await a.self.joinChannel(CH);
    await settle();
    assert.deepEqual(a.owed(), [["channel", "join", "public.other", clock.now - 10], ["channel", "join", CH, clock.now]]);
    await a.establish();
    await settle();
    assert.deepEqual(a.uploads.map((u) => readChannelSync(u.subarray(96)).sync.op + " " + readChannelSync(u.subarray(96)).sync.name),
        ["join public.other", `join ${CH}`], "one message per channel, the newest action");
    assert.deepEqual(a.owed(), []);
    await fanOut(distro, a.uploads[0], [b]);
    await fanOut(distro, a.uploads[1], [b]);
    await settle();
    assert.deepEqual(b.channels(), [CH, "public.other"].sort());
});

test("a C replaced while its upload is built is not sent: only the newest action for the channel goes", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    // Building a Distro Sync (its stamp) yields; these are released by hand.
    const building = [];
    a.self._computePropagationStamp = (material) => new Promise((resolve) => building.push(() => resolve(stampOf(material))));
    await a.self.joinChannel(CH);
    clock.now += 10;
    await a.self.leaveChannel(CH);
    assert.equal(building.length, 2, "both being built");
    building.splice(0).forEach((release) => release());
    await settle();
    assert.deepEqual(a.uploads.map((u) => readChannelSync(u.subarray(96)).sync.op), ["leave"], "the join was replaced before it left");
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.sentEvents(), [["leave", CH]]);
});

test("an earlier C's proof leaves the later action for the same channel owed", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel(CH);
    await settle();                       // its stamp mined, it has gone
    clock.now += 10;
    await a.self.leaveChannel(CH);
    await settle();
    assert.equal(a.uploads.length, 2, "each goes at once on the link that is up");
    assert.equal(a.prove(a.proofKeys[0]), true, "the join is proved");
    await settle();
    assert.deepEqual(a.owed(), [["channel", "leave", CH, clock.now]], "the leave is still owed");
    assert.equal(a.prove(a.proofKeys[1]), true);
    await settle();
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.sentEvents(), [["join", CH], ["leave", CH]]);
});

test("the link coming up again sends nothing twice: what is already uploading on it is left to its proof", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel(CH);
    await settle();
    assert.equal(a.uploads.length, 1);
    // The same link heard from the node again ("recovered") before the proof.
    await a.self._sendDistroOutbox(a.link(), "recovered");
    assert.equal(a.uploads.length, 1, "uploading already");
    a.prove();
    await settle();
    assert.deepEqual(a.owed(), []);
});

test("a flush whose link goes down leaves the rest owed and unbuilt, for the next link", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false });
    await a.self.joinChannel(CH);
    await a.self.joinChannel("public.other");
    let built = 0;
    a.self._computePropagationStamp = async (material) => {
        if (built++ === 0) a.closeLink();   // the link goes while the first is built
        return stampOf(material);
    };
    await a.establish();
    await settle();
    assert.deepEqual([built, a.uploads.length, a.owed().length], [1, 0, 2], "the second is not even built (no stamp mined for nothing)");
    await a.establish();
    await settle();
    assert.deepEqual([built, a.uploads.length, a.owed().length], [3, 2, 0]);
});

test("an upload built for a link that is no longer rfed.link does not go on it, whatever its status says", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    const old = a.link();
    let release;
    a.self._computePropagationStamp = (material) => new Promise((resolve) => { release = () => resolve(stampOf(material)); });
    await a.self.joinChannel(CH);
    // disconnect() let go of it (a close that threw leaves it ACTIVE).
    a.self._rfedLinks.delete("link");
    release();
    await settle();
    assert.equal(old.state, LinkState.ACTIVE);
    assert.deepEqual([a.uploads.length, a.owed().length], [0, 1]);
});

test("storage that cannot keep what is owed (a full localStorage) is said, and C still goes on the link that is up", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const real = memoryStorage();
    // app.js sSet drops a write localStorage refuses without a word.
    const full = { data: real.data, sGet: real.sGet, sSet: (k, v) => { if (k !== "distro_outbox_v1") real.sSet(k, v); } };
    const a = await device(distro, { storage: full });
    await a.self.joinChannel(CH);
    await settle();
    assert.deepEqual(a.events.filter((e) => e.kind === "error").map((e) => [e.detail.where, e.detail.message]),
        [["distro-channel-sync", `the join of #${CH} (§17.12) could not be kept in storage`]]);
    assert.ok(a.logged.some(([level, line]) => level === "error" && line.includes("could not be kept in storage")));
    assert.equal(a.uploads.length, 1, "it still goes: this page holds it");
    await settle();
    assert.deepEqual(a.sentEvents(), [["join", CH]]);
});

/** What each upload of `d` carried: "op name" for a C, "sent-copy" for a
 *  §17.11 copy. */
const carried = (d) => d.uploads.map((u) => {
    const sync = readChannelSync(Buffer.from(u).subarray(96))?.sync;
    return sync ? `${sync.op} ${sync.name}` : "sent-copy";
});

/** What a Distro Sync stamp of `d` is made over carries (the mark, then
 *  the message for the distro): "op name" for a C, "sent-copy" for a §17.11
 *  copy. */
function stampedFor(d, material) {
    const packed = d.opened(Buffer.from(material).subarray(Rfed.SYNC_MARK.length));
    const sync = packed && readChannelSync(packed.subarray(96))?.sync;
    return sync ? `${sync.op} ${sync.name}` : "sent-copy";
}

/** Each build `d` makes (each mines a stamp: _buildDistroSync's
 *  _computePropagationStamp), by what it carries, the first held until
 *  `release()`. */
function holdFirstBuild(d) {
    const built = [];
    let release = null;
    d.self._computePropagationStamp = (material) => {
        built.push(stampedFor(d, material));
        if (built.length > 1) return Promise.resolve(stampOf(material));
        return new Promise((resolve) => { release = () => resolve(stampOf(material)); });
    };
    return { built, release: () => release() };
}

/** Storage that refuses a write of the outbox larger than what it holds, as
 *  a full localStorage does (app.js sSet drops it without a word), once
 *  `full.on` is set. A smaller write (an entry dropped) is taken. */
function fullStorage() {
    const real = memoryStorage();
    const full = {
        on: false, data: real.data, sGet: real.sGet,
        sSet: (k, v) => {
            if (full.on && k === "distro_outbox_v1" && JSON.stringify(v).length > (real.data.get(k)?.length ?? 0)) return;
            real.sSet(k, v);
        },
    };
    return full;
}

test("storage that refuses the C replacing one owed: the user's newer action goes while the page is open, the one it replaced never goes, and a later page sends neither", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const storage = fullStorage();
    const a = await device(distro, { storage, linkUp: false });
    const b = await device(distro);
    await a.self.joinChannel(CH);
    storage.on = true;                    // localStorage is full now
    clock.now += 10;
    await a.self.leaveChannel(CH);
    await settle();
    assert.deepEqual(a.events.filter((e) => e.kind === "error").map((e) => [e.detail.where, e.detail.message]),
        [["distro-channel-sync", `the leave of #${CH} (§17.12) could not be kept in storage`]]);
    assert.deepEqual(a.owed(), [["channel", "leave", CH, clock.now]], "this page holds the leave; the join it replaced is owed no more");
    assert.deepEqual((await device(distro, { me: a.me, storage, linkUp: false })).owed(), [],
        "a page loaded now (the tab closed) sends neither: storage was written without the join");
    await a.establish();
    await settle();
    // Review of 73a725d: the join stayed owed under the channel's id and
    // went, after the user had left.
    assert.deepEqual(carried(a), [`leave ${CH}`]);
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.sentEvents(), [["leave", CH]]);
    for (const upload of a.uploads) await fanOut(distro, upload, [b]);
    await settle();
    assert.deepEqual([a.channels(), b.channels()], [[], []], "the sibling never joins a channel the user left");
});

test("storage that refuses the C replacing one owed, with the link up: it goes at once, and the earlier C's proof does not bring that one back", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const storage = fullStorage();
    const a = await device(distro, { storage, proofs: "manual" });
    await a.self.joinChannel(CH);
    await settle();
    storage.on = true;
    clock.now += 10;
    await a.self.leaveChannel(CH);
    await settle();
    // Review of 73a725d: the join still stored under the channel's id was
    // taken for a later action, and the leave was never sent.
    assert.deepEqual(carried(a), [`join ${CH}`, `leave ${CH}`]);
    assert.equal(a.prove(a.proofKeys[0]), true, "the join is proved");
    await settle();
    assert.deepEqual(a.owed(), [["channel", "leave", CH, clock.now]]);
    assert.equal(a.prove(a.proofKeys[1]), true);
    await settle();
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.sentEvents(), [["join", CH], ["leave", CH]]);
});

test("what a flush listed is checked again before it is built: a C replaced and proved meanwhile is neither built nor sent", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false });
    const R = "0123456789abcdef0123456789abcdef";
    await a.self._sendDistroSentCopy(R, "", "sent while the link was down");
    clock.now += 10;
    await a.self.joinChannel(CH);
    const hold = holdFirstBuild(a);
    const flush = a.establish();          // lists [the sent-copy, the join]; the sent-copy's stamp is mined
    await settle();
    clock.now += 10;
    await a.self.leaveChannel(CH);        // the link is up: the leave goes at once, and is proved
    await settle();
    assert.deepEqual(carried(a), [`leave ${CH}`]);
    hold.release();
    await flush;
    await settle();
    // Review of 73a725d: the join was mined and went last, after the leave,
    // and the Harness said the join was sent last.
    assert.deepEqual(carried(a), [`leave ${CH}`, "sent-copy"]);
    assert.deepEqual(hold.built, ["sent-copy", `leave ${CH}`], "no stamp mined for the join");
    assert.deepEqual(a.sentEvents(), [["leave", CH]]);
    assert.deepEqual(a.owed(), []);
});

test("two flushes on one link (its hello, then recovered while the first is still built): what the second proved, the first neither builds nor sends again", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false, proofs: "manual" });
    await a.self.joinChannel(CH);
    await a.self.joinChannel("public.other");
    const hold = holdFirstBuild(a);
    const flush = a.establish();          // lists [CH, public.other]; CH's stamp is mined
    await settle();
    // The same link, STALE and heard from again: CH is in flight on it, so
    // only public.other goes, and is proved.
    await a.self._sendDistroOutbox(a.link(), "recovered");
    assert.deepEqual(carried(a), ["join public.other"]);
    assert.equal(a.prove(), true);
    await settle();
    hold.release();
    await flush;
    await settle();
    // Review of 73a725d: public.other was mined and went a second time.
    assert.deepEqual(carried(a), ["join public.other", `join ${CH}`]);
    assert.deepEqual(hold.built, [`join ${CH}`, "join public.other"]);
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), []);
});

test("a C proved while it is built again (the node had the upload whose loss was reported) is not sent again", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel(CH);
    await settle();
    a.reportLost({ packetHashes: [a.syncs[0].packetHash], reason: "the exchange failed" });
    await settle();
    const hold = holdFirstBuild(a);
    const flush = a.self._sendDistroOutbox(a.link(), "recovered");
    await settle();
    assert.deepEqual(hold.built, [`join ${CH}`], "still owed, so built again");
    assert.equal(a.prove(a.proofKeys[0]), true, "the node had the first upload after all");
    await settle();
    assert.deepEqual(a.owed(), []);
    hold.release();
    await flush;
    await settle();
    // Review of 73a725d: nothing owed under its id was taken for a write
    // storage had refused, and it went again.
    assert.equal(a.uploads.length, 1);
    assert.deepEqual(a.sentEvents(), [["join", CH]]);
});

test("a distro given up while a flush builds: nothing owed to it is sent, nor built with the new distro's key", async (t) => {
    fakeClock(t);
    const d1 = await Identity.create();
    const d2 = await Identity.create();
    const a = await device(d1, { linkUp: false });
    await a.self.joinChannel(CH);
    await a.self.joinChannel("public.other");
    const hold = holdFirstBuild(a);
    const flush = a.establish();          // lists both, owed to D1; CH's stamp is mined
    await settle();
    a.hold(d2);                           // the user imports another distro meanwhile
    hold.release();
    await flush;
    await settle();
    assert.equal(a.uploads.length, 0, "nothing owed to D1 went once D2 was held");
    assert.deepEqual(hold.built, [`join ${CH}`], "and public.other was never built for D2's key");
    await a.establish();                  // the next flush drops them, saying so
    assert.deepEqual([a.uploads.length, a.owed().length], [0, 0]);
});

test("a newer C made while the link is STALE mines nothing then, and goes on 'recovered' although the older C for the channel is still in flight on that link", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    let built = 0;
    a.self._computePropagationStamp = async (material) => { built++; return stampOf(material); };
    await a.self.joinChannel(CH);
    await settle();
    const link = a.link();
    link.state = LinkState.STALE;                   // STALE
    clock.now += 10;
    await a.self.leaveChannel(CH);
    await settle();
    assert.deepEqual([built, a.uploads.length], [1, 1], "nothing built or sent on a STALE link");
    link.state = LinkState.ACTIVE;                   // the node is heard again: "recovered"
    await a.self._sendDistroOutbox(link, "recovered");
    await settle();
    assert.deepEqual(carried(a), [`join ${CH}`, `leave ${CH}`], "the join's upload on this link holds back only the join");
    a.prove(a.proofKeys[0]);
    a.prove(a.proofKeys[1]);
    await settle();
    assert.deepEqual(a.owed(), []);
});

test("an upload whose link went STALE while it was built goes when that link recovers", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const link = a.link();
    const hold = holdFirstBuild(a);
    await a.self.joinChannel(CH);
    link.state = LinkState.STALE;                   // STALE while the stamp is mined
    hold.release();
    await settle();
    assert.equal(a.uploads.length, 0, "nothing onto a STALE link");
    assert.deepEqual(a.events.filter((e) => e.kind === "error"), [], "nothing left, so nothing was lost");
    link.state = LinkState.ACTIVE;
    await a.self._sendDistroOutbox(link, "recovered");
    await settle();
    assert.deepEqual(carried(a), [`join ${CH}`]);
});

test("an upload whose build failed is said, stays owed, and goes when the link next comes up, a recovery included", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const link = a.link();
    const stamp = a.self._computePropagationStamp;
    a.self._computePropagationStamp = async () => { throw new Error("the stamp could not be made"); };
    await a.self.joinChannel(CH);
    await settle();
    assert.deepEqual(a.events.filter((e) => e.kind === "error").map((e) => [e.detail.where, e.detail.message]),
        [["distro-channel-sync", "the stamp could not be made"]]);
    assert.equal(a.owed().length, 1);
    a.self._computePropagationStamp = stamp;
    await a.self._sendDistroOutbox(link, "recovered");
    await settle();
    assert.deepEqual(carried(a), [`join ${CH}`]);
});

// RFed.md §5.5: the node answers a Distro Sync it does not take with
// [false, reason]. It is not proved: still owed, it goes at the next
// coming-up (DESIGN_PRINCIPLES §3, the distro exception), and what the
// reason asks of the device is done (_onDistroSyncRefused).
test("a Distro Sync the node refuses is still owed for the next coming-up, and its reason is acted on: stamp_invalid asks for the lxmf.propagation announce, not_registered registers again, no_hello closes rfed.link", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const link = a.link();
    await a.self.joinChannel(CH);
    await settle();
    const refusal = (reason) => `the node did not take it (${Rfed.describe(Rfed.readAccepted([false, reason]))})`;
    a.answer(a.syncs[0], [false, Rfed.REASON.STAMP_INVALID]);
    await settle();
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", refusal(Rfed.REASON.STAMP_INVALID)]]);
    assert.deepEqual(a.pathRequests, [Rfed.propagationAddress(RFED)], "LXMF's cost there may have changed: its announce is asked for");
    assert.deepEqual([a.uploads.length, a.owed().length, a.sentEvents()], [1, 1, []], "not sent again on its refusal, and still owed");
    link.state = LinkState.STALE;
    await a.recover(link);                // the next coming-up
    assert.equal(a.uploads.length, 2);
    a.answer(a.syncs[1], [false, Rfed.REASON.NOT_REGISTERED]);
    await settle();
    assert.deepEqual(errorsOf(a).at(-1), ["distro-channel-sync", refusal(Rfed.REASON.NOT_REGISTERED)]);
    assert.deepEqual(a.registrations, [lxmfHash(distro)], "registered again under the distro it holds");
    link.state = LinkState.STALE;
    await a.recover(link);
    a.answer(a.syncs[2], [false, Rfed.REASON.NO_HELLO]);
    await settle();
    assert.deepEqual([link.state, a.link()], [LinkState.CLOSED, null], "closed, so the next link identifies and says hello");
    assert.deepEqual([a.uploads.length, a.owed().length], [3, 1], "still owed");
    await t.test("the refusal is what is said of it", () => {
        assert.deepEqual(errorsOf(a).at(-1), ["distro-channel-sync", refusal(Rfed.REASON.NO_HELLO)]);
    });
    await a.establish();
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual([a.uploads.length, a.owed(), a.sentEvents()], [4, [], [["join", CH]]]);
});

// RFed.md §5.5: a Distro Sync is stamped at what the node's lxmf.propagation
// announce asks; with those terms not heard (and none kept for this node),
// nothing is built, and the network is asked for that announce.
test("a Distro Sync whose node's LXMF terms are not heard yet is not built: said, still owed, the announce asked for; it goes at the next coming-up once they are", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const link = a.link();
    a.self._rfedLxmfTerms = null;
    a.storage.sSet("rfedLxmfTerms", { node: "cd".repeat(16), ...TERMS });   // kept for another node: not this one's
    await a.self.joinChannel(CH);
    await settle();
    const notHeard = "LXMF's terms at the RFed node are not heard yet (its lxmf.propagation announce): the network is asked for it";
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", notHeard]]);
    assert.deepEqual([a.stamps.length, a.uploads.length, a.owed().length], [0, 0, 1], "no stamp mined, nothing sent, still owed");
    assert.deepEqual(a.pathRequests, [Rfed.propagationAddress(RFED)], "the node's lxmf.propagation announce is asked for");
    // The announce is heard: the next coming-up sends it, stamped at its terms.
    a.self._rfedLxmfTerms = { cost: 10, flexibility: 3, limit: 256_000 };
    await a.self._sendDistroOutbox(link, "recovered");
    await settle();
    assert.deepEqual([carried(a), a.stamps.map((s) => s.target)], [[`join ${CH}`], [7]]);
    // Kept for this node, they serve a page that has not heard the announce yet.
    const b = await device(distro, { proofs: "manual" });
    b.self._rfedLxmfTerms = null;
    await b.self.joinChannel("public.other");
    await settle();
    assert.deepEqual([carried(b), b.stamps.map((s) => s.target), b.pathRequests], [["join public.other"], [TERMS.cost - TERMS.flexibility], []]);
});

test("a flush whose link goes STALE while one is built mines nothing more; the rest go when it recovers", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false });
    await a.self.joinChannel(CH);
    await a.self.joinChannel("public.other");
    let built = 0;
    a.self._computePropagationStamp = async (material) => {
        if (built++ === 0) a.link().state = LinkState.STALE;    // STALE, still rfed.link
        return stampOf(material);
    };
    const link = await a.establish();
    await settle();
    assert.deepEqual([built, a.uploads.length, a.owed().length], [1, 0, 2], "no stamp mined for a link that is not up");
    link.state = LinkState.ACTIVE;
    await a.self._sendDistroOutbox(link, "recovered");
    await settle();
    assert.deepEqual([built, a.uploads.length, a.owed().length], [3, 2, 0]);
});

test("the tab closes before the link comes up: the next page sends the C still owed, once", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false });
    a.ChannelStore.join(CH, RFED, chHex(CH));
    await a.self.leaveChannel(CH);
    await settle();
    assert.equal(a.uploads.length, 0);
    const owed = a.owed();
    assert.deepEqual(owed, [["channel", "leave", CH, clock.now]]);
    // Reloaded: the same identity and storage, a new page.
    const again = await device(distro, { me: a.me, storage: a.storage, linkUp: false });
    assert.deepEqual(again.owed(), owed);
    await again.establish();
    await settle();
    assert.equal(again.uploads.length, 1);
    assert.deepEqual(readChannelSync(again.uploads[0].subarray(96)), { byHex: a.hash, sync: { op: "leave", name: CH, atMs: clock.now }, problem: null });
    assert.deepEqual(again.owed(), []);
});

test("disconnect() decides every upload still waiting for its proof, with no §1 line and a Harness error for each; what they carried stays owed and the next connection sends it", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel(CH);
    await a.self._sendDistroSentCopy("0123456789abcdef0123456789abcdef", "", "sent as the distro");
    await settle();
    assert.equal(a.uploads.length, 2, "both left");
    assert.equal(a.self._lossWatch.size, 2);
    disconnectOf(a)();
    await settle();
    // Review of 9f058e9: the proofs' entries were dropped and the uploads
    // left open, so the §1 watch said, 5 s on, that the proof or the
    // exchange would decide them, though neither could, and nothing ever
    // said they had ended.
    a.fireTimers();
    assert.deepEqual(a.logged.filter(([level]) => level === "error"), [], "no §1 line: nobody waits for those proofs now");
    assert.deepEqual(a.events.filter((e) => e.kind === "error").map((e) => [e.detail.where, e.detail.message]), [
        ["distro-channel-sync", "the connection stopped before the RFed node answered it"],
        ["distro-sent-copy", "the connection stopped before the RFed node answered it"],
    ]);
    assert.deepEqual(a.sentEvents(), []);
    assert.equal(a.self._distroOutboxInFlight.size, 0);
    assert.deepEqual(a.owed(), [["channel", "join", CH, Date.now()], ["sent", "0123456789abcdef0123456789abcdef"]]);
    // The next connection: its rfed.link comes up.
    await a.establish();
    await settle();
    assert.equal(a.uploads.length, 4);
    assert.deepEqual(a.uploads.slice(2), a.uploads.slice(0, 2), "the same two messages");
    for (const key of a.proofKeys.slice(2)) a.prove(key);
    await settle();
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.sentEvents(), [["join", CH]]);
    assert.deepEqual(a.events.filter((e) => e.kind === "distro-sent-copy").map((e) => e.detail.how), ["packet"]);
});

test("a C that went twice (the first upload's proof was cut) is one message to a sibling: the second is held as a repeat", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const b = await device(distro);
    await a.self.joinChannel(CH);
    await settle();
    a.closeLink();                           // the node had it; its proof never came back
    await a.establish();
    await settle();
    assert.equal(a.uploads.length, 2);
    assert.deepEqual(await fanOut(distro, a.uploads[0], [b]), [KEPT]);
    assert.deepEqual(await fanOut(distro, a.uploads[1], [b]), [KEPT]);
    await settle();
    assert.deepEqual(b.syncEvents(), ["joined"], "applied once");
    assert.equal(b.events.filter((e) => e.kind === "distro-dup").length, 1, "the second is a repeat of the first");
});

test("a sent-copy that went twice is shown once on a sibling", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const b = await device(distro);
    const stored = [];
    b.env.MsgStore = { add: (peer, record) => { stored.push([peer, record.content]); return record; }, get: () => [] };
    const R = "0123456789abcdef0123456789abcdef";
    await a.self._sendDistroSentCopy(R, "", "hello from the phone");
    await settle();
    a.closeLink();
    await a.establish();
    await settle();
    assert.equal(a.uploads.length, 2);
    await fanOut(distro, a.uploads[0], [b]);
    await fanOut(distro, a.uploads[1], [b]);
    assert.deepEqual(stored, [[R, "hello from the phone"]], "one bubble, not two");
});

test("rfed.link closing before the node answers decides the upload lost, with no §1 line; C goes once on the next link", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.ChannelStore.join(CH, RFED, chHex(CH));
    await a.self.leaveChannel(CH);
    await settle();
    a.closeLink();
    await settle();
    a.fireTimers();
    assert.deepEqual(a.logged.filter(([level]) => level === "error"), []);
    assert.deepEqual(a.events.filter((e) => e.kind === "error").map((e) => e.detail.message),
        ["rfed.link closed before the node answered it"]);
    assert.equal(a.owed().length, 1);
    await a.establish();
    a.prove();
    await settle();
    assert.equal(a.uploads.length, 2);
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.sentEvents(), [["leave", CH]]);
});

test("what is owed to a distro this device no longer holds is dropped, saying so, and never sent to the one it holds now", async (t) => {
    fakeClock(t);
    const d1 = await Identity.create();
    const d2 = await Identity.create();
    const a = await device(d1, { linkUp: false });
    await a.self.joinChannel(CH);
    a.hold(d2);
    await a.self.joinChannel("public.other");
    await a.establish();
    a.prove();
    await settle();
    assert.equal(a.uploads.length, 1, "only the C made for D2");
    assert.equal(a.uploads[0].subarray(0, 16).toString("hex"), lxmfHash(d2));
    assert.deepEqual(a.owed(), []);
    assert.ok(a.logged.some(([level, line]) => level === "warn" && line.includes(`owed to ${lxmfHash(d1).slice(0, 8)}, a distro this device no longer holds`)));
    // With no distro held at all, nothing goes, and what was owed is
    // dropped, saying so. Review of a448e98: it was kept, and went if D was
    // imported again.
    const b = await device(d1, { linkUp: false });
    await b.self.joinChannel(CH);
    b.hold(null);
    await b.establish();
    assert.deepEqual([b.uploads.length, b.owed().length], [0, 0]);
    assert.ok(b.logged.some(([level, line]) => level === "warn" && line.includes(`the join of #${CH} (§17.12) was owed to ${lxmfHash(d1).slice(0, 8)}`)));
    b.hold(d1);
    await b.establish();
    assert.equal(b.uploads.length, 0, "D held again: nothing goes");
});

/** The Harness errors `d` raised, [where, message]. */
const errorsOf = (d) => d.events.filter((e) => e.kind === "error").map((e) => [e.detail.where, e.detail.message]);

/** `d` gives up its distro or takes `identity` instead: DistroManager's
 *  change, then its onChange listener, as the page registers it (pinned
 *  below and in distro_channels_page.test.mjs). */
function changeDistro(d, identity) {
    d.hold(identity);
    d.self._dropMembershipOwedToOtherDistros();
}

test("the page drops the membership messages owed to a distro it gives up on every change of the distro held, and once at load", async () => {
    // DistroManager.onChange runs its listener at once and on every
    // generate, import and forget (lib/distro.js _notify).
    assert.match(app, /\nDistroManager\.onChange\(\(\) => RnsClient\._dropMembershipOwedToOtherDistros\(\)\);\n/);
    assert.ok(app.indexOf("\nDistroManager.onChange(") > app.indexOf("\nconst RnsClient = {"), "after RnsClient is defined");
    assert.match(methodBody("async _sendDistroOutbox(link, trigger)"),
        /^\s*const comingUp = \+\+this\._propComingUps;\s*try \{[^]*?this\._dropMembershipOwedToOtherDistros\(\);\s*const owed = DistroOutboxStore\.list\(\);/,
        "and before each flush lists what is owed");
});

test("RFed SPEC §17.12: a join owed with the link down, D given up (said), D imported again and the link up: nothing goes, and the sibling never joins a channel the user left", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false });
    const b = await device(distro);
    await a.self.joinChannel(CH);
    assert.equal(a.owed().length, 1);
    changeDistro(a, null);
    assert.deepEqual(a.owed(), [], "dropped when D was given up");
    assert.deepEqual(a.logged, [["warn", `[distro] ⚠️ the join of #${CH} (§17.12) was owed to ${lxmfHash(distro).slice(0, 8)}, a distro this device no longer holds — dropped: this device sends it no more (§17.12)`]]);
    assert.equal((await device(distro, { me: a.me, storage: a.storage, linkUp: false })).owed().length, 0, "not in storage either");
    clock.now += 60_000;
    await a.self.leaveChannel(CH);           // with no distro: recorded, no C
    changeDistro(a, distro);                 // D imported again
    await a.establish();
    await settle();
    // Review of a448e98: the join was kept while no distro was held and
    // went now; the sibling joined a channel this device had left.
    assert.equal(a.uploads.length, 0);
    for (const upload of a.uploads) await fanOut(distro, upload, [b]);
    assert.deepEqual([a.channels(), b.channels()], [[], []]);
});

/** The key of the distro each Distro Sync of `d` was built for (the second
 *  argument of _buildDistroSync), in order; the shipped build goes on. */
function keysBuiltFor(d) {
    const keys = [];
    const build = d.self._buildDistroSync;
    d.self._buildDistroSync = (entry, key) => { keys.push(key); return build(entry, key); };
    return keys;
}

const keyOf = (identity) => toHex(identity.publicKey);
const R1 = "0123456789abcdef0123456789abcdef";

// James, 2026-10-03 (DESIGN_PRINCIPLES §3, what a device owes its distro):
// when a device forgets or replaces its distro, the membership messages it
// owed that distro are dropped; its sent-copies, already packed and signed
// as the distro, are still owed and still uploaded on later comings-up,
// never addressed to another distro, never packed again. Until then
// (Retichat-js 3411e19, 145ca2f) the sent-copies were dropped too, and the
// other devices never showed those sent messages.

test("D forgotten: the join owed to D is dropped (said), the sent-copy is not; it goes on the next coming-up with no distro held, encrypted to D, the same bytes; D imported again sends nothing twice", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false, proofs: "manual" });
    const b = await device(distro);
    const stored = [];
    b.env.MsgStore = { add: (peer, record) => { stored.push([peer, record.content]); return record; }, get: () => [] };
    await a.self._sendDistroSentCopy(R1, "", "sent as D");
    await a.self.joinChannel(CH);
    const { packed, sealed } = a.env.DistroOutboxStore.list()[0];
    changeDistro(a, null);
    assert.deepEqual(a.owed(), [["sent", R1]], "the sent-copy is still owed; the join is not");
    assert.deepEqual(a.logged, [["warn", `[distro] ⚠️ the join of #${CH} (§17.12) was owed to ${lxmfHash(distro).slice(0, 8)}, a distro this device no longer holds — dropped: this device sends it no more (§17.12)`]],
        "one line, for the join alone");
    assert.deepEqual((await device(distro, { me: a.me, storage: a.storage, linkUp: false })).owed(), [["sent", R1]], "in storage too");
    const keys = keysBuiltFor(a);
    await a.establish();
    assert.deepEqual(carried(a), ["sent-copy"]);
    assert.deepEqual(keys, [keyOf(distro)], "encrypted to D, the distro it was made for");
    assert.equal(a.uploads[0].toString("base64"), packed, "the bytes packed and signed as D when the user sent it");
    assert.equal(a.syncs[0].sealed.toString("base64"), sealed, "and sealed for D then: the same bytes");
    assert.equal(a.uploads[0].subarray(0, 16).toString("hex"), lxmfHash(distro), "addressed to D");
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.events.filter((e) => e.kind === "distro-sent-copy").map((e) => e.detail), [{ to: R1.slice(0, 12), how: "packet" }]);
    await fanOut(distro, a.uploads[0], [b]);
    assert.deepEqual(stored, [[R1, "sent as D"]], "D's other device shows the sent message");
    changeDistro(a, distro);                 // D imported again
    await a.establish();
    assert.deepEqual(carried(a), ["sent-copy"], "nothing goes twice");
});

test("D replaced by D2: the sent-copy owed to D still goes to D (D's key, D's address, the same bytes), even when D2 is taken while it is built; one made under D2 goes to D2", async (t) => {
    fakeClock(t);
    const d1 = await Identity.create();
    const d2 = await Identity.create();
    const a = await device(d1, { linkUp: false, proofs: "manual" });
    const b = await device(d1);
    const stored = [];
    b.env.MsgStore = { add: (peer, record) => { stored.push([peer, record.content]); return record; }, get: () => [] };
    await a.self._sendDistroSentCopy(R1, "", "sent as D1");
    const { packed: packed1, sealed: sealed1 } = a.env.DistroOutboxStore.list()[0];
    const keys = keysBuiltFor(a);
    const hold = holdFirstBuild(a);
    const flush = a.establish();          // lists [the sent-copy for D1]; its stamp is mined
    await settle();
    changeDistro(a, d2);                  // the user imports D2 meanwhile
    hold.release();
    await flush;
    await settle();
    // Review of 145ca2f: it was dropped at the change, and the build was
    // not sent ("left behind by a change of distro").
    assert.deepEqual(carried(a), ["sent-copy"], "built and sent all the same");
    assert.deepEqual(keys, [keyOf(d1)]);
    assert.equal(a.uploads[0].toString("base64"), packed1, "never packed again");
    assert.equal(a.syncs[0].sealed.toString("base64"), sealed1, "the message sealed for D1 when it was owed");
    assert.equal(a.uploads[0].subarray(0, 16).toString("hex"), lxmfHash(d1), "never addressed to D2");
    assert.equal(a.logged.filter(([, line]) => line.includes("no longer holds")).length, 0, "nothing dropped, nothing said");
    await a.self._sendDistroSentCopy(R1, "", "sent as D2");
    await settle();
    assert.deepEqual(keys, [keyOf(d1), keyOf(d2)]);
    assert.equal(a.uploads[1].subarray(0, 16).toString("hex"), lxmfHash(d2));
    a.prove(a.proofKeys[0]);
    a.prove(a.proofKeys[1]);
    await settle();
    assert.deepEqual(a.owed(), []);
    await fanOut(d1, a.uploads[0], [b]);
    assert.deepEqual(stored, [[R1, "sent as D1"]], "D1's other device shows the message sent as D1");
});

test("D replaced by D2 and then taken again with no link up in between: the join owed to D is dropped at the first change and never sent; the sent-copy goes once", async (t) => {
    fakeClock(t);
    const d1 = await Identity.create();
    const d2 = await Identity.create();
    const a = await device(d1, { linkUp: false });
    await a.self.joinChannel(CH);
    await a.self._sendDistroSentCopy(R1, "", "sent as D1");
    changeDistro(a, d2);
    assert.deepEqual(a.owed(), [["sent", R1]]);
    assert.equal(a.logged.filter(([level, line]) => level === "warn" && line.includes("a distro this device no longer holds — dropped")).length, 1,
        "one line, for the join; the sent-copy is still owed");
    changeDistro(a, d1);
    const keys = keysBuiltFor(a);
    await a.establish();
    await settle();
    assert.deepEqual(carried(a), ["sent-copy"], "the join never; the sent-copy once");
    assert.deepEqual(keys, [keyOf(d1)]);
    assert.deepEqual(a.owed(), []);
});

test("a sent-copy kept before entries carried the distro's key, owed to a distro given up, is never encrypted to the one held: said, still owed, and it goes once that distro is held again", async (t) => {
    fakeClock(t);
    const d1 = await Identity.create();
    const d2 = await Identity.create();
    const a = await device(d1, { linkUp: false });
    await a.self._sendDistroSentCopy(R1, "", "sent as D1");
    // As Retichat-js 145ca2f stored it: no distroKey (and so, from before the distro sync proof, nothing sealed).
    const { distroKey, sealed, ...old } = a.env.DistroOutboxStore.list()[0];
    assert.equal(distroKey, keyOf(d1), "entries carry their distro's key now");
    assert.ok(sealed, "and its sealed message");
    a.env.DistroOutboxStore.put(old);
    changeDistro(a, d2);
    const keys = keysBuiltFor(a);
    await a.establish();
    assert.deepEqual([keys, a.uploads.length], [[], 0], "not built with D2's key");
    assert.deepEqual(a.owed(), [["sent", R1]]);
    assert.ok(a.logged.some(([level, line]) => level === "warn"
        && line.includes(`the sent-copy for ${R1.slice(0, 8)} (§17.11) is owed to ${lxmfHash(d1).slice(0, 8)}, which this device no longer holds, and was kept without that distro's key`)));
    changeDistro(a, d1);
    await a.establish();
    assert.deepEqual([keys, a.uploads.length], [[keyOf(d1)], 1]);
});

/**
 * `d`'s rfed.link run by the shipped _ensureRfedLink over links the test
 * drives (the device's endpoint opens each, openLink, PENDING):
 * `attempt()` asks for the link as a request does, which makes a new one
 * only when none is up or on its way (a STALE one is handed out again),
 * PENDING until `up(link)` delivers its "up" (identify, then the hello,
 * which the node accepts; the run after it sends what is owed, as
 * _runAfterHello does on a new link); `close(link)` closes it (its requests
 * fail, then its "closed"); `recover(link)` delivers its "active" (a STALE
 * link heard from again).
 */
function shippedRfedLinks(d) {
    let flush = null;
    Object.assign(d.self, {
        _rfedLinkPromises: new Map(), _rfedServiceReady: new Set(["link"]), _rfedLinkState: new Map(),
        _getRfedDest: () => ({ hash: fromHex(Rfed.linkAddress(RFED)) }),
        _waitForRfedService: async () => {},
        _onRfedLinkEstablished: (key, link) => { flush = d.self._sendDistroOutbox(link, "hello"); },
        _onRfedLinkClosed() {},
    });
    install(d.self, {
        ...d.env, rttMs: fn("rttMs", "link", {}), RFED_LINK_IDLE: "idle", RFED_LINK_ESTABLISHING: "establishing",
        RFED_LINK_ESTABLISHED: "established", RFED_LINK_FAILED: "link_failed", RFED_PERSISTENT_KEYS: ["link"],
        RFED_LINK_MAX_REQUEST_SIZE: 1_000_000,
    }, ["_ensureRfedLink()", "async _sayHello(link)"]);
    return {
        attempt: () => {
            d.self._ensureRfedLink().catch(() => {});
            return d.links.at(-1);
        },
        up: async (link) => {
            link.state = LinkState.ACTIVE;
            link.emit("up", link);
            await settle();
            await flush;
        },
        close: async (link) => { link.close(); await settle(); },
        recover: async (link) => { link.state = LinkState.ACTIVE; link.emit("active", link); await settle(); },
    };
}

// A STALE rfed.link is never replaced while it is open: _ensureRfedLink
// hands out its promise until the link's own close, and its keepalive
// watchdog decides (RFed.md §3; DESIGN_PRINCIPLES §3). Being STALE is none
// of the events of §3's exception for what a device owes its distro (a
// packet lost, a link closed, the connection stopped), so it decides
// nothing; its recovery is a coming-up. Review of 3411e19 (on the
// propagation link that carried these before): a replacement decided the
// upload lost, and the new link uploaded C again.
test("a STALE rfed.link is not replaced and decides nothing: its recovery does not send C again while the first is open, and the node's answer on it settles it; one Distro Sync, one stamp, one fan-out", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false, proofs: "manual" });
    const b = await device(distro);
    const links = shippedRfedLinks(a);
    const first = links.attempt();
    await links.up(first);
    assert.deepEqual([first.identified, a.link()], [a.me, first], "identified as the device and its hello accepted: rfed.link is up");
    assert.equal(first.requests[0].path, Rfed.PATH.HELLO);
    await a.self.joinChannel(CH);
    await settle();
    assert.equal(first.syncs.length, 1, "sent on the link that is up");
    first.state = LinkState.STALE;                  // STALE: nothing heard for staleTime
    assert.equal(links.attempt(), first, "asked for now, the STALE link is handed out: none is made beside it");
    assert.equal(a.links.length, 1);
    assert.deepEqual(errorsOf(a), []);
    assert.deepEqual(a.logged, []);
    assert.equal(a.owed().length, 1, "owed until the node answers");
    await links.recover(first);           // heard from again: a coming-up
    assert.deepEqual([first.syncs.length, a.stamps.length], [1, 1],
        "not sent again, nor a stamp mined, while the first is open (PROBE S1)");
    assert.equal(a.prove(), true, "the node had it: its answer comes on the same link");
    await settle();
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.sentEvents(), [["join", CH]], "said once");
    // The link's watchdog tears it down later: nothing is left on it to decide.
    await links.close(first);
    assert.deepEqual([a.uploads.length, errorsOf(a)], [1, []]);
    for (const upload of a.uploads) await fanOut(distro, upload, [b]);
    await settle();
    assert.deepEqual(b.syncEvents(), ["joined"]);
    assert.equal(b.events.filter((e) => e.kind === "distro-dup").length, 0, "one fan-out, no repeat");
});

// RFed.md §5.5: what is owed rides rfed.link, so its two comings-up are the
// events that send it (James's two of 2026-10-03, for the link that carries
// these messages): the run after a hello accepted on a new link, after the
// Distro's own step, and a STALE link's "recovered" (lib/reticulum's
// "active"). The propagation link carries none of it any more: it is
// lib/lxmf's client's now, whose events send nothing owed and cut nothing.
test("what is owed goes at rfed.link's two comings-up alone: a new link's hello (after the Distro's step) and its \"recovered\"; the propagation link's events send and cut none of it", async () => {
    const calls = (text) => (app.match(new RegExp(text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "g")) || []).length;
    assert.equal(calls("this._sendDistroOutbox("), 2, "two callers in the page");
    const run = methodBody("async _runAfterHello(link, hello, comingUp)");
    assert.ok(run.indexOf('if (comingUp && !gone()) await this._sendDistroOutbox(link, "hello");') > run.indexOf("await this._pullDistroMessages();"),
        "on a new link only, after the Distro's queue");
    assert.match(methodBody("_ensureRfedLink()"),
        /link\.on\("active", \(\) => \{\s*if \(this\._rfedCarrier\(\) !== link\) return;[^]*?this\._sendDistroOutbox\(link, "recovered"\);/);
    assert.match(methodBody("_ensureRfedLink()"), /this\._distroUploads\.cut\("rfed\.link closed before the node answered it", link\);/,
        "rfed.link's close cuts what waits on it");
    // The page runs no propagation link of its own any more, and lib/lxmf's
    // client, which does, has none of the page's outbox.
    for (const name of ["_establishPropagationLink", "_onPropagationLinkEstablished"]) assert.equal(app.includes(name), false, name);
    assert.doesNotMatch(await readFile(new URL("./lib/lxmf/client.js", import.meta.url), "utf8"),
        /_sendDistroOutbox|_distroUploads|_sendDistroNeverLeft/, "lib/lxmf's client");
});

// The shipped "close" listener: no answer to a Distro Sync on the link can
// come now, so each one still open is decided lost, said, and what it
// carried stays owed for the next coming-up (lib/distro_upload.js cut()).
// The next link is a new one, whose hello's run sends it. Until RFed
// version 3 a replaced propagation link's close sent it at once on a newer
// link that was up (James, 2026-10-03); rfed.link is never replaced while
// it is open, so no newer link is up at a close.
test("rfed.link's close before the node answers decides the upload then (said, still owed); the next link is a new one, and its hello's run sends C once", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false, proofs: "manual" });
    const links = shippedRfedLinks(a);
    const first = links.attempt();
    await links.up(first);
    await a.self.joinChannel(CH);
    await settle();
    first.state = LinkState.STALE;                  // STALE, then its watchdog's teardown
    await links.close(first);
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", "rfed.link closed before the node answered it"]]);
    assert.ok(a.logged.some(([level, line]) => level === "warn" && line.includes("still owed: it goes when rfed.link is next up")));
    assert.equal(a.link(), null, "no rfed.link now");
    const second = links.attempt();       // the next event's attempt: a new link, PENDING
    assert.notEqual(second, first);
    assert.deepEqual([second.syncs.length, a.owed().length], [0, 1], "nothing goes on a link that is not up");
    await links.up(second);               // its hello accepted: the next coming-up
    assert.deepEqual([first.syncs.length, second.syncs.length], [1, 1]);
    assert.deepEqual(second.syncs[0].sealed, first.syncs[0].sealed, "the same message");
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.sentEvents(), [["join", CH]]);
});

test("an upload decided in the same task as the next flush (the cut, then the flush) holds nothing back: decided is not in flight", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel(CH);
    await settle();
    // No microtask between the two: the old link's close decides the
    // upload, its in-flight entry not yet removed, and the next link's
    // hello flushes.
    a.closeLink();
    const flush = a.establish();
    await flush;
    await settle();
    assert.deepEqual(carried(a), [`join ${CH}`, `join ${CH}`]);
    assert.equal(a.links[1].syncs.length, 1);
});

test("a build for a link that has closed holds nothing back: the next link builds and sends the entry, and the old build sends nothing", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const hold = holdFirstBuild(a);
    await a.self.joinChannel(CH);         // its build for link1 is held
    a.closeLink();
    await a.establish();                  // link2, while link1's build is still under way
    await settle();
    assert.deepEqual(hold.built, [`join ${CH}`, `join ${CH}`]);
    assert.deepEqual([a.links[0].syncs.length, a.links[1].syncs.length], [0, 1]);
    hold.release();
    await settle();
    assert.deepEqual([a.links[0].syncs.length, a.links[1].syncs.length], [0, 1], "nothing onto the closed link, nor twice onto the new one");
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), []);
});

test("two flushes on one link: what the newer one uploaded and saw lost, the earlier one does not upload again; it goes on the link's next event", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false, proofs: "manual" });
    await a.self.joinChannel(CH);
    await a.self.joinChannel("public.other");
    const hold = holdFirstBuild(a);
    const flush = a.establish();          // the hello's flush: lists [CH, public.other]; CH's stamp is mined
    await settle();
    const link = a.link();
    await a.self._sendDistroOutbox(link, "recovered");   // the same link, STALE and heard from again
    assert.deepEqual(carried(a), ["join public.other"], "CH is being built for this link already");
    a.reportLost({ packetHashes: [a.proofKeys[0]], reason: "the exchange failed" });
    await settle();
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", "its packet was lost (the exchange failed)"]]);
    hold.release();                       // no link event after the loss
    await flush;
    await settle();
    // Review of 3411e19 (PROBE L): the "established" flush went on to
    // public.other, found it owed with nothing in flight, and uploaded it
    // again on the same link with no link event after its loss. Its loss
    // was decided after that flush's coming-up, so that flush leaves it.
    assert.deepEqual(carried(a), ["join public.other", `join ${CH}`], "the earlier flush ends the build it had begun, and leaves public.other");
    assert.deepEqual(hold.built, [`join ${CH}`, "join public.other"], "no stamp mined for public.other again");
    assert.equal(a.links.length, 1);
    await a.self._sendDistroOutbox(link, "recovered");   // the link's next event
    assert.deepEqual(carried(a), ["join public.other", `join ${CH}`, "join public.other"], "CH, still in flight, is left to its proof");
    a.prove(a.proofKeys[1]);
    a.prove(a.proofKeys[2]);
    await settle();
    assert.deepEqual(a.owed(), []);
});

// James, 2026-10-03: an upload is never sent again on the strength of its
// own failure alone; a failure waits for the next coming-up, even when a
// flush is already running on the link that is up. Review of 145ca2f
// (verifier probes VRF1-VRF3): a flush checked each entry only against
// _stillOwed and the in-flight map, which the loss clears, so a flush under
// way uploaded again at once an entry whose upload was made outside it and
// was decided while it built an earlier entry.

for (const [kind, make, what] of [
    ["the user's own join", (a) => a.self.joinChannel(CH), `join ${CH}`],
    ["a §17.11 sent-copy", (a) => a.self._sendDistroSentCopy(R1, "", "sent as the distro"), "sent-copy"],
]) {
    for (const next of ["recovered", "hello"]) {
        test(`${kind}, uploaded outside the flush that is running and reported lost while that flush builds an earlier entry, is not uploaded by that flush: it goes once on the link's next coming-up ("${next}")`, async (t) => {
            fakeClock(t);
            const distro = await Identity.create();
            const a = await device(distro, { proofs: "manual" });
            const link = a.link();
            // Y: its upload was lost before; it goes on the next coming-up.
            await a.self.joinChannel("public.yyy");
            await settle();
            a.reportLost({ packetHashes: [a.proofKeys[0]], reason: "the exchange failed" });
            await settle();
            // X: uploaded at once, on the link that is up.
            await make(a);
            await settle();
            assert.deepEqual(carried(a), ["join public.yyy", what]);
            const hold = holdFirstBuild(a);
            // The link, STALE, is heard from again: the flush lists [Y, X];
            // Y's stamp is mined, X is in flight.
            const flush = a.self._sendDistroOutbox(link, "recovered");
            await settle();
            assert.deepEqual(hold.built, ["join public.yyy"]);
            a.reportLost({ packetHashes: [a.proofKeys[1]], reason: "the exchange failed again" });
            await settle();
            assert.ok(a.logged.some(([, line]) => line.includes("(the exchange failed again) — still owed: it goes when rfed.link is next up")));
            hold.release();
            await flush;
            await settle();
            // Review of 145ca2f (VRF1, VRF2): X went again here, on the same
            // link, with no link event after its loss.
            assert.deepEqual(carried(a), ["join public.yyy", what, "join public.yyy"], "Y goes; X does not");
            assert.deepEqual(hold.built, ["join public.yyy"], "no stamp mined for X");
            // The next coming-up sends X, once: the same link heard from
            // again, where Y, in flight, is left to its answer; or the hello
            // of a new link after the old one's close, which decided Y too.
            if (next === "recovered") {
                await a.self._sendDistroOutbox(link, "recovered");
                await settle();
                assert.deepEqual(carried(a), ["join public.yyy", what, "join public.yyy", what]);
            } else {
                a.closeLink();
                await a.establish();
                await settle();
                assert.deepEqual(carried(a), ["join public.yyy", what, "join public.yyy", "join public.yyy", what]);
            }
            for (const key of a.proofKeys.slice(-2)) assert.equal(a.prove(key), true);
            await settle();
            assert.deepEqual(a.owed(), []);
        });
    }
}

// The same rule for an upload an earlier flush made: its failure is recorded
// at the coming-up current when it is decided, not at the coming-up of the
// flush that uploaded it. Review of 74fbbcd (RV1): recorded at the uploading
// flush's coming-up, it passed every test, and a later flush on the same
// link uploaded it again at once on its own failure, the round-3 blocking
// bug for uploads a flush made.
for (const [kind, make, what] of [
    ["a join", (a) => a.self.joinChannel(CH), `join ${CH}`],
    ["a §17.11 sent-copy", (a) => a.self._sendDistroSentCopy(R1, "", "sent as the distro"), "sent-copy"],
]) {
    for (const earlier of ["hello", "recovered"]) {
        test(`${kind} uploaded by an earlier flush ("${earlier}") and reported lost while a later flush on the same link builds an earlier entry is not uploaded by that later flush: it goes once on the next coming-up`, async (t) => {
            fakeClock(t);
            const distro = await Identity.create();
            const a = await device(distro, { linkUp: earlier === "recovered", proofs: "manual" });
            // Y, then X, owed while no link is up (none yet, or one STALE).
            if (earlier === "recovered") a.link().state = LinkState.STALE;
            await a.self.joinChannel("public.yyy");
            await make(a);
            await settle();
            assert.deepEqual(carried(a), []);
            let link = a.link();
            if (earlier === "recovered") {
                link.state = LinkState.ACTIVE;
                await a.self._sendDistroOutbox(link, "recovered");
            } else {
                link = await a.establish();
            }
            await settle();
            assert.deepEqual(carried(a), ["join public.yyy", what], "the earlier flush uploads Y and X");
            a.reportLost({ packetHashes: [a.proofKeys[0]], reason: "the exchange failed" });   // Y lost
            await settle();
            const hold = holdFirstBuild(a);
            // The link, STALE, is heard from again: the flush lists [Y, X];
            // Y's stamp is mined, X is in flight.
            const flush = a.self._sendDistroOutbox(link, "recovered");
            await settle();
            assert.deepEqual(hold.built, ["join public.yyy"]);
            // X, the earlier flush's upload, is reported lost now.
            a.reportLost({ packetHashes: [a.proofKeys[1]], reason: "the exchange failed again" });
            await settle();
            assert.ok(a.logged.some(([, line]) => line.includes("(the exchange failed again) — still owed: it goes when rfed.link is next up")));
            hold.release();
            await flush;
            await settle();
            assert.deepEqual(carried(a), ["join public.yyy", what, "join public.yyy"], "Y goes; X does not");
            assert.deepEqual(hold.built, ["join public.yyy"], "no stamp mined for X");
            await a.self._sendDistroOutbox(link, "recovered");    // the next coming-up
            await settle();
            assert.deepEqual(carried(a), ["join public.yyy", what, "join public.yyy", what], "X goes once; Y, in flight, is left to its proof");
            a.prove(a.proofKeys[2]);
            a.prove(a.proofKeys[3]);
            await settle();
            assert.deepEqual(a.owed(), []);
        });
    }
}

test("the proof of an earlier action on a channel does not clear the failure of the later one: a flush under way still leaves the later one for the next coming-up", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const link = a.link();
    await a.self.joinChannel("public.yyy");
    await settle();
    a.reportLost({ packetHashes: [a.proofKeys[0]], reason: "the exchange failed" });
    await settle();
    await a.self.joinChannel(CH);            // C1, in flight
    await settle();
    clock.now += 10;
    await a.self.leaveChannel(CH);           // C2, in flight; it replaces C1
    await settle();
    assert.deepEqual(carried(a), ["join public.yyy", `join ${CH}`, `leave ${CH}`]);
    const hold = holdFirstBuild(a);
    const flush = a.self._sendDistroOutbox(link, "recovered");   // lists [Y, C2]; Y's stamp is mined
    await settle();
    a.reportLost({ packetHashes: [a.proofKeys[2]], reason: "the exchange failed again" });   // C2 lost
    await settle();
    assert.equal(a.prove(a.proofKeys[1]), true, "C1, the join, is proved");
    await settle();
    hold.release();
    await flush;
    await settle();
    assert.deepEqual(carried(a), ["join public.yyy", `join ${CH}`, `leave ${CH}`, "join public.yyy"], "the leave is not uploaded again by this flush");
    await a.self._sendDistroOutbox(link, "recovered");
    assert.deepEqual(carried(a).slice(4), [`leave ${CH}`], "it goes on the next coming-up");
});

test("an upload whose build fails while a flush that listed it builds an earlier entry is not built again by that flush: it goes on the next coming-up", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const link = a.link();
    await a.self.joinChannel("public.yyy");
    await settle();
    a.reportLost({ packetHashes: [a.proofKeys[0]], reason: "the exchange failed" });
    await settle();
    // The first two builds are held, X's to fail and Y's to finish; any
    // later one finishes at once.
    const builds = [];
    a.self._computePropagationStamp = (material) => {
        const what = stampedFor(a, material);
        if (builds.length >= 2) {
            builds.push({ what });
            return Promise.resolve(stampOf(material));
        }
        return new Promise((resolve, reject) => builds.push({ what, resolve: () => resolve(stampOf(material)), reject }));
    };
    await a.self.joinChannel(CH);            // X: its build, the user's own, is under way
    const flush = a.self._sendDistroOutbox(link, "recovered");   // lists [Y, X]; Y is built, X is being built
    await settle();
    assert.deepEqual(builds.map((b) => b.what), [`join ${CH}`, "join public.yyy"]);
    builds[0].reject(new Error("the stamp could not be made"));
    await settle();
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", "its packet was lost (the exchange failed)"], ["distro-channel-sync", "the stamp could not be made"]]);
    builds[1].resolve();
    await flush;
    await settle();
    assert.deepEqual(builds.map((b) => b.what), [`join ${CH}`, "join public.yyy"], "X is not built again by this flush");
    assert.deepEqual(carried(a), ["join public.yyy", "join public.yyy"]);
    await a.self._sendDistroOutbox(link, "recovered");    // the next coming-up
    await settle();
    assert.deepEqual(builds.slice(2).map((b) => b.what), [`join ${CH}`]);
    assert.deepEqual(carried(a), ["join public.yyy", "join public.yyy", `join ${CH}`]);
});

test("the failure of an earlier action on a channel does not hold back the later one, never uploaded, from the flush under way", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const link = a.link();
    await a.self.joinChannel("public.yyy");
    await settle();
    a.reportLost({ packetHashes: [a.proofKeys[0]], reason: "the exchange failed" });
    await settle();
    await a.self.joinChannel(CH);            // C1, in flight
    await settle();
    link.state = LinkState.STALE;                       // STALE
    clock.now += 10;
    await a.self.leaveChannel(CH);           // C2, owed, not uploaded on a STALE link
    await settle();
    assert.deepEqual(carried(a), ["join public.yyy", `join ${CH}`]);
    const hold = holdFirstBuild(a);
    link.state = LinkState.ACTIVE;
    const flush = a.self._sendDistroOutbox(link, "recovered");   // lists [Y, C2]; Y's stamp is mined
    await settle();
    a.reportLost({ packetHashes: [a.proofKeys[1]], reason: "the exchange failed again" });   // C1 lost
    await settle();
    hold.release();
    await flush;
    await settle();
    assert.deepEqual(carried(a), ["join public.yyy", `join ${CH}`, "join public.yyy", `leave ${CH}`],
        "C2 goes in this flush: the failure was C1's, which C2 replaced");
});

test("rfed.link's close that finds an upload owed no more (a later action replaced it) says nothing of it and raises nothing; the next hello mines and sends only the later action", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false, proofs: "manual" });
    const links = shippedRfedLinks(a);
    const first = links.attempt();
    await links.up(first);
    let builds = 0;
    a.self._computePropagationStamp = async (material) => { builds++; return stampOf(material); };
    await a.self.joinChannel(CH);
    await settle();
    clock.now += 10;
    await a.self.leaveChannel(CH);           // replaces the join, and goes at once on the same link
    await settle();
    assert.deepEqual([first.syncs.length, builds], [2, 2]);
    await links.close(first);
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", "rfed.link closed before the node answered it"]], "the leave's alone");
    const second = links.attempt();
    await links.up(second);
    assert.deepEqual([carried(a), builds], [[`join ${CH}`, `leave ${CH}`, `leave ${CH}`], 3], "the join is not built or sent again");
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), []);
});

test("disconnect() with a Distro Sync open on rfed.link, though the link's close throws: nothing is built or sent then; the next connection's hello sends it once", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    let builds = 0;
    a.self._computePropagationStamp = async (material) => { builds++; return stampOf(material); };
    await a.self.joinChannel(CH);
    await settle();
    const first = a.link();
    first.close = () => { throw new Error("close threw"); };   // left ACTIVE (disconnect() catches it)
    disconnectOf(a)();
    await settle();
    assert.deepEqual([first.state, first.syncs.length, builds], [LinkState.ACTIVE, 1, 1], "a stopped connection sends nothing at once");
    assert.equal(a.link(), null, "and it let go of the link");
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", "the connection stopped before the RFed node answered it"]]);
    assert.ok(a.logged.some(([, line]) => line.includes("the connection stopped before the RFed node answered it — still owed: it goes when rfed.link is next up")));
    const link = await a.establish();        // the next connection
    await settle();
    assert.deepEqual([link.syncs.length, builds], [1, 2]);
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), []);
});

// A failure record belongs to one message (lib/distro_outbox.js
// UnprovedUploads): a decision about one message never replaces or clears
// another's record. Review of 367b266 (verifier probe VR4-OW): the record
// was kept per channel id and written whatever it held. When the upload of
// an older action, still open, was decided after the upload of the newer
// action on the same channel had been reported lost, the older one's record
// replaced the newer one's; the flush under way, building an earlier entry,
// then found no record of the newer message and uploaded it again at once,
// on its own failure alone, after the log had said it would wait for the
// next coming-up. (On the propagation link the older upload was open on a
// link a newer one had replaced; rfed.link is not replaced while it is
// open, so here both are open on the one link, and that link's close would
// decide both at once and end the flush.)

/** Names for the messages `d` owes, and what each upload of `d` carried by
 *  those names. */
function messageNames(d) {
    const names = new Map();
    const of = (packed) => names.get(Buffer.from(packed).toString("base64")) ?? "?";
    return {
        /** The entry owed last (the newest), named `name`; returned. */
        name(name) {
            const entry = d.env.DistroOutboxStore.list().at(-1);
            names.set(entry.packed, name);
            return entry;
        },
        of,
        went: () => d.uploads.map(of),
    };
}

const R2 = "fedcba9876543210fedcba9876543210";

for (const [kind, makeOlder, makeNewer] of [
    ["a join, then a leave of the same channel", (a) => a.self.joinChannel(CH), (a) => a.self.leaveChannel(CH)],
    ["a §17.11 sent-copy, then another", (a) => a.self._sendDistroSentCopy(R1, "", "the first"), (a) => a.self._sendDistroSentCopy(R2, "", "the second")],
]) {
    const sameChannel = kind.startsWith("a join");
    for (const [when, before, after] of [
        ["reported lost after", null, "lost"],
        ["answered after", null, "proved"],
        ["reported lost before and answered late after", "lost", "proved"],
    ]) {
        test(`${kind}: the older one's upload, still open, ${when} the newer one's upload is reported lost while a flush that lists the newer builds an earlier entry: that flush does not upload the newer, which goes once on the next coming-up`, async (t) => {
            const clock = fakeClock(t);
            const distro = await Identity.create();
            const a = await device(distro, { linkUp: false, proofs: "manual" });
            const n = messageNames(a);
            const unproved = a.self._distroUnproved;
            const link = await a.establish();                     // coming-up 1
            await a.self.joinChannel("public.yyy");               // Y (key 0)
            await settle();
            n.name("Y");
            a.reportLost({ packetHashes: [a.proofKeys[0]], reason: "the exchange failed" });
            await settle();
            await makeOlder(a);                                    // key 1; its answer does not come
            await settle();
            const older = n.name("older");
            link.state = LinkState.STALE;                                    // STALE, then heard from again
            await a.recover(link);                                 // coming-up 2: Y goes (key 2); the older is open, left to its answer
            assert.deepEqual(n.went(), ["Y", "older", "Y"]);
            a.reportLost({ packetHashes: [a.proofKeys[2]], reason: "the exchange failed" });
            await settle();
            clock.now += 10;
            await makeNewer(a);                                    // at once (key 3)
            await settle();
            const newer = n.name("newer");
            assert.deepEqual(n.went(), ["Y", "older", "Y", "newer"]);
            assert.equal(a.owed().length, sameChannel ? 2 : 3, sameChannel ? "the leave replaced the join" : "both sent-copies are owed");
            const hold = holdFirstBuild(a);
            link.state = LinkState.STALE;
            const flush = a.recover(link);                         // coming-up 3: lists Y first, and mines Y's stamp
            await settle();
            assert.deepEqual(hold.built, ["join public.yyy"]);
            const decideOlder = async (how) => {
                if (how === "lost") a.reportLost({ packetHashes: [a.proofKeys[1]], reason: "the exchange failed for the older" });
                else assert.equal(a.prove(a.proofKeys[1]), true, "the node's answer to it, which the loss report did not stop");
                await settle();
            };
            if (before) await decideOlder(before);
            a.reportLost({ packetHashes: [a.proofKeys[3]], reason: "the exchange failed for the newer" });
            await settle();
            if (after) await decideOlder(after);
            assert.ok(a.logged.some(([level, line]) => level === "warn"
                && line.includes("(the exchange failed for the newer) — still owed: it goes when rfed.link is next up")), JSON.stringify(a.logged));
            hold.release();
            await flush;
            for (let i = 0; i < 4; i++) await settle();
            assert.deepEqual(n.went().slice(4), ["Y"], "Y goes; the newer is not uploaded again by this flush");
            assert.deepEqual(hold.built, ["join public.yyy"], "and no stamp is mined for it");
            assert.equal(unproved.at(newer), 3, "the newer one's failure, at coming-up 3, is its own record");
            if (sameChannel) assert.equal(unproved.at(older), undefined, "the join, owed no more, keeps no record");
            link.state = LinkState.STALE;
            await a.recover(link);                                 // coming-up 4
            // A sent-copy whose upload was lost, never answered, is owed
            // still, and goes on this coming-up as well; a join the leave
            // replaced, or a copy the node answered, goes no more.
            const olderAgain = !sameChannel && when === "reported lost after";
            assert.deepEqual(n.went().slice(5), olderAgain ? ["older", "newer"] : ["newer"], "the newer goes once, on the next coming-up");
            for (const key of a.proofKeys.slice(4)) assert.equal(a.prove(key), true);
            await settle();
            assert.deepEqual(a.owed(), []);
            assert.equal(unproved.size, 0, "no record is kept for a message owed no more");
        });
    }
}

test("an older action's build that throws after the newer action's upload on the same channel was reported lost changes nothing for the newer: the flush under way that lists it does not upload it, and it goes once on the next coming-up", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const n = messageNames(a);
    const unproved = a.self._distroUnproved;
    const link = a.link();
    link.state = LinkState.STALE;                       // STALE: what is made now is owed, not uploaded
    await a.self.joinChannel(CH);
    const join = n.name("join");
    await a.self.joinChannel("public.yyy");
    n.name("Y");
    // Build 0 (the join's, in the first flush) and build 2 (Y's, in the
    // second) are held; any other finishes at once.
    const builds = [];
    a.self._computePropagationStamp = (material) => {
        const build = { packed: a.opened(material.subarray(Rfed.SYNC_MARK.length)) };
        builds.push(build);
        if (builds.length !== 1 && builds.length !== 3) return Promise.resolve(stampOf(material));
        return new Promise((resolve, reject) => Object.assign(build, { resolve: () => resolve(stampOf(material)), reject }));
    };
    const built = () => builds.map((b) => n.of(b.packed));
    link.state = LinkState.ACTIVE;
    const flush1 = a.self._sendDistroOutbox(link, "recovered");     // coming-up 1: lists [join, Y]; the join's build is held
    await settle();
    clock.now += 10;
    await a.self.leaveChannel(CH);           // replaces the join, and goes at once (key 0)
    await settle();
    const leave = n.name("leave");
    assert.deepEqual(n.went(), ["leave"]);
    const flush2 = a.self._sendDistroOutbox(link, "recovered");     // coming-up 2: lists [Y, leave]; Y's build is held
    await settle();
    assert.deepEqual(built(), ["join", "leave", "Y"]);
    a.reportLost({ packetHashes: [a.proofKeys[0]], reason: "the exchange failed" });   // the leave's upload, lost
    await settle();
    builds[0].reject(new Error("the join's build threw"));         // the join's, decided after it
    await settle();
    builds[2].resolve();
    await flush1;
    await flush2;
    await settle();
    // Review of 367b266 (VR4-OW, through the build's failure): the join's
    // record replaced the leave's, and flush 2 uploaded the leave again.
    assert.deepEqual(n.went(), ["leave", "Y"], "the flush under way does not upload the leave again");
    assert.deepEqual(built(), ["join", "leave", "Y"], "nor mines a stamp for it");
    assert.deepEqual([unproved.at(join), unproved.at(leave)], [undefined, 2], "the join, owed no more, keeps no record; the leave keeps its own");
    await a.self._sendDistroOutbox(link, "recovered");             // coming-up 3
    await settle();
    assert.deepEqual(n.went(), ["leave", "Y", "leave"], "it goes once on the next coming-up");
    for (const key of a.proofKeys.slice(1)) assert.equal(a.prove(key), true);
    await settle();
    assert.deepEqual(a.owed(), []);
    assert.equal(unproved.size, 0);
});

test("D given up while a flush builds an earlier entry: the drop takes only the records of the membership messages it drops; a sent-copy reported lost meanwhile is not uploaded by that flush, and goes once, to D, on the next coming-up", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const n = messageNames(a);
    const unproved = a.self._distroUnproved;
    const link = a.link();
    await a.self.joinChannel("public.yyy");                         // Y (key 0)
    await settle();
    const y = n.name("Y");
    a.reportLost({ packetHashes: [a.proofKeys[0]], reason: "the exchange failed" });
    await settle();
    await a.self._sendDistroSentCopy(R1, "", "sent as D");          // S, at once (key 1)
    await settle();
    const s = n.name("S");
    const hold = holdFirstBuild(a);
    const flush = a.self._sendDistroOutbox(link, "recovered");      // coming-up 1: lists [Y, S]; Y's build is held
    await settle();
    assert.deepEqual(hold.built, ["join public.yyy"]);
    a.reportLost({ packetHashes: [a.proofKeys[1]], reason: "the exchange failed for S" });
    await settle();
    assert.deepEqual([unproved.at(y), unproved.at(s)], [0, 1]);
    changeDistro(a, null);                    // D forgotten: Y, a membership message, is dropped; S stays owed
    assert.deepEqual([unproved.at(y), unproved.at(s)], [undefined, 1], "Y's record goes with Y, and S keeps its own");
    hold.release();
    await flush;
    await settle();
    assert.deepEqual(n.went(), ["Y", "S"], "Y, dropped, is not sent; S is not uploaded again by this flush");
    assert.deepEqual(hold.built, ["join public.yyy"], "no stamp is mined for S");
    await a.self._sendDistroOutbox(link, "recovered");              // coming-up 2
    await settle();
    assert.deepEqual(n.went(), ["Y", "S", "S"], "S goes once, on the next coming-up");
    assert.equal(a.uploads.at(-1).subarray(0, 16).toString("hex"), lxmfHash(distro), "to D, the distro it was made for");
    assert.equal(a.prove(a.proofKeys[2]), true);
    await settle();
    assert.deepEqual(a.owed(), []);
    assert.equal(unproved.size, 0);
});

test("a message's failure record goes when the message is owed no more: a failed join replaced by a leave leaves no record behind, and the leave's failure is its own record", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const n = messageNames(a);
    const unproved = a.self._distroUnproved;
    await a.self.joinChannel(CH);                                    // key 0
    await settle();
    const join = n.name("join");
    a.reportLost({ packetHashes: [a.proofKeys[0]], reason: "the exchange failed" });
    await settle();
    assert.deepEqual([unproved.at(join), unproved.size], [0, 1]);
    clock.now += 10;
    await a.self.leaveChannel(CH);                                   // replaces the join; at once (key 1)
    await settle();
    const leave = n.name("leave");
    assert.deepEqual([unproved.at(join), unproved.size], [undefined, 0], "the join's record goes with the join");
    a.reportLost({ packetHashes: [a.proofKeys[1]], reason: "the exchange failed again" });
    await settle();
    assert.deepEqual([unproved.at(leave), unproved.size], [0, 1]);
    await a.self._sendDistroOutbox(a.link(), "recovered");  // coming-up 1
    await settle();
    assert.deepEqual(n.went(), ["join", "leave", "leave"]);
    assert.equal(a.prove(a.proofKeys[2]), true);
    await settle();
    assert.deepEqual([a.owed(), unproved.size], [[], 0]);
});

test("a failure decided in the same task as the next coming-up, before it, is taken by that coming-up's flush", async (t) => {
    // The failure is recorded when it is decided (lib/distro_upload.js
    // onLost), not when its promise's handlers run a task later: the close
    // of the current link, then a new link's hello.
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel(CH);
    await settle();
    a.closeLink();
    const link = await a.establish();
    await settle();
    assert.deepEqual(link.syncs.length, 1);
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), []);
});

test("D given up while C's upload is on the wire: the line says the upload cannot be taken back, and the node's proof of it is said; one being built is not sent, and its line says only that it goes no more", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel(CH);
    await settle();
    assert.equal(a.uploads.length, 1, "on the wire");
    changeDistro(a, null);
    // Review of 3411e19 (PROBE G): the line said "dropped, never sent", and
    // the node's proof then said it had propagated.
    assert.deepEqual(a.logged, [["warn", `[distro] ⚠️ the join of #${CH} (§17.12) was owed to ${lxmfHash(distro).slice(0, 8)}, a distro this device no longer holds — dropped: this device sends it no more; `
        + "one Distro Sync of it has already left on rfed.link and cannot be taken back: if the node takes it, the distro's devices get it (§17.12)"]]);
    assert.deepEqual(a.owed(), []);
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.sentEvents(), [["join", CH]]);

    const c = await device(distro, { proofs: "manual" });
    const hold = holdFirstBuild(c);
    await c.self.joinChannel(CH);
    changeDistro(c, null);                // while its stamp is mined
    assert.deepEqual(c.logged, [["warn", `[distro] ⚠️ the join of #${CH} (§17.12) was owed to ${lxmfHash(distro).slice(0, 8)}, a distro this device no longer holds — dropped: this device sends it no more (§17.12)`]]);
    hold.release();
    await settle();
    assert.deepEqual([c.uploads.length, c.owed().length], [0, 0]);

    // A leave made while the link is STALE, owed and not uploaded, with the
    // join it replaced still on the wire: that upload is not the leave's.
    const f = await device(distro, { proofs: "manual" });
    await f.self.joinChannel(CH);
    await settle();
    f.link().state = LinkState.STALE;
    await f.self.leaveChannel(CH);
    await settle();
    assert.deepEqual(carried(f), [`join ${CH}`]);
    changeDistro(f, null);
    assert.deepEqual(f.logged, [["warn", `[distro] ⚠️ the leave of #${CH} (§17.12) was owed to ${lxmfHash(distro).slice(0, 8)}, a distro this device no longer holds — dropped: this device sends it no more (§17.12)`]]);

    // One whose upload was decided in this same task is not on the wire.
    const e = await device(distro, { proofs: "manual" });
    await e.self.joinChannel(CH);
    await settle();
    e.closeLink();
    changeDistro(e, null);
    assert.ok(e.logged.some(([, line]) => line.endsWith("dropped: this device sends it no more (§17.12)")), JSON.stringify(e.logged));
});

test("an upload cut after a later action replaced its C, or after its distro was given up, is not said to be owed and raises no error", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel(CH);
    await settle();
    clock.now += 10;
    await a.self.leaveChannel(CH);        // replaces the join, which is in flight
    await settle();
    assert.deepEqual(carried(a), [`join ${CH}`, `leave ${CH}`]);
    a.closeLink();
    await settle();
    // Review of a448e98 (PROBE S2): the join's cut said "still owed: it
    // goes when the propagation link is next up" and raised the error too,
    // though nothing was owed for it.
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", "rfed.link closed before the node answered it"]], "the leave's alone");
    const stillOwed = a.logged.filter(([, line]) => line.includes("still owed"));
    assert.equal(stillOwed.length, 1);
    assert.match(stillOwed[0][1], /the leave of/);
    await a.establish();
    assert.deepEqual(carried(a), [`join ${CH}`, `leave ${CH}`, `leave ${CH}`]);

    // The distro given up while C's upload waits for its proof.
    const c = await device(distro, { proofs: "manual" });
    await c.self.joinChannel(CH);
    await settle();
    changeDistro(c, null);
    c.closeLink();
    await settle();
    assert.deepEqual(errorsOf(c), []);
    assert.equal(c.logged.filter(([, line]) => line.includes("still owed")).length, 0);
});

// ═════════════════════════════════════════════════════════════════════════
//  An upload that never left the device (James, 2026-10-06; DESIGN_PRINCIPLES
//  §3, what a device owes its distro): no interface could carry it, so
//  nothing was sent and it is no failure. It goes when the exchange is back,
//  an event like the others, as well as at the next coming-up; a loss after
//  the packet left still waits for the next coming-up. On staging a short
//  network drop left an Android phone's propagation link up, so no coming-up
//  followed and the owed upload waited 35 s for an unrelated close.
//  exchange_truth.test.mjs runs it over the real PostInterface.
// ═════════════════════════════════════════════════════════════════════════

/** The one entry `d` owes, as the outbox holds it. */
const theEntry = (d) => {
    const owed = d.env.DistroOutboxStore.list();
    assert.equal(owed.length, 1, "one message owed");
    return owed[0];
};

/** The Distro Sync a user's action made has left (its stamp mined), and
 *  what the exchange says of its packet, on a later task, is heard. */
const reported = async () => { await settle(); await settle(); };

test("C whose packet never left because the exchange was down is no failure: nothing is sent, said or counted, and it goes when the exchange is back, once, the same message", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.exchange.down = true;
    await a.self.joinChannel("public.tea");
    await reported();
    const entry = theEntry(a);
    assert.deepEqual([a.uploads.length, a.refused.length], [0, 1], "the exchange refused its packet: nothing was sent");
    assert.deepEqual(a.events.filter((e) => e.kind === "error"), [], "no failure, so none is reported to the Harness");
    assert.deepEqual(a.logged, [], "and none is warned or errored in the log");
    assert.deepEqual(a.sentEvents(), [], "nor said sent");
    assert.deepEqual(a.owed(), [["channel", "join", "public.tea", clock.now]], "still owed");
    assert.equal(a.self._distroUnproved.neverLeft(entry), true, "recorded as never left");
    assert.deepEqual([a.self._distroUnproved.size, a.self._distroUnproved.since(entry, 0)], [0, false], "and with no coming-up: no failure holds it back");
    assert.equal(a.self._distroOutboxInFlight.size, 0, "no attempt is open on it");
    assert.deepEqual(a.timers.filter((timer) => !timer.cleared), [], "no §1 watch is left running for a packet nobody sent");

    // Nothing but the exchange's return sends it: no timer does (the §1 watch is the only one this page arms, and it is cleared).
    a.fireTimers();
    await settle();
    assert.equal(a.uploads.length, 0, "not on a clock");

    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 1, "the exchange is back: it goes");
    assert.deepEqual(a.uploads[0], Buffer.from(entry.packed, "base64"), "the LXMF message packed when the user acted, not a new one");
    assert.equal(a.self._distroUnproved.neverLeft(entry), false, "an upload of it has begun: the record has done its work");
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.sentEvents(), [["join", "public.tea"]]);
    assert.deepEqual(a.owed(), [], "proved: owed no more");
    assert.equal(a.self._distroUnproved.neverLeftSize, 0);

    // The next return sends nothing: it is proved.
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 1);
});

test("C lost after its packet left (reported lost, none of it unsent) does not go when the exchange is back: it waits for the link's next coming-up, as before", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    await a.self.joinChannel("public.tea");
    await reported();
    assert.equal(a.uploads.length, 1, "it left");
    const hash = a.syncs[0].packetHash;
    a.reportLost({ packetHashes: [hash], reason: "the exchange failed", unsent: [] });
    await settle();
    const entry = theEntry(a);
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", "its packet was lost (the exchange failed)"]], "a loss is a failure, and is reported");
    assert.equal(a.self._distroUnproved.neverLeft(entry), false, "not a packet that never left");
    assert.equal(a.self._distroUnproved.at(entry), a.self._propComingUps, "its failure is recorded at the coming-up it was decided at");

    const comingUps = a.self._propComingUps;
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 1, "the exchange's return is no coming-up: a failure is not retried on it");
    assert.deepEqual(a.owed(), [["channel", "join", "public.tea", clock.now]], "still owed");
    assert.equal(a.self._propComingUps, comingUps, "and it counted none");

    await a.establish();
    assert.equal(a.uploads.length, 2, "the next coming-up sends it");
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), []);
});

test("a loss reported with part of the batch unsent is told apart packet by packet: the one that left waits for the next coming-up, the one that never did goes at the return", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const R = "0123456789abcdef0123456789abcdef";
    await a.self.joinChannel("public.tea");
    await a.self._sendDistroSentCopy(R, "", "behind the failed batch");
    await reported();
    assert.equal(a.uploads.length, 2);
    const [joinHash, copyHash] = a.syncs.map((s) => s.packetHash);
    // One exchange failed: the join was in its batch, the sent-copy still queued behind it (PostInterface "lost": packetHashes, unsent).
    a.reportLost({ packetHashes: [joinHash, copyHash], reason: "Failed to fetch", unsent: [copyHash] });
    await settle();
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", "its packet was lost (Failed to fetch)"]], "only the one that left is a failure");
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 3, "the sent-copy goes, once");
    assert.deepEqual(msgpack.decode(a.uploads[2].subarray(96))[3].get(0xFB), DISTRO_SENT_TYPE);
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), [["channel", "join", "public.tea", a.owed()[0][3]]], "the join still waits");
    await a.establish();
    assert.equal(a.uploads.length, 4, "the join goes on the next coming-up");
});

test("a never-left C goes at the next coming-up too, whichever comes first, and the exchange's return after that sends nothing more", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.exchange.down = true;
    await a.self.joinChannel("public.tea");
    await reported();
    assert.equal(a.uploads.length, 0);
    // rfed.link comes up while the exchange still looks down to nobody (the exchange is back, the link first): a flush sends it.
    a.exchange.down = false;
    const link = await a.establish();
    await settle();
    assert.equal(link.syncs.length, 1, "it went at the coming-up: a never-left message has no failure to wait out");
    assert.equal(a.self._distroUnproved.neverLeftSize, 0);
    // The return, while that upload is in flight, sends nothing: one upload of a message at a time, and its record is ended.
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 1, "no double send");
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), []);
});

test("a never-left C that goes at a coming-up and is then lost after it left is a failure like any: the exchange's return does not send it again, the next coming-up does", async (t) => {
    // The record of a message that never left ends when an upload of it begins (_uploadOwed); left standing, the return
    // would send on the strength of a failure alone, which §3 allows only at a coming-up.
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.exchange.down = true;
    await a.self.joinChannel("public.tea");
    await reported();
    const entry = theEntry(a);
    assert.equal(a.self._distroUnproved.neverLeft(entry), true);
    a.exchange.down = false;
    await a.establish();                          // a new link: the coming-up sends it
    await settle();
    assert.equal(a.uploads.length, 1);
    assert.equal(a.self._distroUnproved.neverLeft(entry), false, "an upload of it has begun");
    a.reportLost({ packetHashes: [a.syncs[0].packetHash], reason: "the exchange failed", unsent: [] });
    await settle();
    assert.deepEqual(errorsOf(a), [["distro-channel-sync", "its packet was lost (the exchange failed)"]], "it left, and was lost: a failure");
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 1, "no retry on a failure at the exchange's return");
    await a.establish();
    await settle();
    assert.equal(a.uploads.length, 2, "the next coming-up sends it");
});

test("two returns in a row, the second while the first's upload is being built, send one upload", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.exchange.down = true;
    await a.self.joinChannel("public.tea");
    await reported();
    let releaseBuild;
    const building = new Promise((resolve) => { releaseBuild = resolve; });
    let builds = 0;
    a.self._computePropagationStamp = async (material) => { builds++; await building; return stampOf(material); };
    const first = a.exchangeBack();
    await settle();
    const second = a.exchangeBack();
    await settle();
    assert.equal(builds, 1, "the second return finds the first's upload being built, and its record ended");
    releaseBuild();
    await Promise.all([first, second]);
    await settle();
    assert.equal(a.uploads.length, 1, "one upload, one stamp");
});

test("a flush at a coming-up already running does not send twice what the exchange's return sends: the return's upload is in flight when the flush reaches it", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual", linkUp: false });
    const R = "0123456789abcdef0123456789abcdef";
    // Two messages owed with no link up: a join (never attempted) and a sent-copy.
    await a.self.joinChannel("public.tea");
    await a.self._sendDistroSentCopy(R, "", "second");
    assert.equal(a.owed().length, 2);
    // The link comes up while the exchange is down: the flush builds the join first (held), the sent-copy waits its turn.
    let releaseJoin;
    const joinBuilding = new Promise((resolve) => { releaseJoin = resolve; });
    a.self._computePropagationStamp = async (material) => {
        if (stampedFor(a, material) === "join public.tea" && !a.self._joinBuilt) {
            a.self._joinBuilt = true;
            await joinBuilding;
        }
        return stampOf(material);
    };
    a.exchange.down = true;
    const flush = a.establish();
    await settle();
    // The sent-copy was never attempted by the flush yet. Record that its last upload never left (an earlier upload of it did not), then the exchange returns.
    const copy = a.env.DistroOutboxStore.list().find((e) => e.kind === "sent");
    a.self._distroUnproved.recordNeverLeft(copy);
    a.exchange.down = false;
    a.self._computePropagationStamp = async (material) => stampOf(material);
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 1, "the return uploaded the sent-copy: one upload so far");
    releaseJoin();
    await flush;
    await settle();
    assert.equal(a.uploads.length, 2, "the flush sent the join, and found the sent-copy in flight: no second upload of it");
});

test("a never-left C replaced by a later action is not sent: only the newer message goes at the return, and the old record is gone", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.ChannelStore.join("public.tea", RFED, chHex("public.tea"));
    a.exchange.down = true;
    await a.self.leaveChannel("public.tea");
    await reported();
    const leave = theEntry(a);
    assert.equal(a.self._distroUnproved.neverLeft(leave), true);
    await a.self.joinChannel("public.tea");
    await reported();
    const join = theEntry(a);
    assert.notEqual(join.packed, leave.packed);
    assert.equal(a.self._distroUnproved.neverLeft(leave), false, "the replaced message's record went with it");
    assert.equal(a.self._distroUnproved.neverLeft(join), true);
    assert.equal(a.self._distroUnproved.neverLeftSize, 1);
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 1);
    assert.deepEqual(a.uploads[0], Buffer.from(join.packed, "base64"), "the newest action, and the replaced leave never");
    assert.deepEqual(a.owed(), [["channel", "join", "public.tea", join.at]]);
});

test("a never-left C owed to a distro this device gives up is dropped, said, and never sent at the return", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.exchange.down = true;
    await a.self.joinChannel("public.tea");
    await reported();
    assert.equal(a.self._distroUnproved.neverLeftSize, 1);
    a.hold(null);
    a.self._dropMembershipOwedToOtherDistros();
    assert.deepEqual(a.owed(), [], "dropped with its distro");
    assert.equal(a.self._distroUnproved.neverLeftSize, 0, "and its record with it");
    a.hold(distro);
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 0, "nothing goes, though the distro is held again");
});

test("the exchange's return with rfed.link not up sends nothing, and the link's coming-up sends what never left: a link coming up, closed or STALE is none of this event's", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.exchange.down = true;
    await a.self.joinChannel("public.tea");
    await reported();
    const stale = a.link();
    stale.state = LinkState.STALE;                        // STALE: not ACTIVE
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 0, "a STALE link carries nothing: its recovery, a coming-up, sends it");
    stale.state = LinkState.ACTIVE;
    a.exchange.down = true;
    a.closeLink();                              // closed: no link at all
    a.exchange.down = false;
    await a.exchangeBack();
    await settle();
    assert.deepEqual([a.uploads.length, a.self._distroUnproved.neverLeftSize], [0, 1], "no link, nothing built, and the record stands");
    assert.deepEqual(a.logged, [], "and nothing is warned: with no link up the return has nothing to try");
    await a.establish();
    await settle();
    assert.equal(a.uploads.length, 1, "the new link's coming-up sends it");
    assert.equal(a.self._distroUnproved.neverLeftSize, 0);
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.owed(), []);
});

test("a STALE link's recovery sends what never left, as it sends everything owed (a coming-up), and the exchange's return before it did not", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.exchange.down = true;
    await a.self.joinChannel("public.tea");
    await reported();
    const link = a.link();
    link.state = LinkState.STALE;
    await a.exchangeBack();
    assert.equal(a.uploads.length, 0);
    link.state = LinkState.ACTIVE;
    await a.self._sendDistroOutbox(link, "recovered");
    await settle();
    assert.equal(a.uploads.length, 1);
});

test("a tab that does not hold the identity sends nothing at the exchange's return", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.exchange.down = true;
    await a.self.joinChannel("public.tea");
    await reported();
    a.env.ActiveTab.held = false;
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 0);
    a.env.ActiveTab.held = true;
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 1, "the tab that holds it does");
});

test("the §17.11 sent-copy that never left goes at the return the same way, to its own distro", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const R = "0123456789abcdef0123456789abcdef";
    a.exchange.down = true;
    await a.self._sendDistroSentCopy(R, "", "sent into a dead exchange");
    await reported();
    assert.deepEqual([a.uploads.length, a.refused.length, errorsOf(a)], [0, 1, []]);
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 1);
    const [, , content, fields] = msgpack.decode(a.uploads[0].subarray(96));
    assert.deepEqual([Buffer.from(content).toString(), fields.get(0xFC)], ["sent into a dead exchange", R]);
    assert.equal(a.prove(), true);
    await settle();
    assert.deepEqual(a.events.filter((e) => e.kind === "distro-sent-copy").map((e) => e.detail), [{ to: R.slice(0, 12), how: "packet" }]);
    assert.deepEqual(a.owed(), []);
});

test("an exchange that is still down at the return refuses the upload again: nothing is sent, nothing fails, nothing loops, and the next return sends it", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    a.exchange.down = true;
    await a.self.joinChannel("public.tea");
    await reported();
    // The return's event is heard, but the exchange went down again before the flush's packet was sent.
    await a.self._sendDistroNeverLeft("exchange back");
    await settle();
    assert.deepEqual([a.uploads.length, a.refused.length], [0, 2], "refused again, once: no loop");
    assert.deepEqual([errorsOf(a), a.logged], [[], []]);
    assert.equal(a.self._distroUnproved.neverLeftSize, 1, "recorded again: still no failure");
    await settle();
    assert.deepEqual([a.uploads.length, a.refused.length], [0, 2], "and nothing else follows on its own");
    await a.exchangeBack();
    await settle();
    assert.equal(a.uploads.length, 1);
});

test("the exchange's return arms no timer, and a never-left upload decided at all arms none: the only timer is the §1 watch of an upload that left", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { proofs: "manual" });
    const armed = [];
    const realSetTimeout = globalThis.setTimeout;
    const realSetInterval = globalThis.setInterval;
    globalThis.setTimeout = (fn, ms, ...rest) => { if (ms) armed.push(["setTimeout", ms]); return realSetTimeout(fn, ms, ...rest); };
    globalThis.setInterval = (fn, ms, ...rest) => { armed.push(["setInterval", ms]); return realSetInterval(fn, ms, ...rest); };
    t.after(() => { globalThis.setTimeout = realSetTimeout; globalThis.setInterval = realSetInterval; });
    a.exchange.down = true;
    await a.self.joinChannel("public.tea");
    await reported();
    assert.deepEqual(armed, [], "refused, reported never left, recorded, said: no timer anywhere");
    // lib/reticulum gives no "delivered" for a request whose packet the
    // interface refused, so its §1 watch never began (the old stack said
    // it was handed on first, and the watch was cleared at the decision).
    assert.deepEqual(a.timers.map((timer) => timer.cleared), [], "no §1 watch for an upload that never left");
    await a.exchangeBack();
    await settle();
    assert.deepEqual(armed, [], "the return: no timer anywhere");
    assert.deepEqual(a.timers.map((timer) => [timer.ms, timer.cleared]), [[5_001, false]], "the one upload that left has its own §1 watch, and nothing else is armed");
});

test("the §17.11 sent-copy is owed the same way: made with no link up, it goes when the link comes up and is owed until proved", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { linkUp: false, proofs: "manual" });
    const R = "0123456789abcdef0123456789abcdef";
    await a.self._sendDistroSentCopy(R, "", "while the link was down");
    assert.deepEqual(a.owed(), [["sent", R]]);
    assert.equal(a.uploads.length, 0);
    await a.establish();
    assert.equal(a.uploads.length, 1);
    const [, , content, fields] = msgpack.decode(a.uploads[0].subarray(96));
    assert.deepEqual([Buffer.from(content).toString(), fields.get(0xFB), fields.get(0xFC), fields.get(0xFD)],
        ["while the link was down", DISTRO_SENT_TYPE, R, a.hash]);
    a.prove();
    await settle();
    assert.deepEqual(a.owed(), []);
    assert.deepEqual(a.events.filter((e) => e.kind === "distro-sent-copy").map((e) => e.detail), [{ to: R.slice(0, 12), how: "packet" }]);
});

/**
 * The run after a hello the node accepted on a new rfed.link of `d` (the
 * shipped _runAfterHello, RFed.md §3.2), `answer` the node's (by default it
 * lists nothing and nothing waits): the Distro step (registering and
 * announcing it, _distroAtHello, are not this file's matter), the Distro's
 * queue when the answer says something waits under it (/distro/pull), what
 * is owed (_sendDistroOutbox, "hello"), then the channels, reckoned again
 * after the queue. Resolves with the link once the run has ended.
 */
async function helloRun(d, answer = [true, [], [], [], [], 0, null]) {
    const link = d.makeLink(`link${d.links.length + 1}`);
    d.links.push(link);
    d.self._rfedLinks.set("link", link);
    Object.assign(d.self, {
        _distroAtHello: async () => {}, _unregisterDistroAt: async () => true,
        _fetchPropagatedMessages: async () => {}, _redrivePropagationLink() {}, _rfedLinkState: new Map(),
    });
    install(d.self, { ...d.env, RFED_HELLO_PULL_PAGES: 8, RFED_LINK_FAILED: "link_failed" }, [
        "async _runAfterHello(link, hello, comingUp)", "_rfedOwn()", "async _pullDistroMessages()",
        "async _pullListedChannel(ch)", "async pullChannel(channelName)",
    ]);
    const hello = Rfed.readHello(answer);
    assert.equal(hello.ok, true, "a hello's answer");
    await d.self._runAfterHello(link, hello, true);
    return link;
}

/** `d`'s requests through _rfedRequest, their bytes as hex. */
const requestsOf = (d) => d.requests.map(([path, data]) => [path, Array.isArray(data)
    ? data.map((v) => (v instanceof Uint8Array ? Buffer.from(v).toString("hex") : v)) : (data instanceof Uint8Array ? Buffer.from(data).toString("hex") : data)]);

test("a sibling applies C with its own key; the sender's echo changes nothing; nothing is sent back", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { label: "A" });
    const b = await device(distro, { label: "B" });
    // C hears it on a link whose hello it has not taken yet: no rfed.link
    // carries its requests now.
    const c = await device(distro, { label: "C", linkUp: false });
    await a.self.joinChannel("public.tea");
    await settle();
    assert.deepEqual(await fanOut(distro, a.uploads[0], [a, b, c]), [KEPT, KEPT, KEPT]);
    await settle();
    assert.deepEqual([a.channels(), b.channels(), c.channels()], [["public.tea"], ["public.tea"], ["public.tea"]]);
    assert.deepEqual(a.syncEvents(), ["echo"]);
    assert.deepEqual(b.syncEvents(), ["joined"]);
    // GROUPS-DISTRO-DESIGN.md §9.1: a C's 0xFD is a device of D, learned by
    // every other device that accepts it; never this device itself.
    const D = lxmfHash(distro);
    assert.deepEqual([b.env.KnownSiblingsStore.of(D), c.env.KnownSiblingsStore.of(D), a.env.KnownSiblingsStore.of(D)], [[a.hash], [a.hash], []]);
    const tea = chHex("public.tea");
    assert.deepEqual(requestsOf(b), [[Rfed.PATH.CHANNEL_SUBSCRIBE, [tea, false]]],
        "B subscribes at once, on its own rfed.link: the node keys it by the identity that link identified with, B's");
    assert.deepEqual(c.requests, [], "C, with no rfed.link up, leaves it to the next hello's run (no retry)");
    assert.deepEqual([b.uploads.length, c.uploads.length], [0, 0], "applying sends nothing: nothing loops");
    assert.deepEqual(b.ChannelMsgStore.get("public.tea"), [], "no notice, no alert: the channel simply appears");
    assert.deepEqual(b.record("public.tea"), { op: "join", at: clock.now });
    // The same C again (live, then pulled): held.
    assert.deepEqual(await fanOut(distro, a.uploads[0], [b]), [KEPT]);
    assert.ok(b.events.some((e) => e.kind === "distro-dup"));

    // The leave, made on B: A and C leave, their posts and names go.
    clock.now += 1000;
    a.ChannelMsgStore.add("public.tea", { dir: "in", content: "kept until the leave", status: "delivered", srcHash: "ee", timestamp: 1 });
    await b.self.leaveChannel("public.tea");
    await settle();
    assert.equal(b.uploads.length, 1);
    assert.deepEqual(await fanOut(distro, b.uploads[0], [a, b, c]), [KEPT, KEPT, KEPT]);
    await settle();
    assert.deepEqual([a.channels(), b.channels(), c.channels()], [[], [], []]);
    assert.deepEqual(a.ChannelMsgStore.get("public.tea"), []);
    assert.deepEqual(requestsOf(a).filter(([path]) => path === Rfed.PATH.CHANNEL_UNSUBSCRIBE), [[Rfed.PATH.CHANNEL_UNSUBSCRIBE, tea]],
        "A unsubscribes on its own link");
    assert.deepEqual(a.ui.filter((e) => e.kind === "channel-left").map((e) => e.synced), [true], "the open chat is told it is a sibling's");
    assert.deepEqual([a.uploads.length, c.uploads.length], [1, 0]);
});

// RFed.md §3.2: the hello's answer lists the device's channels at the node;
// what this device has and the node does not list, the run after the hello
// subscribes, after the Distro's queue, so a sibling's join pulled in that
// queue, or applied while no rfed.link was up, is subscribed then
// (_applyDistroChannelSync; never by a retry).
test("a sibling's join applied with no rfed.link up is subscribed by the next hello's run; one pulled in that run's /distro/pull is applied before the channel step", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const D = lxmfHash(distro);
    const tea = chHex("public.tea");
    const a = await device(distro, { label: "A" });
    const c = await device(distro, { label: "C", linkUp: false });
    await a.self.joinChannel("public.tea");
    await settle();
    assert.deepEqual(await fanOut(distro, a.uploads[0], [c]), [KEPT]);
    await settle();
    assert.deepEqual([c.channels(), c.requests], [["public.tea"], []], "joined, not subscribed: no rfed.link carries it");
    await helloRun(c);                    // the node lists no channel of C's
    assert.deepEqual(requestsOf(c), [[Rfed.PATH.CHANNEL_SUBSCRIBE, [tea, false]]], "the run subscribes it, once");

    // The next join waits at the node for C, which was away: C's hello says
    // so, and the run pulls it (a page [true, [message, ...], more], each
    // message starting with its Distro Address) before it reckons the
    // channels, which subscribes the channel it brought.
    clock.now += 1000;
    await a.self.joinChannel("public.coffee");
    await settle();
    const message = Buffer.concat([Buffer.from(D, "hex"), Buffer.from(await distro.encrypt(a.uploads[1].subarray(16)))]);
    c.node.distroPages.push([true, [message], false]);
    c.closeLink();
    c.requests.length = 0;
    const bin = (hex) => Buffer.from(hex, "hex");
    await helloRun(c, [true, [[bin(tea), false]], [[bin(D), true]], [], [[bin(D), 1]], 0, null]);
    const coffee = chHex("public.coffee");
    assert.deepEqual(c.channels(), ["public.coffee", "public.tea"]);
    assert.deepEqual(c.syncEvents(), ["joined", "joined"]);
    const [first, ...after] = requestsOf(c);
    assert.deepEqual(first, [Rfed.PATH.DISTRO_PULL, null], "the Distro's queue first");
    assert.ok(after.length > 0 && after.every((r) => isDeepStrictEqual(r, [Rfed.PATH.CHANNEL_SUBSCRIBE, [coffee, false]])),
        "then the channel it brought, wake false; the one the node lists is not asked again");
    await t.test("subscribed once in that run", () => {
        assert.deepEqual(after, [[Rfed.PATH.CHANNEL_SUBSCRIBE, [coffee, false]]]);
    });
});

test("no C for a join of a channel already listed, nor from a device that holds no distro (whose action is still recorded)", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    await a.self.joinChannel("public.tea");
    await a.self.joinChannel("public.tea");
    await settle();
    assert.equal(a.uploads.length, 1);
    const lone = await device(null);
    await lone.self.joinChannel("public.tea");
    clock.now += 5;
    await lone.self.leaveChannel("public.tea");
    await settle();
    assert.equal(lone.uploads.length, 0);
    assert.deepEqual(lone.record("public.tea"), { op: "leave", at: clock.now });
    // Only the user's own join and leave send one.
    for (const sig of ["async joinChannel(channelName)", "async leaveChannel(channelName)"]) {
        assert.equal((methodBody(sig).match(/_syncChannelMembership\(/g) || []).length, 1, sig);
    }
    for (const sig of ["_applyDistroChannelSync(change, byHex)", "_leaveChannelHere(ch, synced = false)", "async _runAfterHello(link, hello, comingUp)",
        "async _handleDistroChannelSync(marker, facts)", "async openChannel(channelName)"]) {
        assert.doesNotMatch(methodBody(sig), /_syncChannelMembership|_sendDistroChannelSync/, sig);
    }
});

test("rules 1-3: a C from another source, or claiming D without D's signature, is dropped; this device's own is an echo", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const b = await device(distro);
    const stranger = await Identity.create();
    const fields = () => channelSyncFields("join", "public.bait", Date.now(), "cc".repeat(16));
    assert.deepEqual(await fanOut(distro, await craftC(distro, { fields: fields(), source: stranger }), [b]), [NOT_KEPT], "rule 1");
    assert.deepEqual(await fanOut(distro, await craftC(distro, { fields: fields(), source: distro, signer: stranger }), [b]), [NOT_KEPT], "rule 2");
    assert.deepEqual(b.channels(), [], "a stranger cannot make the user's devices join a channel");
    assert.deepEqual(b.events.filter((e) => e.kind === "distro-channel-sync").map((e) => e.detail.rule), [1, 2]);
    const echo = await craftC(distro, { fields: channelSyncFields("join", "public.bait", Date.now() + 1, b.hash) });
    assert.deepEqual(await fanOut(distro, echo, [b]), [KEPT], "rule 3: held, recorded as seen");
    assert.deepEqual(b.channels(), []);
    assert.equal(b.record("public.bait"), null);
});

test("rule 4: an unusable C is dropped, and C is never taken for a message", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const b = await device(distro);
    const typed = (data) => new Map([[0x0C, Buffer.alloc(0)], [0xFB, DISTRO_CHANNEL_TYPE], [0xFC, data], [0xFD, "cc".repeat(16)]]);
    let ts = Date.now();
    // The second: a ms time as the old packer wrote one, a float 64.
    for (const data of [Buffer.from(msgpack.encode(["join", "public.x", 1])), ["join", "public.x", msgpack.float64(Date.now())], ["part", "public.x", 1n],
        ["join", "public.X", 1n], ["join", "Test", 1n]]) {
        assert.deepEqual(await fanOut(distro, await craftC(distro, { fields: typed(data), timestampMs: ++ts }), [b]), [NOT_KEPT], JSON.stringify(String(data)));
    }
    assert.deepEqual(b.channels(), []);
    assert.deepEqual(b.events.filter((e) => e.kind === "distro-channel-sync").map((e) => e.detail.rule), [4, 4, 4, 4, 4]);
});

test("a dropped C is not kept as seen: a second copy is judged again and dropped again, never answered as held", async (t) => {
    fakeClock(t);
    const distro = await Identity.create();
    const b = await device(distro);
    const fields = new Map([[0x0C, Buffer.alloc(0)], [0xFB, DISTRO_CHANNEL_TYPE], [0xFC, ["join", "Test", 1n]], [0xFD, "cc".repeat(16)]]);
    const packed = await craftC(distro, { fields });
    // The same blob, live and then pulled: rfed is told "not held" both times.
    assert.deepEqual(await fanOut(distro, packed, [b]), [NOT_KEPT]);
    assert.deepEqual(await fanOut(distro, packed, [b]), [NOT_KEPT]);
    assert.deepEqual(b.syncEvents(), ["dropped", "dropped"]);
    assert.equal(b.events.some((e) => e.kind === "distro-dup"), false);
});

test("rule 4: a leave of a channel joined before the name rules is applied; a join of that name is dropped", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    const b = await device(distro);
    for (const d of [a, b]) d.ChannelStore.join("public.Test", RFED, chHex("public.Test"));
    clock.now += 1000;
    await a.self.leaveChannel("public.Test");
    await settle();
    assert.deepEqual(await fanOut(distro, a.uploads[0], [b]), [KEPT]);
    assert.deepEqual(b.channels(), [], "left on every device");
    clock.now += 1000;
    await a.self.joinChannel("public.Test");
    await settle();
    assert.deepEqual(await fanOut(distro, a.uploads[1], [b]), [NOT_KEPT], "today's join refuses the name");
    assert.deepEqual(b.channels(), []);
});

test("rule 5: a device that took a sibling's leave, its clock 10 minutes behind, joins after it, and every device ends joined", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { label: "A" });
    const b = await device(distro, { label: "B" });
    const c = await device(distro, { label: "C" });
    for (const d of [a, b, c]) d.ChannelStore.join(CH, RFED, chHex(CH));
    await a.self.leaveChannel(CH);              // A's clock: 12:00
    await settle();
    await fanOut(distro, a.uploads[0], [a, b, c]);
    await settle();
    assert.deepEqual([a.channels(), b.channels(), c.channels()], [[], [], []]);
    const aLeftAt = clock.now;
    clock.now = aLeftAt - 9 * 60_000;            // B's clock, 10 minutes slow, a minute later
    await b.self.joinChannel(CH);
    await settle();
    assert.equal(readChannelSync(b.uploads[0].subarray(96)).sync.atMs, aLeftAt + 1, "stamped after the leave it holds");
    await fanOut(distro, b.uploads[0], [a, b, c]);
    await settle();
    assert.deepEqual([a.channels(), b.channels(), c.channels()], [[CH], [CH], [CH]], "the later action wins everywhere");
});

test("rule 5: a join and a leave at one time leave every device left, in either order", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { label: "A" });
    const b = await device(distro, { label: "B" });
    const c = await device(distro, { label: "C" });
    const d = await device(distro, { label: "D" });
    for (const x of [b, c, d]) x.ChannelStore.join(CH, RFED, chHex(CH));
    const T = clock.now;
    await a.self.joinChannel(CH);               // A joins at T
    await b.self.leaveChannel(CH);              // B leaves at T, before either has the other's
    await settle();
    assert.deepEqual([readChannelSync(a.uploads[0].subarray(96)).sync.atMs, readChannelSync(b.uploads[0].subarray(96)).sync.atMs], [T, T]);
    const join = a.uploads[0], leave = b.uploads[0];
    // Their LXMF timestamps are one and the same too: two messages still.
    for (const x of [a, b]) await fanOut(distro, join, [x]), await fanOut(distro, leave, [x]);
    await fanOut(distro, join, [c]); await fanOut(distro, leave, [c]);
    await fanOut(distro, leave, [d]); await fanOut(distro, join, [d]);
    await settle();
    assert.deepEqual([a, b, c, d].map((x) => x.channels()), [[], [], [], []]);
    assert.deepEqual([a, b, c, d].map((x) => x.record(CH)), [a, b, c, d].map(() => ({ op: "leave", at: T })));
});

test("rule 5: concurrent actions end in one state everywhere, the one with the larger time (12:00 leave, 12:05 join stamped 11:55)", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { label: "A" });
    const b = await device(distro, { label: "B" });
    const c = await device(distro, { label: "C" });
    for (const x of [a, c]) x.ChannelStore.join(CH, RFED, chHex(CH));
    const noon = clock.now;
    await a.self.leaveChannel(CH);              // A: 12:00
    clock.now = noon - 5 * 60_000;              // B, ten minutes slow, at 12:05
    await b.self.joinChannel(CH);
    await settle();
    await fanOut(distro, b.uploads[0], [a, b, c]);
    await fanOut(distro, a.uploads[0], [a, b, c]);
    await settle();
    assert.deepEqual([a, b, c].map((x) => x.channels()), [[], [], []], "every device ends left: the larger time");
    // The other order of arrival, on a fourth device that held it.
    const d = await device(distro, { label: "D" });
    d.ChannelStore.join(CH, RFED, chHex(CH));
    await fanOut(distro, a.uploads[0], [d]);
    await fanOut(distro, b.uploads[0], [d]);
    await settle();
    assert.deepEqual(d.channels(), []);
});

test("rule 6: a join of a listed channel and a leave of one not listed change nothing but the record", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    const b = await device(distro);
    b.ChannelStore.join(CH, RFED, chHex(CH));
    await a.self.joinChannel(CH);
    await settle();
    clock.now += 1;
    // A leave of a channel B never held (A held it under a name B never saw).
    const leave = await craftC(distro, { fields: channelSyncFields("leave", "public.never-here", Date.now(), a.hash) });
    const before = b.requests.length;
    await fanOut(distro, a.uploads[0], [b]);
    await fanOut(distro, leave, [b]);
    await settle();
    assert.deepEqual(b.channels(), [CH]);
    assert.equal(b.requests.length, before, "no subscription and no unsubscription");
    assert.deepEqual(b.syncEvents(), ["recorded", "recorded"]);
    assert.deepEqual(b.record("public.never-here"), { op: "leave", at: clock.now });
});

test("a leave, then a join of the same channel in one connection: unsubscribed first, then subscribed again", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro);
    const b = await device(distro, { holdUnsubscribe: true });
    for (const x of [a, b]) x.ChannelStore.join(CH, RFED, chHex(CH));
    await b.self._ensureChannelSubscribed(b.ChannelStore.get(CH));
    await a.self.leaveChannel(CH);
    clock.now += 1000;
    await a.self.joinChannel(CH);
    await settle();
    await fanOut(distro, a.uploads[0], [b]);
    await fanOut(distro, a.uploads[1], [b]);
    await settle();
    assert.deepEqual(b.channels(), [CH], "listed again at once");
    assert.deepEqual(b.requests.map(([path]) => path), [Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.PATH.CHANNEL_UNSUBSCRIBE],
        "the new subscription waits for the leave's unsubscribe, still unanswered");
    b.release();
    await settle();
    await settle();
    assert.deepEqual(b.requests.map(([path]) => path), [Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.PATH.CHANNEL_UNSUBSCRIBE, Rfed.PATH.CHANNEL_SUBSCRIBE],
        "then subscribes again: the leave forgot the old subscription");
    assert.equal(b.self._rfedUnsubscribes.size, 0);
});

test("the user's own leave and join of one channel in one connection also subscribes again", async (t) => {
    fakeClock(t);
    const a = await device(null);
    await a.self.joinChannel(CH);
    await settle();
    await a.self.leaveChannel(CH);
    await a.self.joinChannel(CH);
    await settle();
    assert.deepEqual(a.requests.map(([path]) => path), [Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.PATH.CHANNEL_UNSUBSCRIBE, Rfed.PATH.CHANNEL_SUBSCRIBE]);
});

// A sibling's leave runs this device's own leave clean-up (§17.12 rule 6:
// "remove … its posts and its names"), _leaveChannelHere. The review of
// 9f058e9 found three of its parts pinned by no test: forgetting the
// channel's sender names, forgetting this device's own-name state (§4.2),
// and dropping the channel's stream memo. Since RFed version 3 there is no
// stream (the node pushes what comes under the channels a device
// subscribed, RFed.md §3.4): the subscription and the channel's opening are
// the memos the leave drops.

test("a sibling's leave forgets the channel's sender names and this device's own-name state: after a re-join the name goes again", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const D = lxmfHash(distro);
    const a = await device(distro, { label: "A" });
    const b = await device(distro, { label: "B", ownName: "Ann" });
    for (const d of [a, b]) d.ChannelStore.join(CH, RFED, chHex(CH));
    await b.self.sendChannelMessage(CH, "first, with the name");
    assert.deepEqual((await channelLxmUnpack(CH, b.published[0])).displayName, DN.nameState("Ann"));
    const sam = await Identity.create();
    const samHash = lxmfHash(sam);
    clock.now += 1000;
    assert.equal(await b.self._handleChannelPacket((await channelLxmPack(CH, sam, "hi", DN.nameState("Sam"), clock.now)).wire), true);
    assert.equal(b.env.ChannelSenderNamesStore.get(CH, samHash), "Sam");
    assert.equal(b.env.ChannelPostNamesStore.included(CH, D)?.lastDigest, DN.digestHex("Ann"));

    clock.now += 1000;
    await a.self.leaveChannel(CH);
    await settle();
    await fanOut(distro, a.uploads[0], [b]);
    await settle();
    assert.deepEqual(b.channels(), []);
    assert.equal(b.env.ChannelSenderNamesStore.get(CH, samHash), null, "the channel's sender names go with it");
    assert.equal(b.env.ChannelSenderNamesStore.entry(CH, samHash), null);
    assert.equal(b.env.ChannelPostNamesStore.included(CH, D), null, "and what B included in it");

    // Joined again, by A: B's first post carries the name, as a first post
    // in a channel does (§4.2 rule 1); readers who came after the leave
    // have never had it.
    clock.now += 1000;
    await a.self.joinChannel(CH);
    await settle();
    await fanOut(distro, a.uploads[1], [b]);
    await settle();
    assert.deepEqual(b.channels(), [CH]);
    clock.now += 1000;
    await b.self.sendChannelMessage(CH, "back again");
    assert.deepEqual((await channelLxmUnpack(CH, b.published.at(-1))).displayName, DN.nameState("Ann"));
});

test("a sibling's leave drops the channel's subscription and its opening: joined again and opened in the same connection, it is subscribed and pulled again, never answered from the old memo", async (t) => {
    const clock = fakeClock(t);
    const distro = await Identity.create();
    const a = await device(distro, { label: "A" });
    const b = await device(distro, { label: "B" });
    for (const d of [a, b]) d.ChannelStore.join(CH, RFED, chHex(CH));
    const key = chHex(CH);
    // The real opening: /channel/subscribe [channel, false], then one
    // /channel/pull page, its posts without their channel (RFed.md §4.1, §4.4).
    install(b.self, b.env, ["async openChannel(channelName)", "async pullChannel(channelName)"]);
    const queued = await channelLxmPack(CH, await Identity.create(), "queued for B", DN.ABSENT, clock.now - 1000);
    b.node.channelPages.push([true, [queued.wire.subarray(16)], false]);
    await b.self.openChannel(CH);           // B opens it
    assert.deepEqual(requestsOf(b), [[Rfed.PATH.CHANNEL_SUBSCRIBE, [key, false]], [Rfed.PATH.CHANNEL_PULL, key]]);
    assert.deepEqual(b.ChannelMsgStore.get(CH).map((m) => m.content), ["queued for B"], "the page's post, under its channel");

    clock.now += 1000;
    await a.self.leaveChannel(CH);
    await settle();
    await fanOut(distro, a.uploads[0], [b]);
    await settle();
    assert.deepEqual(requestsOf(b).slice(2), [[Rfed.PATH.CHANNEL_UNSUBSCRIBE, key]], "unsubscribed");
    assert.deepEqual([b.self._rfedSubscriptionPromises.has(key), b.self._rfedOpenedChannelHashes.has(key)], [false, false],
        "and its subscription and its opening are forgotten");

    clock.now += 1000;
    await a.self.joinChannel(CH);
    await settle();
    await fanOut(distro, a.uploads[1], [b]);
    await settle();
    await b.self.openChannel(CH);           // B opens it again
    assert.deepEqual(requestsOf(b).slice(3), [[Rfed.PATH.CHANNEL_SUBSCRIBE, [key, false]], [Rfed.PATH.CHANNEL_PULL, key]],
        "subscribed again (by the join, which the opening waits for) and pulled: never answered from the old memo");
});
