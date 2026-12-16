/**
 * REGRESSION GUARD — a message sent while the page is initializing is
 * queued, not lost; a propagated copy is not lost while the propagation node
 * cannot be reached yet.
 *
 * James, 2026-09-24: "if a message is sent while the page connections are
 * initializing, the message should be queued until the initialization is
 * finished". Until then:
 *   - a DM sent before connect() finished threw "Not connected" (an alert,
 *     the text left in the composer), and a group message sent then failed
 *     on a TypeError;
 *   - a DM's propagated copy was dropped when the propagation link was not
 *     up ("cannot propagate", return), which is every send from a fresh
 *     browser that has not heard the node's announce yet;
 *   - _flushPropagation(), meant to send those once the link came up,
 *     iterated MsgStore._messages, which has never existed, so it never
 *     sent anything;
 *   - a superseded STALE propagation link's close rejected the attempt that
 *     replaced it and dropped it, and disconnect() left the old link in
 *     place for reconnect() to reuse on the stopped interface.
 *
 * The initialization-complete signal (DESIGN_PRINCIPLES §5) is the first
 * "registered" of this connection's exchange interface; there was none. A
 * propagated copy the node cannot take yet (lib/lxmf's send fails before
 * its upload began) is parked, and sent on _initPropagation's events
 * (_flushPropagation); lib/lxmf opens its own link to the node, so the
 * tests of the propagation link's own methods went with it.
 *
 * These tests run the real shipped method bodies from app.js — and the real
 * MsgStore / GroupMsgStore over an in-memory localStorage — against stubs;
 * lib/lxmf's client is a stand-in that keeps what it is given and answers as
 * the test says. No clock decides a result: timers are captured and fired
 * by hand, and a test waits for what the code does asynchronously by the
 * code's own events (a store's write, a method's promise), never by a count
 * of turns: on a loaded machine a copy's packing (WebCrypto) can take longer
 * than any such count (2026-12-01).
 *
 * Run: node --test send_queue.test.mjs
 */
import { SendTransfers } from "./lib/send_progress.js";
import { ChannelPublishes } from "./lib/channel_publish.js";
import { DistroUploads } from "./lib/distro_upload.js";
import { addInOrder } from "./lib/message_order.js";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Identity, ReticulumError } from "./lib/reticulum/index.js";
import { Emitter } from "./lib/reticulum/emitter.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { addressHexOf } from "./lib/hashes.js";
import { Field, packMessage, newNotificationTicket, withStamp } from "./lib/lxmf/index.js";
import { setAttachmentFields } from "./lib/message_fields.js";
import { formatSize } from "./lib/attachment_limits.js";
import { propagationFailure } from "./lib/send_progress.js";
import { applyToFields as applyDisplayName, ABSENT } from "./lib/display_name.js";
import { groupPostStatus } from "./lib/unconfirmed.js";
import { constValue, withoutBackup, memoryStorage, until, settles, events, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const app = await readFile(new URL("./app.js", import.meta.url), "utf8");
const css = await readFile(new URL("./style.css", import.meta.url), "utf8");

function braceMatch(from, label) {
    const bodyStart = app.indexOf("{", from);
    let depth = 0;
    for (let i = bodyStart; i < app.length; i++) {
        if (app[i] === "{") depth++;
        else if (app[i] === "}") {
            depth--;
            if (depth === 0) return [bodyStart, i];
        }
    }
    throw new Error(`could not brace-match ${label}`);
}

function extractMethod(signature) {
    const start = app.indexOf(`\n    ${signature} {`);
    assert.notEqual(start, -1, `${signature} is missing from app.js`);
    const [open, close] = braceMatch(start + signature.length, signature);
    return app.slice(open + 1, close);
}

/** The object literal of a top-level `const NAME = { … };`. */
function extractObject(name) {
    const start = app.indexOf(`\nconst ${name} = {`);
    assert.notEqual(start, -1, `${name} is missing from app.js`);
    const [open, close] = braceMatch(start, name);
    return app.slice(open, close + 1);
}

/** A real method body, `this.` read as `self.`, its free names bound from env. */
function compile(signature, env) {
    const body = extractMethod(signature).replaceAll("this.", "self.");
    const params = signature.slice(signature.indexOf("(") + 1, signature.lastIndexOf(")"))
        .split(",").map((p) => p.trim()).filter(Boolean);
    const names = Object.keys(env);
    const fn = new Function(...names, "self", ...params,
        signature.startsWith("async ") ? `return (async () => {${body}})();` : body);
    return (self) => (...args) => fn(...names.map((n) => env[n]), self, ...args);
}

const methodName = (signature) => signature.replace(/^async /, "").split("(")[0];
const lxmfHash = (identity) => addressHexOf(identity.publicKey, "lxmf.delivery");

/** localStorage as sGet/sSet see it: JSON in, JSON out, survives a "reload";
 *  `watch` reports each write (test_app_source.mjs memoryStorage). */
const makeStorage = memoryStorage;

/**
 * A stub RnsClient carrying the real bodies of `methods`, over the real
 * message stores. Timers are captured, not run: `timers` holds {fn, ms}.
 * `until(check, what)` waits for state the stores reach: check() is looked
 * at each write of theirs (test_app_source.mjs until).
 */
function makeClient({ storage = makeStorage(), contacts = [], groups = [], channels = [], methods = [], env: extra = {} } = {}) {
    let clock = 1_000;
    const FakeDate = { now: () => ++clock };
    const Harness = { recordInbound() {}, event() {}, error() {} };
    const MsgStore = new Function("sGet", "sSet", "Harness", "Date", "addInOrder", `return ${extractObject("MsgStore")};`)(
        storage.sGet, storage.sSet, Harness, FakeDate, addInOrder);
    const GroupMsgStore = new Function("sGet", "sSet", "Date", "addInOrder", `return ${extractObject("GroupMsgStore")};`)(
        storage.sGet, storage.sSet, FakeDate, addInOrder);
    const contactMap = new Map(contacts.map((c) => [c.destHash, c]));
    const ContactStore = {
        get: (h) => contactMap.get(h) ?? null,
        getAll: () => [...contactMap.values()],
        touch() {}, setReachable() {}, propagationDelay: () => 5, allow() {}, known: (h) => contactMap.has(h),
    };
    const groupMap = new Map(groups.map((g) => [g.groupId, g]));
    const GroupStore = { get: (id) => groupMap.get(id) ?? null, getAll: () => [...groupMap.values()], _save() {} };
    // The channels' posts (none unless given): a post queued when its session stopped carries on too (§11.1).
    const ChannelMsgStore = new Function("sGet", "sSet", "Date", "addInOrder", `return ${extractObject("ChannelMsgStore")};`)(
        storage.sGet, storage.sSet, FakeDate, addInOrder);
    const channelMap = new Map(channels.map((c) => [c.channelName, c]));
    const ChannelStore = { get: (name) => channelMap.get(name) ?? null, getAll: () => [...channelMap.values()], touch() {} };
    const logs = [];
    const quiet = { log: (...a) => logs.push(a.join(" ")), warn: (...a) => logs.push(a.join(" ")), error: (...a) => logs.push(a.join(" ")) };
    const timers = [];
    const cleared = [];
    const env = {
        MsgStore, GroupMsgStore, ContactStore, GroupStore, ChannelStore, ChannelMsgStore, Harness, console: quiet,
        setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
        clearTimeout: (id) => { if (id !== undefined) cleared.push(id); },
        Identity, Buffer, applyDisplayName, groupPostStatus,
        ...extra,
    };
    const self = {
        ...withoutBackup(),
        _initialized: false,
        _onMsg: [],
        // The sends this session made (LXMF_BEHAVIOUR.md §11.1).
        _liveSends: new Set(),
        _pendingTimeouts: new Map(),
        _pendingPacketHashes: new Map(),
        // The transfers a send waits on (lib/send_progress.js), on no clock.
        _sendTransfers: new SendTransfers(),
        // The propagated copies being made ready, which a direct proof cancels.
        _propagationCopies: new Map(),
        // The DMs whose stamp lib/lxmf is making (LXMF_BEHAVIOUR.md §8.4).
        _stampingSends: new Map(),
        _onSendProgress: [],
        // Display names (DISPLAY_NAMES.md §4.1) are pinned in display_names_wiring.test.mjs.
        _decideMessageName: () => ABSENT,
        _recordNameDelivered() {},
    };
    for (const signature of methods) self[methodName(signature)] = compile(signature, env)(self);
    const untilStored = (check, what) => until(storage.watch, check, what);
    return { self, MsgStore, GroupMsgStore, ChannelMsgStore, storage, logs, timers, cleared, until: untilStored };
}

/** Keeps hold of the promise of each call of `self[name]`, so that a test
 *  can wait for the end of the work it started: the list of them. */
function keepPromises(self, name) {
    const method = self[name];
    const kept = [];
    self[name] = (...args) => { const work = method(...args); kept.push(work); return work; };
    return kept;
}

const peer = await Identity.create();
const me = await Identity.create();
const contactFor = (identity) => ({ destHash: lxmfHash(identity), publicKey: toHex(identity.publicKey), isDistro: false });

// ── A/B: queued until initialization finishes ──────────────────────────────

const QUEUE_METHODS = ["sendMessage(contact, content, attachments = [])", "_dispatchQueued()", "_onExchangeRegistered()", "_exchangeIsDown()"];

function makeQueueClient(options) {
    const c = makeClient({ methods: QUEUE_METHODS, ...options });
    c.dispatched = [];
    c.self._dispatchMessage = (contact, msg) => {
        // What the store says at the moment of dispatch: the claim must
        // already be persisted.
        const stored = c.MsgStore.get(contact.destHash).find((m) => m.id === msg.id);
        c.dispatched.push({ to: contact.destHash, content: msg.content, waitForAtDispatch: stored.waitFor });
        return Promise.resolve();
    };
    c.self.sendingIdentity = () => ({ identity: me, hash: null, isDistro: false }); // no router before connect()
    c.self._announce = () => {};
    c.self._requestPropagationPath = () => {};
    c.self._cfg = { rfedNodeHash: "" };
    return c;
}

test("a DM sent before initialization is stored queued, not thrown, and dispatched once when it finishes", async () => {
    const alice = contactFor(peer);
    const bob = contactFor(await Identity.create());
    // Bob is enumerated first; Alice's message is older and must go first.
    const c = makeQueueClient({ contacts: [bob, alice] });

    // Before connect(): no endpoint, no lib/lxmf client. No "Not connected".
    const first = c.self.sendMessage(alice, "first");
    c.self.sendMessage(bob, "second");
    assert.equal(first.status, "queued");
    assert.equal(first.waitFor, "init");
    assert.equal(c.dispatched.length, 0, "nothing leaves before initialization");
    assert.deepEqual(c.MsgStore.get(alice.destHash).map((m) => [m.dir, m.content, m.status, m.waitFor]),
        [["out", "first", "queued", "init"]], "persisted as queued");

    c.self._onExchangeRegistered();
    assert.equal(c.self._initialized, true);
    assert.deepEqual(c.dispatched.map((d) => d.content), ["first", "second"], "each once, oldest first");
    assert.deepEqual(c.dispatched.map((d) => d.waitForAtDispatch), [null, null], "claimed and persisted before dispatch");

    // A 401 re-registration fires "registered" again.
    c.self._onExchangeRegistered();
    assert.equal(c.dispatched.length, 2, "not again on a second registration");
    // Nor if the queue is walked again for any reason.
    c.self._dispatchQueued();
    assert.equal(c.dispatched.length, 2, "a claimed record is never dispatched twice");

    // Once initialized, a send goes at once.
    const third = c.self.sendMessage(alice, "third");
    assert.equal(third.status, "sending");
    assert.equal(third.waitFor, undefined);
    assert.deepEqual(c.dispatched.map((d) => d.content), ["first", "second", "third"]);
});

test("a queued DM survives a reload and goes after the next initialization", () => {
    const alice = contactFor(peer);
    const storage = makeStorage();
    const before = makeQueueClient({ storage, contacts: [alice] });
    before.self.sendMessage(alice, "typed while the page loaded");
    // The tab reloads before it initialized: a fresh client over the same localStorage.
    const after = makeQueueClient({ storage, contacts: [alice] });
    after.self._onExchangeRegistered();
    assert.deepEqual(after.dispatched.map((d) => d.content), ["typed while the page loaded"]);
    assert.equal(before.dispatched.length, 0);
});

test("a queued DM whose contact has no public key stays queued, and says so", () => {
    const alice = contactFor(peer);
    const c = makeQueueClient({ contacts: [alice] });
    c.self.sendMessage(alice, "held");
    alice.publicKey = null;
    try {
        c.self._onExchangeRegistered();
    } finally { alice.publicKey = toHex(peer.publicKey); }
    assert.equal(c.dispatched.length, 0);
    assert.deepEqual(c.MsgStore.get(alice.destHash).map((m) => [m.status, m.waitFor]), [["queued", "init"]]);
    assert.ok(c.logs.some((l) => l.includes("stays queued")), "logged");
});

test("sendMessage keeps the public-key guard", () => {
    const c = makeQueueClient({ contacts: [] });
    assert.throws(() => c.self.sendMessage({ destHash: "a".repeat(32), publicKey: null }, "x"), /No public key/);
});

test("a group message sent before initialization is queued and fanned out once when it finishes", async () => {
    const OWN = lxmfHash(me);
    const M1 = lxmfHash(peer);
    const M2 = "c".repeat(32);
    const group = { groupId: "9".repeat(32), groupName: "G", members: new Map([[OWN, "accepted"], [M1, "accepted"], [M2, "invited"]]) };
    const c = makeClient({
        groups: [group],
        methods: ["async sendGroupMessage(groupId, content)", "async _dispatchGroupMessage(groupId, outMsg)", ...QUEUE_METHODS],
    });
    c.self._announce = () => {};
    c.self._requestPropagationPath = () => {};
    c.self._cfg = { rfedNodeHash: "" };
    c.self.ownHash = null; // no client before connect()
    // A device-listed group: the device signs, the device is self (GROUPS-DISTRO-DESIGN.md §8.1, §9.1).
    c.self._groupSigner = () => ({ identity: me, hash: OWN, isDistro: false });
    c.self._groupSelf = () => new Set([OWN]);
    c.self.groupFormerDistroText = () => null;
    c.self._syncGroupAction = () => false;           // no distro here: nothing is owed to one
    const fanouts = [];
    c.self._fanoutGroupEnvelope = async (targets, content, fields) => {
        fanouts.push({ targets, content, fields });
        return { fulfilled: targets.length, total: targets.length, methods: [], outcomes: targets.map((target) => ({ target, ok: true })) };
    };
    // Each dispatch _dispatchQueued starts settles once its post is marked.
    const dispatches = keepPromises(c.self, "_dispatchGroupMessage");

    const stored = await c.self.sendGroupMessage(group.groupId, "hello group");
    assert.equal(stored.status, "queued");
    assert.equal(stored.waitFor, "init");
    assert.equal(fanouts.length, 0, "nothing leaves before initialization");

    c.self.ownHash = OWN; // connect() built the client
    c.self._onExchangeRegistered();
    assert.equal(dispatches.length, 1, "dispatched at the registration");
    await settles(Promise.all(dispatches), "the queued group message's dispatch");
    assert.equal(fanouts.length, 1);
    assert.deepEqual(fanouts[0].targets, [M1], "own address and invited members excluded");
    assert.equal(fanouts[0].content, "hello group");
    assert.equal(fanouts[0].fields.groupSender, OWN);
    const after = c.GroupMsgStore.get(group.groupId)[0];
    assert.equal(after.status, "sent");
    assert.equal(after.waitFor, null);
    assert.equal(after.srcHash, OWN, "signed as whoever sent it once connected");

    c.self._onExchangeRegistered();
    await c.self._dispatchQueued();
    await settles(Promise.all(dispatches), "every group dispatch started");
    assert.equal(dispatches.length, 1, "no second dispatch");
    assert.equal(fanouts.length, 1, "once");
});

test("a registration from an interface disconnect() stopped does not initialize the connection", () => {
    // The hooks live in _followExchange() since 2026-09-25 (U6); they are
    // driven for real in exchange_truth.test.mjs.
    assert.match(extractMethod("async connect()"), /this\._followExchange\(iface\);\s*endpoint\.attach\(iface\);/);
    const follow = extractMethod("_followExchange(iface)");
    assert.match(follow, /const current = \(\) => this\._iface === iface;/);
    assert.match(follow, /iface\.on\("registered", \(\) => \{\s*if \(current\(\)\) this\._onExchangeRegistered\(\);/);
    assert.match(extractMethod("disconnect()"), /this\._initialized = false;/);
});

// ── C: the propagated copy is parked, never dropped ─────────────────────────

/**
 * lib/lxmf's OutgoingMessage as app.js meets it: done once it failed or was
 * delivered, and heard no more; `uploading` once its upload was handed to
 * the link; cancel(why) stops a send not yet handed on, which fails
 * "cancelled", and does nothing to one uploading or done
 * (OutgoingMessage.cancel). `message` takes no stamp (LXMF_BEHAVIOUR.md
 * §8.4: no cost is asked here), so `ready` gives it a microtask after the
 * send, as lib/lxmf does, unless it failed first.
 */
function outgoingStandIn(message) {
    const outgoing = new Emitter();
    outgoing.message = message;
    outgoing.state = "queued";
    outgoing.stampCost = null;
    outgoing.uploading = false;
    outgoing.done = false;
    let ready;
    outgoing.ready = new Promise((resolve, reject) => { ready = { resolve, reject }; });
    outgoing.ready.catch(() => {});
    queueMicrotask(() => ready.resolve(message));
    const emit = outgoing.emit.bind(outgoing);
    outgoing.emit = (event, ...args) => {
        if (outgoing.done) return;
        if (event === "failed") { outgoing.error = args[0]; ready.reject(args[0]); }
        if (event === "failed" || event === "delivered") outgoing.done = true;
        emit(event, ...args);
    };
    outgoing.cancel = (why) => {
        if (outgoing.done || outgoing.uploading) return false;
        outgoing.emit("failed", new ReticulumError("cancelled", why));
        return true;
    };
    return outgoing;
}

/**
 * lib/lxmf's client as app.js sends with it: every message it is given, and
 * how. `node` is what its sends find at the propagation node: "unreachable"
 * (each fails before its upload began, as when no link to the node can be
 * made), "takes" (each is uploaded and taken, unless it was cancelled
 * first), or "manual" (the test answers each outgoing message itself).
 * `uploads` are the copies handed to it, `uploaded` those whose upload went.
 */
function lxmfStandIn(node = "unreachable") {
    const sent = [];
    const client = {
        node,
        send(message, { method }) {
            const outgoing = outgoingStandIn(message);
            sent.push({ message, method, outgoing });
            if (client.node === "unreachable") queueMicrotask(() => outgoing.emit("failed", new ReticulumError("unknown-destination", "no key is known for the propagation node")));
            else if (client.node === "takes") queueMicrotask(() => { if (outgoing.done) return; outgoing.uploading = true; outgoing.emit("sent"); });
            return outgoing;
        },
    };
    const uploads = () => sent.filter((s) => s.method === "propagated");
    return { client, sent, uploads, uploaded: () => uploads().filter((s) => s.outgoing.uploading) };
}

const PROPAGATION_METHODS = [
    "_needPropagationNode()",
    "async _propagateMessage(contact, outMsg)", "async _flushPropagation()", "_signerFor(srcHash)",
    "_armSendCeiling(contactHash, msgId)", "_failSending(contactHash, msgId, why = null)",
    "_propagationFailed(contactHash, msgId, why)",
    "async _packDM(contactHash, sender, { content, timestamp, ticket, name = null, attachments = null })",
    "_followStamp(outgoing, contactHash, messageId)",
];

/** The real propagation path over the stand-in client: `node` as lxmfStandIn takes it. */
function makePropagationClient({ node = "unreachable", contacts }) {
    const lxmf = lxmfStandIn(node);
    const c = makeClient({
        contacts,
        methods: [...PROPAGATION_METHODS, "_exchangeIsDown()"],
        env: {
            IdMgr: { id: me }, DistroManager: { has: false }, ActiveTab: { held: true },
            Field, setAttachmentFields, packMessage, fromHex, toHex, withStamp, newNotificationTicket, formatSize, propagationFailure,
            LXMF_PROPAGATION_FORM_OVERHEAD: constValue("LXMF_PROPAGATION_FORM_OVERHEAD"),
            // The copy's "failed" listener compares a cancel's reason with it.
            STAMP_CANCELLED: constValue("STAMP_CANCELLED"),
        },
    });
    Object.assign(c.self, {
        ownHash: lxmfHash(me),
        _cfg: { propagationNodePubKey: "a".repeat(128), propagationNodeHash: "b".repeat(32) },
        _lxmf: lxmf.client,
        _pendingTickets: new Map(),
        sendingIdentity: () => ({ identity: me, hash: lxmfHash(me), isDistro: false }),
        _attachmentField: async () => null,
        _propagationLimits: () => null,
        _rememberLxmfKey: async () => {},
        _followTransfer() {},
    });
    // Keep hold of every flush, and every copy a fallback or a flush
    // starts, so a test can await the end of that work.
    c.flushes = keepPromises(c.self, "_flushPropagation");
    c.copies = keepPromises(c.self, "_propagateMessage");
    c.lxmf = lxmf;
    c.uploads = lxmf.uploads;
    /** The stored record of `msg`, as the stores hold it now. */
    c.stored = (contact, msg) => c.MsgStore.get(contact.destHash).find((m) => m.id === msg.id);
    /** Until `msg`'s copy is parked: stored "queued", waiting for the propagation node. */
    c.parked = (contact, msg) => c.until(() => {
        const m = c.stored(contact, msg);
        return m.status === "queued" && m.waitFor === "propagation";
    }, `"${msg.content}" parked for the propagation node`);
    return c;
}

const sendingRecord = (c, contact, content) => c.MsgStore.add(contact.destHash, {
    dir: "out", content, status: "sending", srcHash: lxmfHash(me), destHash: contact.destHash,
});

/** The real _dispatchMessage over `c`, its timers captured as `c`'s. */
const dispatcher = (c) => compile("async _dispatchMessage(contact, outMsg)", {
    MsgStore: c.MsgStore, ContactStore: { propagationDelay: () => 5, setReachable() {} }, Harness: {},
    console: { log() {}, warn() {} }, setTimeout: (fn, ms) => { c.timers.push({ fn, ms }); return c.timers.length; },
})(c.self);

test("a copy the propagation node cannot take yet is parked, then propagated once on the next of _initPropagation's events", async () => {
    const alice = contactFor(peer);
    // A fresh browser: no link to the node can be made until its announce.
    const c = makePropagationClient({ node: "unreachable", contacts: [alice] });
    const a = sendingRecord(c, alice, "parked then flushed");
    const b = sendingRecord(c, alice, "proved while parked");

    await c.self._propagateMessage(alice, a);
    await c.self._propagateMessage(alice, b);
    await c.parked(alice, a);
    await c.parked(alice, b);
    assert.deepEqual(c.MsgStore.get(alice.destHash).map((m) => [m.status, m.waitFor]),
        [["queued", "propagation"], ["queued", "propagation"]], "parked and persisted, not dropped");

    // B's direct proof lands while it is parked.
    c.MsgStore.updateStatus(alice.destHash, b.id, "proved");

    // The node announces; _initPropagation flushes what was parked.
    c.lxmf.client.node = "takes";
    const before = c.uploads().length;
    await c.self._flushPropagation();
    await c.until(() => c.stored(alice, a).status === "propagated", "A's flushed copy taken by the node");
    const flushed = c.uploads().slice(before);
    assert.equal(flushed.length, 1, "only the parked, unproved copy");
    assert.equal(flushed[0].message.destinationHashHex, alice.destHash, "addressed to the contact");
    assert.equal(Buffer.from(flushed[0].message.content).toString(), "parked then flushed");
    const [storedA, storedB] = c.MsgStore.get(alice.destHash);
    assert.equal(storedA.status, "propagated");
    assert.equal(storedA.waitFor, null, "claimed before the upload");
    assert.equal(storedB.status, "proved", "delivery outranks the parked copy");
    assert.deepEqual(c.timers.filter((t) => t.ms === 30000).length, 1, "the 30 s ceiling is armed for the flushed copy");

    // The next event: nothing is parked any more. A copy hands its upload
    // to lib/lxmf before its promise settles, so once the flush and every
    // copy it started have settled, every upload there is to be is counted.
    await c.self._flushPropagation();
    await settles(Promise.all(c.copies), "every copy started");
    assert.equal(c.uploads().length, before + 1, "propagated once");
});

test("a copy parked because the node was never heard asks for its announce", async () => {
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "unreachable", contacts: [alice] });
    const asked = [];
    c.self._requestPathAgain = (hex) => asked.push(hex);
    const park = async (content) => {
        const m = sendingRecord(c, alice, content);
        await c.self._propagateMessage(alice, m);
        await c.parked(alice, m);
    };
    await park("the node is known");
    assert.deepEqual(asked, []);
    c.self._cfg.propagationNodePubKey = "";
    await park("the node was never heard");
    assert.deepEqual(asked, [c.self._cfg.propagationNodeHash]);
});

test("the flush never touches a record still inside its direct window", async () => {
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "takes", contacts: [alice] });
    sendingRecord(c, alice, "direct attempt in flight");
    await c.self._flushPropagation();
    assert.equal(c.copies.length, 0, "no copy started");
    assert.equal(c.lxmf.sent.length, 0, "its own fallback timer propagates it; a second upload is a double delivery");
    assert.deepEqual(c.MsgStore.get(alice.destHash).map((m) => [m.status, m.waitFor]), [["sending", undefined]]);
    assert.equal(c.timers.length, 0, "no ceiling re-armed for it either");
});

test("the 30 s ceiling fails a send still \"sending\", never a parked copy", async () => {
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "unreachable", contacts: [alice] });
    c.self._dispatchMessage = dispatcher(c);
    c.self._sendPacket = async () => {}; // the direct attempt never answers

    const parked = sendingRecord(c, alice, "parked");
    await c.self._dispatchMessage(alice, parked);
    const [fallback, ceiling] = c.timers.splice(0);
    assert.equal(fallback.ms, 5000);
    assert.equal(ceiling.ms, 30000, "the existing ceiling");
    fallback.fn();
    // The copy is packed (WebCrypto) and fails before its upload: parked.
    await c.parked(alice, parked);
    assert.equal(c.MsgStore.get(alice.destHash)[0].status, "queued");
    // The ceiling decides at once: nothing of it is stamping or in flight.
    ceiling.fn();
    assert.equal(c.MsgStore.get(alice.destHash)[0].status, "queued", "a parked copy is not a failed send");

    const silent = sendingRecord(c, alice, "no answer at all");
    await c.self._dispatchMessage(alice, silent);
    c.timers.find((t) => t.ms === 30000).fn();
    assert.equal(c.MsgStore.get(alice.destHash)[1].status, "failed");
});

test("a direct failure after the copy was parked leaves it parked for the flush", async () => {
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "unreachable", contacts: [alice] });
    c.self._dispatchMessage = dispatcher(c);
    let directFailed;
    c.self._sendPacket = async (hash, key, content, id, onProof, onError) => { directFailed = () => onError(id); };
    const m = sendingRecord(c, alice, "direct link never came up");
    await c.self._dispatchMessage(alice, m);
    c.timers.find((t) => t.ms === 5000).fn();
    await c.parked(alice, m);
    assert.equal(c.MsgStore.get(alice.destHash)[0].status, "queued");
    // The peer's delivery link closes before establishment, long after.
    directFailed();
    assert.deepEqual(c.MsgStore.get(alice.destHash).map((r) => [r.status, r.waitFor]), [["queued", "propagation"]],
        "a failed flag here would make the flush skip it, and the copy would be lost");
});

test("a direct failure starts the copy at once, once, and does not show the message failed", async () => {
    // As on Android and iOS: the DIRECT failure is not the bubble's outcome,
    // the copy is. Until 2026-09-24 the web client showed ✗ and only sent
    // the copy when the propagation delay ran out.
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "takes", contacts: [alice] });
    c.self._dispatchMessage = dispatcher(c);
    const started = [];
    c.self._propagateMessage = async (contact, msg) => { started.push(msg.id); };
    let directFailed;
    c.self._sendPacket = async (hash, key, content, id, onProof, onError) => { directFailed = () => onError(id); };
    const m = sendingRecord(c, alice, "the link failed");
    await c.self._dispatchMessage(alice, m);
    directFailed();
    assert.deepEqual(started, [m.id], "the copy went at the failure, not after the delay");
    assert.equal(c.MsgStore.get(alice.destHash)[0].status, "sending", "not shown failed while the copy goes");
    c.timers.find((t) => t.ms === 5000).fn();
    assert.deepEqual(started, [m.id], "the delay does not send a second copy");
});

test("a direct send that throws is failed and sends no copy, as before", async () => {
    // It never left: the error reaches the composer, and the §17.11 rule
    // (a send that throws never leaves) holds.
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "takes", contacts: [alice] });
    c.self._dispatchMessage = dispatcher(c);
    const started = [];
    c.self._propagateMessage = async (contact, msg) => { started.push(msg.id); };
    c.self._sendPacket = async (hash, key, content, id, onProof, onError) => { onError(id); throw new Error("send refused"); };
    const m = sendingRecord(c, alice, "refused at once");
    await assert.rejects(c.self._dispatchMessage(alice, m), /send refused/);
    assert.equal(c.MsgStore.get(alice.destHash)[0].status, "failed");
    assert.deepEqual(started, []);
});

test("a propagation proof never downgrades a direct proof", async () => {
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "manual", contacts: [alice] });
    const m = sendingRecord(c, alice, "both ways");
    await c.self._propagateMessage(alice, m);
    const [{ outgoing }] = c.uploads();
    await outgoing.ready; // made ready (it takes no stamp), and what follows it has run
    outgoing.uploading = true; // handed on: a direct proof cannot stop it now
    c.MsgStore.updateStatus(alice.destHash, m.id, "proved"); // the direct proof wins the race
    outgoing.emit("sent"); // its listeners run within the emit
    assert.equal(c.MsgStore.get(alice.destHash)[0].status, "proved");
});

/** `c`'s real _dispatchMessage over a direct attempt that only `prove()` answers. */
async function dispatchedDirect(c, contact, content) {
    c.self._dispatchMessage = dispatcher(c);
    const direct = {};
    c.self._sendPacket = async (hash, key, body, id, onProof) => { direct.prove = () => onProof(id); };
    const m = sendingRecord(c, contact, content);
    await c.self._dispatchMessage(contact, m);
    return { m, direct };
}

test("a direct proof that lands while the copy is made stops the upload", async () => {
    // Until the switch the record was checked again once the propagation
    // link was up, the long wait. Now lib/lxmf brings its own link up after
    // the hand-over, and the direct proof cancels the copy there (the next
    // test). Here the proof lands in the app's own last wait before the
    // hand-over (see "For the switch session").
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "takes", contacts: [alice] });
    const { m, direct } = await dispatchedDirect(c, alice, "proved meanwhile");
    // The proof lands while the copy's key is handed to the endpoint, the last step before it goes.
    c.self._rememberLxmfKey = async () => { direct.prove(); };
    await c.self._propagateMessage(alice, m); // the copy goes, as the fallback sends it; its promise is the end of it
    assert.equal(c.MsgStore.get(alice.destHash)[0].status, "proved");
    assert.equal(c.uploads().length, 0, "never handed to lib/lxmf");
    assert.equal(c.lxmf.uploaded().length, 0, "no upload of a delivered message");
});

test("a direct proof that lands while lib/lxmf makes the copy ready cancels it before it goes", async () => {
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "manual", contacts: [alice] });
    const { m, direct } = await dispatchedDirect(c, alice, "proved while its copy is made ready");
    await c.self._propagateMessage(alice, m); // the copy goes, as the fallback sends it
    const [{ outgoing }] = c.uploads();
    assert.equal(c.self._propagationCopies.get(m.id), outgoing, "kept while lib/lxmf makes it ready");
    // The proof cancels the copy, whose "failed" listeners run within it.
    direct.prove();
    assert.equal(outgoing.error?.code, "cancelled", "stopped before it was handed to the link");
    assert.equal(c.lxmf.uploaded().length, 0, "no upload of a delivered message");
    assert.equal(c.self._propagationCopies.has(m.id), false, "forgotten once it failed");
    const [stored] = c.MsgStore.get(alice.destHash);
    assert.equal(stored.status, "proved", "the cancelled copy fails nothing");
    assert.notEqual(stored.waitFor, "propagation", "and parks nothing for a flush");
    // Its listener told this cancel from a cancelled stamp (STAMP_CANCELLED),
    // which would have said so on the record.
    assert.equal(stored.sendError, undefined, "not a cancelled stamp");
});

function parkedRecords(c, contact, texts) {
    return texts.map((text) => {
        const r = sendingRecord(c, contact, text);
        c.MsgStore.update(contact.destHash, r.id, { status: "queued", waitFor: "propagation" });
        return r;
    });
}

test("a flush the node cannot take leaves every copy parked, and ends", async () => {
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "unreachable", contacts: [alice] });
    const records = parkedRecords(c, alice, ["one", "two", "three"]);
    // A flush that waited on something only the network could bring would
    // hang: it fails at the wait's real-time bound.
    await settles(c.self._flushPropagation(), "the flush ends instead of waiting on the node");
    // Each was claimed ("sending") before its copy went, and parked again.
    for (const m of records) await c.parked(alice, m);
    assert.deepEqual(c.MsgStore.get(alice.destHash).map((m) => [m.status, m.waitFor]),
        [["queued", "propagation"], ["queued", "propagation"], ["queued", "propagation"]],
        "all three wait for the next event");
});

test("two overlapping flushes propagate each parked copy once", async () => {
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "takes", contacts: [alice] });
    parkedRecords(c, alice, ["one", "two", "three"]);
    // The first copy waits at its last step until released, so the second
    // flush starts mid-way through the first; after that, each goes on at once.
    const asked = events();
    const gates = [];
    let released = false;
    c.self._rememberLxmfKey = () => (released ? Promise.resolve()
        : new Promise((resolve) => { gates.push(resolve); asked.notify(); }));
    c.self._flushPropagation();
    await until(asked.watch, () => gates.length === 1, "the first flush's first copy waiting at its last step");
    c.self._flushPropagation(); // the next event while the first flush is still going
    released = true;
    gates.splice(0).forEach((open) => open());
    await settles(Promise.all(c.flushes), "both flushes end");
    await settles(Promise.all(c.copies), "every copy they started");
    assert.equal(c.flushes.length, 2);
    assert.equal(c.uploads().length, 3, "one upload per parked copy, however many flushes ran");
});

test("a queued message storage cannot keep is refused, so it stays in the composer", () => {
    const alice = contactFor(peer);
    const full = makeStorage();
    full.sSet = () => {}; // localStorage full: sSet swallows the failed write
    const c = makeQueueClient({ storage: full, contacts: [alice] });
    assert.throws(() => c.self.sendMessage(alice, "not kept"), /Could not store the message/);
});

test("disconnect resets initialization and the page's hooks, closes every link, and settles once the interface's last send has", async () => {
    const c = makeClient({ methods: ["disconnect()", "_unhookPageLifecycle()"], env: { clearInterval() {}, clearTimeout() {} } });
    const closed = [];
    let stopped = 0;
    const links = [{ close() { closed.push("a"); } }, { close() { closed.push("b"); throw new Error("already closed"); } }];
    Object.assign(c.self, {
        _annTimer: null, _stopReasons: new WeakMap(), _nodesHeard: { clear() {} }, _backupRefused: new Set(), _rfedVisits: new Set(),
        _pendingTickets: new Map(), _rfedLinks: new Map(), _rfedLinkPromises: new Map(),
        _pathAskedAt: new Map(), _rfedServiceReady: new Set(), _rfedServiceWaiters: new Map(), _rfedOpenedChannelHashes: new Set(),
        _rfedPullState: new Map(), _rfedSubscriptionPromises: new Map(), _rfedUnsubscribes: new Map(),
        _groupPeerReady: new Set(), _groupPeerWaiters: new Map(), _groupPathsRequested: new Set(), _groupFallbacks: new Map(),
        _distroUploads: new DistroUploads(), _setStatus() {},
        _propagationInitialized: true, _initialized: true,
        _rfedReopenArmed: new Set(["link"]),
        _distroPullInFlight: Promise.resolve([]), _pageHooks: null,
        _endpoint: { links: () => links, stop() { stopped++; } },
        _cfg: { propagationNodePubKey: "a".repeat(128), propagationNodeHash: "b".repeat(32) },
    });
    const removed = [];
    const target = { removeEventListener: (type) => removed.push(type) };
    c.self._pageHooks = [[target, "online", () => {}], [target, "visibilitychange", () => {}]];
    // The interface's lastSend settles once its last send has ended
    // (PostInterface.disconnect); RnsClient.disconnect() settles after it,
    // or reconnect() would register again over the old session. Its own
    // work is done when it returns; what it returns follows the last send:
    // settled at once, it would be told before the last send's end is.
    let finishLastSend;
    const lastSend = new Promise((resolve) => { finishLastSend = resolve; });
    const order = [];
    lastSend.then(() => order.push("the interface's last send ended"));
    c.self._iface = { disconnect() {}, lastSend };
    c.self._lxmf = {};
    const disconnected = c.self.disconnect();
    disconnected.then(() => order.push("disconnect() settled"));
    finishLastSend();
    await settles(disconnected, "disconnect() once the interface's last send has ended");
    assert.deepEqual(order, ["the interface's last send ended", "disconnect() settled"],
        "not settled while the interface's last send runs");
    assert.deepEqual([c.self._endpoint, c.self._iface, c.self._lxmf], [null, null, null]);
    assert.deepEqual(closed, ["a", "b"], "every link of the endpoint closed, one that throws included");
    assert.equal(stopped, 1, "the endpoint's path requests stopped");
    assert.deepEqual(removed, ["online", "visibilitychange"], "the page events are unhooked: a stopped tab re-drives nothing");
    assert.equal(c.self._pageHooks, null);
    assert.equal(c.self._rfedReopenArmed.size, 0, "no persistent link re-opens after disconnect");
    assert.equal(c.self._distroPullInFlight, null);
    assert.equal(c.self._propagationInitialized, false, "the next announce re-initializes propagation");
    assert.equal(c.self._initialized, false, "sends queue until the next connection initializes");

    // An interface whose disconnect() throws still lets it settle.
    const again = makeClient({ methods: ["disconnect()", "_unhookPageLifecycle()"], env: { clearInterval() {}, clearTimeout() {} } });
    Object.assign(again.self, { ...c.self, _iface: { disconnect() { throw new Error("broken"); } }, _endpoint: null, _setStatus() {} });
    again.self.disconnect = compile("disconnect()", { MsgStore: again.MsgStore, console: { log() {}, warn() {} }, clearInterval() {}, clearTimeout() {} })(again.self);
    await settles(again.self.disconnect(), "disconnect() though the interface's disconnect() throws");
});

// ── D: the queued status renders ────────────────────────────────────────────

test("every status change of a queued record repaints the bubble", async () => {
    const alice = contactFor(peer);
    const c = makePropagationClient({ node: "unreachable", contacts: [alice] });
    c.self._dispatchMessage = dispatcher(c);
    c.self._sendPacket = async () => {};
    const repaints = [];
    c.self._onMsg = [(msg, hash) => { if (msg === null) repaints.push([hash, c.MsgStore.get(hash).at(-1).status]); }];

    const queued = c.MsgStore.add(alice.destHash, { dir: "out", content: "q", status: "queued", waitFor: "init", srcHash: lxmfHash(me) });
    await c.self._dispatchMessage(alice, queued); // ⏳ → ●
    c.timers.find((t) => t.ms === 5000).fn();
    await c.parked(alice, queued); // ● → ⏳ (parked)
    c.lxmf.client.node = "takes";
    await c.self._flushPropagation(); // ⏳ → ● (claimed), then ✓ when the node takes the upload
    await c.until(() => c.stored(alice, queued).status === "propagated", "the flushed copy taken by the node");
    assert.deepEqual(repaints.map(([, status]) => status), ["sending", "queued", "sending", "propagated"]);
    assert.ok(repaints.every(([hash]) => hash === alice.destHash));
});

test("a queued message shows an hourglass, styled like the other statuses", () => {
    const icon = new Function("status", extractMethod("_statusIcon(status)"));
    assert.equal(icon("queued"), "⏳");
    assert.equal(icon("sending"), "●");
    assert.match(css, /\.msg-status\.queued\s*\{/);
});
