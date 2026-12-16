/**
 * REGRESSION GUARD — the exchange tells the truth and always recovers (U6).
 *
 * CONNECTIVITY_READINESS.md §15 and U6, 2026-09-25. Until then PostInterface:
 *   - spliced the outbound batch out of the queue before the fetch and
 *     swallowed the failure, so the batch was lost without a word and a DM in
 *     it showed "sending" until the 30 s ceiling;
 *   - emitted only "registered": the status dot showed online whenever the
 *     interface held credentials, a dead exchange included;
 *   - rejected connect() on a failed first registration before polling
 *     started, and nothing caught it, so a page opened offline never
 *     recovered without a reload;
 *   - stopped for good after a 401 whose re-registration failed;
 *   - gave its fetches no AbortSignal, so one hung fetch stalled all transport;
 *   - said goodbye on pagehide even when the page went into the back/forward
 *     cache.
 * D3 (James, 2026-09-25): a send "should fail in front of the user and be
 * considered dead" — a DM whose packet was lost fails at once and is never
 * sent again, and a DM, group message or channel post sent while the
 * exchange is down fails at once.
 * James, 2026-10-06 (DESIGN_PRINCIPLES §3, what a device owes its distro): an
 * upload for the distro that never left the device, because the exchange
 * could not carry its packet, is no failure and goes when the exchange is
 * back; one lost after it left still waits for the next coming-up of the
 * link that carries it. Since RFed version 3 that is rfed.link, and the
 * upload is Distro Sync, the request `/distro/sync` (RFed.md §5.5), proved
 * by the node's `[true]`. James, 2026-10-10 (DISTRO-SYNC-PROOF-DESIGN.md
 * §5.3(a)): the same holds for an upload that goes as a Resource, whose
 * first advertisement the exchange never sent.
 *
 * lib/post's PostInterface runs against the scripted PHP node of
 * test_stage1_node.mjs, its clock captured and fired by hand. Its own rules
 * here are the ones Reticulum-post's js/test/post.test.js and the
 * post_interface_* tests here do not hold already (a down said once per run,
 * the acknowledgements of a failed exchange, disconnect() and block() with an
 * exchange or a registration in flight, what was queued reported unsent).
 * The app tests run the real shipped method bodies from app.js: the DM path
 * over lib/lxmf's client on a real endpoint whose interface is the real
 * PostInterface; group and channel sends over their real stores; the status
 * dot through the real _followExchange and _setStatus; a Distro Sync
 * (_uploadForDistro) on a real rfed.link whose packets the exchange carries.
 *
 * Run: node --test exchange_truth.test.mjs
 */
import { SendTransfers, propagationFailure } from "./lib/send_progress.js";
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Endpoint, Identity, VirtualClock, ReticulumError } from "./lib/reticulum/index.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { addressHexOf } from "./lib/hashes.js";
import { Field, LxmfClient, packMessage, newNotificationTicket, withStamp, DELIVERY_LIMIT_BYTES } from "./lib/lxmf/index.js";
import { setAttachmentFields } from "./lib/message_fields.js";
import { formatSize } from "./lib/attachment_limits.js";
import { DistroUploads } from "./lib/distro_upload.js";
import { applyToFields as applyDisplayName, ABSENT } from "./lib/display_name.js";
import * as Rfed from "./lib/rfed.js";
import { build, compile, constValue, install, memoryStorage, methodBody, settles, WAIT_BOUND_MS, failOnSilentThrows } from "./test_app_source.mjs";
import { captureLog, eventually, fakeTimers, microtasksRun, rawPacket, record, signingInterface, stage1Node, upSigned } from "./test_stage1_node.mjs";
import { hearDelivery } from "./lxmf-tests/helpers.js";

failOnSilentThrows();

const quietConsole = { log() {}, warn() {}, error() {} };

// ── The exchange (lib/post) ────────────────────────────────────────────────

test("a rejected exchange emits one down, and the next 200 one up", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const { events } = await upSigned(t, node, clock);
    clock.fire(clock.armed());
    (await node.pending("exchange")).respond(503, { error: "busy" });
    await eventually(() => events.kinds().includes("down"), "down");
    clock.fire(await clock.next());
    (await node.pending("exchange")).respond(503, { error: "busy" });
    clock.fire(await clock.next("the next attempt"));
    await node.serveNext("exchange");
    await eventually(() => events.kinds().at(-1) === "up", "up");
    assert.deepEqual(events.kinds(), ["registered", "up", "down", "up"], "one down for the run of failures, one up at its end");
});

test("a 401, a new session, then a failed exchange: one down until an up", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge", "register"] });
    const { events, hash } = await upSigned(t, node, clock);
    node.forget(hash);
    clock.fire(clock.armed());
    await node.serveNext("exchange");                                     // 401: registers again at once
    (await node.pending("exchange")).respond(503, { error: "busy" });     // the new session's first exchange fails
    clock.fire(await clock.next("the backoff"));
    await node.serveNext("exchange");
    await eventually(() => events.kinds().at(-1) === "up", "up");
    assert.deepEqual(events.kinds().filter((k) => k !== "lost"), ["registered", "up", "down", "registered", "up"], "the run's one down, then up");
});

test("a failed exchange loses its batch and the queue behind it, and a down interface refuses what it is given", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const { iface, events } = await upSigned(t, node, clock);
    const [a, b, c] = await Promise.all([rawPacket(0xa1), rawPacket(0xb2), rawPacket(0xc3)]);
    iface.send(a.raw, a.hash);
    const carrying = await node.pending("exchange");
    assert.equal(carrying.body.packets.length, 1);
    iface.send(b.raw, b.hash);   // queued behind the exchange in flight
    carrying.fail();
    await eventually(() => events.lost().length === 1, "lost");
    assert.deepEqual(events.lost()[0], { hashes: [a.hash, b.hash], abandoned: false, unsent: [b.hash], reason: "Failed to fetch" },
        "the batch it carried and the queue behind it, which went into no request");
    assert.equal(iface.isDown, true);
    assert.throws(() => iface.send(c.raw, c.hash), (e) => e.code === "no-interface", "a down interface refuses a packet at once");
    assert.equal(events.lost().length, 1, "refused, not taken and lost");
});

test("the batch acknowledgements of a failed exchange go with the next one", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const { iface } = await upSigned(t, node, clock);
    iface.connect({ receive() {}, lost() {}, carried() {} });   // a sink that takes what is delivered
    clock.fire(clock.armed());
    (await node.pending("exchange")).respond(200, { delivery_packets: [Buffer.alloc(30, 1).toString("base64")], delivery_batch_id: "d1" });
    const acking = await node.pending("exchange");   // at once: an acknowledgement is owed
    assert.deepEqual(acking.body.ack_batch_ids, ["d1"]);
    acking.fail();
    clock.fire(await clock.next("the backoff"));
    const again = await node.pending("exchange");
    assert.deepEqual(again.body.ack_batch_ids, ["d1"], "still owed, so sent again");
    await node.serve(again);
});

test("disconnect() lets the exchange in flight land, and takes nothing from it", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const { iface } = await upSigned(t, node, clock);
    const received = [];
    iface.connect({ receive: (raw) => received.push(raw), lost() {}, carried() {} });
    clock.fire(clock.armed());
    const inFlight = await node.pending("exchange");
    const exchanges = node.count("exchange");
    const last = iface.disconnect();
    assert.equal(inFlight.signal.aborted, false, "not aborted: it may be carrying something");
    inFlight.respond(200, { delivery_packets: [Buffer.alloc(30, 2).toString("base64")], delivery_batch_id: "d9" });
    await last;
    assert.deepEqual(received, [], "nothing it delivered is fed into the stopped stack");
    assert.equal(node.count("exchange"), exchanges, "and no exchange acknowledges it: the next session of this identity gets it");
});

test("disconnect() aborts a registration in flight, and one answered anyway is not kept", async (t) => {
    captureLog(t);
    fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge"], honourAbort: false });
    const iface = await signingInterface();
    const events = record(iface);
    iface.start();
    const registering = await node.pending("register");
    iface.disconnect();
    assert.equal(registering.signal.aborted, true, "the registration is aborted");
    await node.serve(registering);   // its answer was on its way
    await settles(iface.lastSend, "the disconnected interface's end, its aborted registration's answer handled");
    assert.equal(iface.isRegistered, false, "not kept");
    assert.deepEqual(events.kinds(), [], "nothing registered, nothing up");
    assert.equal(node.count("exchange"), 0);
});

test("a check while disconnect()'s last send waits ends the exchange in flight, and the next carries the queue", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["goodbye"] });
    const { iface } = await upSigned(t, node, clock);
    clock.fire(clock.armed());
    const poll = await node.pending("exchange");
    const a = await rawPacket(0xd4);
    iface.send(a.raw, a.hash);   // queued behind the poll
    const last = iface.disconnect();
    iface.check("online");
    assert.equal(poll.signal.aborted, true, "the check ends the exchange in flight");
    const carrying = await node.pending("exchange");
    assert.equal(carrying.body.packets.length, 1, "the next carries the queue");
    await node.serve(carrying);
    await last;
    assert.equal(node.count("goodbye"), 1, "then the goodbye");
});

test("block(): an exchange the page's policy blocks is never asked again; what is queued is lost unsent at once, saying why, and what is sent after is refused", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const { iface, events } = await upSigned(t, node, clock);
    clock.fire(clock.armed());
    const poll = await node.pending("exchange");
    const a = await rawPacket(0xe5);
    iface.send(a.raw, a.hash);   // queued behind the poll
    const REASON = "the exchange URL is blocked by this page's Content-Security-Policy";
    iface.block(REASON);
    assert.equal(poll.signal.aborted, true, "the exchange in flight is ended");
    assert.deepEqual(events.lost(), [{ hashes: [a.hash], abandoned: false, unsent: [a.hash], reason: REASON }], "at once, none of it sent");
    const b = await rawPacket(0xf6);
    assert.throws(() => iface.send(b.raw, b.hash), (e) => e.code === "no-interface" && e.message === REASON);
    const asked = node.requests.length;
    iface.check("online"); // a stopped interface's check() decides within itself
    iface.check("visible");
    assert.equal(node.requests.length, asked, "never asked again, a check included");
    assert.equal(clock.live().length, 0, "nothing armed");
});

test("block() during the registration, whether the browser's refusal lands first or not: no attempt armed, no down of its own, nothing asked again", async (t) => {
    // RnsClient._checkSavedExchange, 2026-10-01: the browser refuses every
    // request to such a URL before it is sent. Until then the interface kept
    // asking on the reconnect wait, each request refused again.
    captureLog(t);
    const clock = fakeTimers(t);
    const REASON = "the exchange URL is blocked by this page's Content-Security-Policy";
    for (const refusedFirst of [true, false]) {
        const node = stage1Node(t, { auto: ["challenge"] });
        const iface = await signingInterface(null, { url: "https://other-node.example/reticulum" });
        const seen = record(iface);
        iface.start();
        const registering = await node.pending("register");
        if (refusedFirst) {
            // The browser's refusal lands before the check's answer.
            registering.fail();
            await eventually(() => seen.kinds().includes("down"), "down");
            assert.equal(clock.armed().ms, 2000, "the next attempt was armed");
            iface.block(REASON);
        } else {
            iface.block(REASON);
            assert.equal(registering.signal.aborted, true, "the request in flight is ended");
            // Its abort fails the registration in flight: the interface's run hears of it, on microtasks alone.
            await microtasksRun();
        }
        const label = refusedFirst ? "refused, then blocked" : "blocked first";
        assert.equal(clock.live().length, 0, `${label}: no attempt armed`);
        assert.deepEqual(seen.kinds(), refusedFirst ? ["down"] : [], `${label}: block() emits no down of its own`);
        assert.equal(iface.isDown, true, `${label}: down`);
        const a = await rawPacket(0xa1);
        assert.throws(() => iface.send(a.raw, a.hash), (e) => e.code === "no-interface" && e.message === REASON, `${label}: refused at once, saying why`);
        iface.check("online"); // a blocked interface's check() decides within itself
        iface.check("visible");
        assert.deepEqual([node.count("challenge"), node.count("register"), node.count("exchange")], [1, 1, 0],
            `${label}: nothing is asked of it again, a check included`);
    }
});

test("what was still queued when a registration fails went into no request: it is reported unsent", async (t) => {
    // James, 2026-10-06 (DESIGN_PRINCIPLES §3, what a device owes its
    // distro): the sender of an upload for the distro whose packet is in
    // `unsent` may say that nothing was sent, which is no failure.
    captureLog(t);
    fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge"] });
    const iface = await signingInterface();
    const events = record(iface);
    t.after(() => { iface.disconnect(); });
    iface.start();
    const registering = await node.pending("register");
    const queued = await rawPacket(0xd4);
    iface.send(queued.raw, queued.hash);
    registering.fail();
    await eventually(() => events.lost().length === 1, "lost");
    assert.deepEqual(events.lost()[0], { hashes: [queued.hash], abandoned: false, unsent: [queued.hash], reason: "Failed to fetch" });
    assert.equal(node.count("exchange"), 0, "and no request ever carried it");
});

test("reconnect() registers again only after the old interface's last send; a tab taken over releases its lock after it", async () => {
    let finish;
    const lastSends = new Promise((resolve) => { finish = resolve; });
    const calls = [];
    const self = {
        disconnect() { calls.push("disconnect"); return lastSends; },
        async connect() { calls.push("connect"); },
    };
    // reconnect() waits, within its first step, for what disconnect() gives.
    const reconnecting = compile('async reconnect(why = "reconnect()")', {})(self)("reconnect() for the saved settings");
    assert.deepEqual(calls, ["disconnect"], "no registration while the old session still sends");
    assert.equal(self._stopWhy, "reconnect() for the saved settings");
    finish([]);
    await reconnecting;
    assert.deepEqual(calls, ["disconnect", "connect"]);

    // TabLock releases the lock once onTakenOver's promise settles (lib/tab_lock.js).
    const shown = [];
    const RnsClient = { disconnect: () => lastSends, _liveSends: new Set(["a send of this tab's session"]) };
    const takenOver = compile("_takenOver()", { RnsClient, Harness: { event() {} }, console: { log() {} } })({ _show: (kind) => shown.push(kind) })();
    assert.equal(takenOver, lastSends, "_takenOver() returns what RnsClient.disconnect() returned");
    assert.equal(RnsClient._stopWhy, "another tab taking over");
    // LXMF_BEHAVIOUR.md §11.1: its sends on their way are no longer this session's: the next connect decides them.
    assert.equal(RnsClient._liveSends.size, 0, "the session's own sends let go");
    assert.deepEqual(shown, ["taken-over"]);
});

// ── A DM whose packet is lost (app.js) ─────────────────────────────────────

const lxmfHash = (identity) => addressHexOf(identity.publicKey, "lxmf.delivery");
const me = await Identity.create();
const peer = await Identity.create();
const alice = { destHash: lxmfHash(peer), publicKey: toHex(peer.publicKey), isDistro: false };

const DM_METHODS = [
    "sendMessage(contact, content, attachments = [])", "async _dispatchMessage(contact, outMsg)",
    "async _sendPacket(contactHash, publicKeyHex, content, messageId, onProof, onError, same = null)",
    "async _packDM(contactHash, sender, { content, timestamp, ticket, name = null, attachments = null })",
    "async _propagateMessage(contact, outMsg)", "_signerFor(srcHash)",
    "_armSendCeiling(contactHash, msgId)", "_failSending(contactHash, msgId, why = null)", "_propagationFailed(contactHash, msgId, why)",
    "_dmPacketLost(contactHash, messageId, error)", "_exchangeIsDown()", "_attachmentFieldNow(record)", "async _attachmentField(record)",
    "_followTransfer(outgoing, convHash, msgId, leg)",
    "_followStamp(outgoing, contactHash, messageId)",
];

/**
 * The real DM send path from app.js over lib/lxmf's client on a real endpoint
 * whose one interface is `iface` (lib/post's, over the scripted node). Its
 * timers are captured, never run.
 */
async function makeDmClient(iface) {
    const storage = memoryStorage();
    const events = [];
    const Harness = { recordInbound() {}, event: (kind, detail) => events.push({ kind, detail }), error() {} };
    const MsgStore = build("MsgStore", { sGet: storage.sGet, sSet: storage.sSet, Harness, Date });
    const appTimers = [];
    const cleared = [];
    const endpoint = new Endpoint({ clock: new VirtualClock(Date.now() / 1000), log: () => {} });
    endpoint.attach(iface);
    const lxmf = new LxmfClient({ endpoint, identity: me });
    await lxmf.start();
    await hearDelivery(endpoint, peer); // a route is known, so a DM to it goes at once
    const env = {
        MsgStore, Harness, console: quietConsole, Buffer, crypto: globalThis.crypto,
        ContactStore: { touch() {}, setReachable() {}, propagationDelay: () => 5, allow() {} },
        setTimeout: (fn, ms) => { const timer = { fn, ms }; appTimers.push(timer); return timer; },
        clearTimeout: (timer) => { if (timer !== undefined) cleared.push(timer); },
        DistroManager: { has: false }, IdMgr: { id: me }, applyDisplayName, Field, setAttachmentFields, packMessage, withStamp, fromHex, toHex,
        newNotificationTicket, DELIVERY_LIMIT_BYTES, formatSize, propagationFailure, Attachments: { peek: () => null, get: async () => null },
        LXMF_PROPAGATION_FORM_OVERHEAD: constValue("LXMF_PROPAGATION_FORM_OVERHEAD"),
        STAMP_CANCELLED: constValue("STAMP_CANCELLED"), // the propagated copy's "failed" listener reads it
    };
    const propagated = [];
    const self = {
        ownHash: lxmfHash(me), _iface: iface, _lxmf: lxmf, _initialized: true, _onMsg: [], _onSendProgress: [], _liveSends: new Set(),
        _decideMessageName: () => ABSENT, _recordNameDelivered() {},
        _pendingTimeouts: new Map(), _pendingTickets: new Map(), _sendTransfers: new SendTransfers(),
        _propagationCopies: new Map(), // the copies being made ready, which a direct proof cancels
        _stampingSends: new Map(), // the DMs whose stamp lib/lxmf is making (§8.4)
        _cfg: { propagationNodeHash: "b".repeat(32) },
        sendingIdentity: () => ({ identity: me, hash: lxmfHash(me), isDistro: false }),
        _rememberLxmfKey: async () => {},
        _propagationLimits: () => null,
    };
    install(self, env, DM_METHODS);
    // Each copy the fallback starts, kept, so a test waits for its end.
    const copies = [];
    const propagate = self._propagateMessage;
    self._propagateMessage = (...args) => { const copy = propagate(...args); copies.push(copy); return copy; };
    // A propagated copy would go to lib/lxmf: none may, here.
    const send = lxmf.send.bind(lxmf);
    lxmf.send = (message, options) => { if (options?.method === "propagated") propagated.push(message); return send(message, options); };
    return { self, endpoint, lxmf, MsgStore, events, appTimers, cleared, propagated, copies };
}

test("a DM whose packet is lost with a failed exchange fails at once and is never sent again", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge", "register"] });
    const iface = await signingInterface(me);
    t.after(() => { iface.disconnect(); });
    const c = await makeDmClient(iface);
    const seen = record(iface);
    iface.start();
    await node.serveNext("exchange");
    await eventually(() => iface.isUp, "up");
    clock.fire(await clock.next("the poll"));
    await node.serveNext("exchange");

    const msg = c.self.sendMessage(alice, "hello over a dying exchange");
    assert.equal(msg.status, "sending");
    const carrying = await node.pending("exchange");
    assert.equal(carrying.body.packets.length, 1, "the DM left in this batch, opportunistically");
    const fallback = c.appTimers.find((x) => x.ms === 5000);
    const ceiling = c.appTimers.find((x) => x.ms === 30000);
    assert.ok(fallback && ceiling, "the propagation fallback and the 30 s ceiling are armed");

    carrying.fail();
    await eventually(() => c.MsgStore.get(alice.destHash)[0].status === "failed", "the DM failed");
    assert.equal(seen.lost().length, 1);
    assert.ok(c.cleared.includes(ceiling), "at once: its ceiling is cleared, not waited out");
    assert.ok(c.events.some((e) => e.kind === "dm-lost" && e.detail.id === msg.id));

    // The propagation fallback comes due: a failed DM is dead (D3).
    fallback.fn();
    await settles(Promise.all(c.copies), "the copy the fallback starts");
    assert.deepEqual(c.propagated, [], "no propagated copy of a message the user saw fail");
    assert.equal(c.MsgStore.get(alice.destHash)[0].status, "failed");

    // Nor does the next exchange carry it.
    clock.fire(await clock.next("the backoff"));
    assert.deepEqual((await node.pending("exchange")).body.packets, []);
});

test("a DM sent while the exchange is down fails at once and sends nothing", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge", "register"] });
    const iface = await signingInterface(me);
    t.after(() => { iface.disconnect(); });
    const c = await makeDmClient(iface);
    iface.start();
    await node.serveNext("exchange");
    await eventually(() => iface.isUp, "up");
    clock.fire(await clock.next("the poll"));
    (await node.pending("exchange")).fail();
    await eventually(() => iface.isDown, "down");

    const requests = node.requests.length;
    const msg = c.self.sendMessage(alice, "sent into a dead exchange");
    assert.equal(msg.status, "failed", "shown failed at once");
    assert.deepEqual(c.MsgStore.get(alice.destHash).map((m) => m.status), ["failed"]);
    assert.equal(c.appTimers.length, 0, "no fallback, no ceiling: nothing will send it");
    // Failed within sendMessage(): nothing of it was dispatched.
    assert.equal(node.requests.length, requests, "nothing left the browser");
});

test("an upload for the distro is the only reader of `unsent`: a DM queued behind a failed batch fails at once, as ever (D3)", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge", "register"] });
    const iface = await signingInterface(me);
    t.after(() => { iface.disconnect(); });
    const c = await makeDmClient(iface);
    const seen = record(iface);
    iface.start();
    await node.serveNext("exchange");
    await eventually(() => iface.isUp, "up");
    clock.fire(await clock.next("the poll"));
    const poll = await node.pending("exchange");
    const msg = c.self.sendMessage(alice, "queued behind a batch that is about to fail");
    assert.equal(msg.status, "sending");
    await eventually(() => iface._queue.length === 1, "its packet is queued behind the poll");
    poll.fail();
    await eventually(() => c.MsgStore.get(alice.destHash)[0].status === "failed", "the DM failed at once");
    assert.deepEqual(seen.lost()[0].unsent, seen.lost()[0].hashes, "its packet was never sent, and the interface says so");
    assert.ok(c.events.some((e) => e.kind === "dm-lost" && e.detail.id === msg.id), "and the DM path treats it as lost, nothing sends it again");
});

// ── Group messages and channel posts while the exchange is down (app.js) ───

/** An interface whose first exchange failed: down. */
async function downInterface(t, node, clock) {
    const { iface } = await upSigned(t, node, clock);
    clock.fire(clock.armed());
    (await node.pending("exchange")).fail();
    await eventually(() => iface.isDown, "down");
    return iface;
}

/** The real sendGroupMessage over the real GroupMsgStore; the fan-out is recorded, not run. */
function makeGroupClient(iface) {
    const { sGet, sSet } = memoryStorage();
    const GroupMsgStore = build("GroupMsgStore", { sGet, sSet, Date });
    const group = { groupId: "9".repeat(32), groupName: "G", members: new Map() };
    const env = {
        GroupMsgStore, GroupStore: { get: (id) => (id === group.groupId ? group : null), _save() {} },
        console: quietConsole, Buffer, crypto: globalThis.crypto, Date,
    };
    const dispatched = [];
    const self = {
        _iface: iface, _initialized: true, ownHash: "a".repeat(32), _onMsg: [],
        _dispatchGroupMessage: async (groupId, outMsg) => { dispatched.push(outMsg); return outMsg; },
        // A device-listed group: the device signs (GROUPS-DISTRO-DESIGN.md §8.1).
        _groupSigner: () => ({ identity: null, hash: "a".repeat(32), isDistro: false }),
        groupFormerDistroText: () => null,
    };
    install(self, env, ["async sendGroupMessage(groupId, content)", "_exchangeIsDown()"]);
    return { self, group, GroupMsgStore, dispatched };
}

/** The real sendChannelMessage over the real ChannelMsgStore; anything past the down check stops at the subscription. */
function makeChannelClient(iface) {
    const { sGet, sSet } = memoryStorage();
    const ChannelMsgStore = build("ChannelMsgStore", { sGet, sSet, Date });
    const channel = { channelName: "general", channelHash: "c".repeat(32) };
    const env = {
        ChannelMsgStore, IdMgr: { has: true, id: me, hash: me.hashHex }, DistroManager: { has: false }, addressHexOf,
        ChannelStore: { get: (name) => (name === channel.channelName ? channel : null), touch() {} },
        console: quietConsole, Date,
    };
    const subscribing = [];
    const notified = [];
    const self = {
        _iface: iface, _rfedSendChain: Promise.resolve(), ownHash: lxmfHash(me), _liveSends: new Set(),
        _onMsg: [(event, name) => notified.push({ kind: event?.kind, name })],
        _ensureChannelSubscribed: async (ch) => { subscribing.push(ch); throw new Error("sent on (test stops here)"); },
    };
    install(self, env, ["async sendChannelMessage(channelName, content)", "async _publishChannelPost(channelName, outMsg, poster, { again = false } = {})", "_exchangeIsDown()",
        "_setChannelPostStatus(channelName, msgId, status)", "sendingIdentity()"]);
    return { self, channel, ChannelMsgStore, subscribing, notified };
}

test("a group message sent while the exchange is down fails at once and is not fanned out", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const c = makeGroupClient(await downInterface(t, stage1Node(t), clock));
    const stored = await c.self.sendGroupMessage(c.group.groupId, "into a dead exchange");
    assert.equal(stored.status, "failed", "shown failed at once");
    assert.deepEqual(c.GroupMsgStore.get(c.group.groupId).map((m) => m.status), ["failed"]);
    assert.equal(c.dispatched.length, 0, "nothing fans it out, now or later");
});

test("a group message sent while the exchange is up is fanned out (control)", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const { iface } = await upSigned(t, stage1Node(t), clock);
    const c = makeGroupClient(iface);
    await c.self.sendGroupMessage(c.group.groupId, "over a live exchange");
    assert.deepEqual(c.dispatched.map((m) => m.status), ["sending"]);
});

test("a channel post sent while the exchange is down fails at once and is not sent", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const c = makeChannelClient(await downInterface(t, stage1Node(t), clock));
    const stored = await c.self.sendChannelMessage(c.channel.channelName, "into a dead exchange");
    assert.equal(stored.status, "failed", "shown failed at once");
    assert.deepEqual(c.ChannelMsgStore.get(c.channel.channelName).map((m) => m.status), ["failed"]);
    assert.equal(c.subscribing.length, 0, "nothing goes toward the channel");
    assert.deepEqual(c.notified, [{ kind: "channel-send-complete", name: "general" }], "the composer is released");
});

test("a channel post sent while the exchange is up goes on toward the channel (control)", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const { iface } = await upSigned(t, stage1Node(t), clock);
    const c = makeChannelClient(iface);
    await assert.rejects(c.self.sendChannelMessage(c.channel.channelName, "over a live exchange"), /test stops here/);
    assert.equal(c.subscribing.length, 1);
});

// ── The app follows the exchange (app.js) ──────────────────────────────────

test("the app follows the exchange: the dot on up and down, lost packets to the app, its return to the persistent links and the distro, nothing from a stopped interface", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge", "register"] });
    const iface = await signingInterface();
    t.after(() => { iface.disconnect(); });
    const statuses = [];
    const env = { Harness: { event: (kind, detail) => { if (kind === "status") statuses.push(detail.status); }, markReady() {} } };
    const self = { _iface: iface, _status: "connecting", _connType: "exchange", _onStatus: [] };
    const registered = [];
    const lost = [];
    self._onExchangeRegistered = () => registered.push(1);
    self._onPacketsLost = (detail) => lost.push(detail);
    const resumes = [];
    self._onPageResume = (trigger) => resumes.push(trigger);
    const distroReturns = [];
    self._sendDistroNeverLeft = (trigger) => distroReturns.push(trigger);
    install(self, env, ["_setStatus(s, type)", "_followExchange(iface)"]);
    self._followExchange(iface);

    iface.start();
    await node.serveNext("exchange");
    await eventually(() => self._status === "online", "online on up");
    assert.equal(registered.length, 1, "the registration initializes the connection");
    assert.deepEqual(resumes, [], "the first up is initialization, not a return");
    assert.deepEqual(distroReturns, [], "and sends nothing owed to the distro");

    clock.fire(clock.armed());
    const failing = await node.pending("exchange");
    const dm = await rawPacket(0xe5);
    iface.send(dm.raw, dm.hash); // queued behind the exchange in flight
    failing.fail();
    await eventually(() => self._status === "offline", "offline on down");
    await eventually(() => lost.length === 1, "lost packets reach the app");
    assert.deepEqual(lost[0].hashes, [dm.hash]);
    assert.deepEqual(lost[0].unsent, [dm.hash]);

    clock.fire(await clock.next("the backoff"));
    await node.serveNext("exchange");
    await eventually(() => self._status === "online", "online again on up");
    assert.deepEqual(statuses, ["online", "offline", "online"], "credentials alone never made it green");
    assert.deepEqual(resumes, ["exchange back"], "the exchange's return re-drives the persistent links (app-links interface_online)");
    assert.deepEqual(distroReturns, ["exchange back"],
        "and sends what is owed to the distro and never left the device while it was down (James, 2026-10-06)");

    // disconnect() replaced the interface: its events are no longer this connection's.
    self._iface = null;
    clock.fire(await clock.next("the poll"));
    (await node.pending("exchange")).fail();
    await eventually(() => iface.isDown, "down"); // it goes down and says so in one step; the page's listeners decide within that
    assert.deepEqual(statuses, ["online", "offline", "online"], "a stopped interface does not move the dot");
    assert.deepEqual(resumes, ["exchange back"], "nor re-drive anything");
    assert.deepEqual(distroReturns, ["exchange back"], "nor send anything for the distro");

    assert.match(methodBody("async connect()"), /this\._followExchange\(iface\);\s*endpoint\.attach\(iface\);/, "hooked before the endpoint attaches it");
    assert.match(methodBody("_onPacketsLost({ hashes = [], reason, unsent = [] })"), /console\.warn/, "a loss is said");
});

// ── A Distro Sync over the real exchange (app.js) ──────────────────────────
//
// James, 2026-10-06: on staging a short network drop left an Android phone's
// link up, the owed upload attempted during the drop never left the device,
// and no coming-up followed, so it waited 35 s for an unrelated link close.
// The web has the same chain: the exchange refuses a packet sent while it is
// down, or reports one queued behind a failed batch unsent, and a Distro
// Sync whose request never left is no failure (_uploadForDistro: its upload
// "never left", sent again at the exchange's return, _sendDistroNeverLeft);
// one whose request left and was lost waits for rfed.link's next coming-up.
// What is owed and when it goes again is distro_sent_sync's; here, each
// upload's outcome over the real exchange.

/**
 * A real rfed.link: this device's endpoint sends through the real
 * PostInterface over the scripted node, and the node's RFed end (an
 * endpoint of its own, `/distro/sync` answered `[true]` unless `answers`
 * is false) takes what each exchange carries (`deliver(request)`); what it
 * sends back reaches this device at once, as the node's answers would.
 */
async function rfedRig(t, { answers = true } = {}) {
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge", "register"] });
    const iface = await signingInterface();
    t.after(() => { iface.disconnect(); });
    const page = new Endpoint({ clock: new VirtualClock(1_790_000_000), log: () => {} });
    page.attach(iface);
    const rfed = new Endpoint({ clock: new VirtualClock(1_790_000_000), log: () => {} });
    let rfedSink = null;
    rfed.attach({ connect: (sink) => { rfedSink = sink; }, send: (raw) => { const copy = raw.slice(); queueMicrotask(() => iface.sink?.receive(copy)); } });
    const node2 = await Identity.create();
    const dest = await rfed.addDestination(node2, "rfed.link", { acceptLinks: true, resources: "all" });
    const syncs = [];
    await dest.handle("/distro/sync", (request) => { syncs.push(request.data); return answers ? [true] : undefined; });
    await page.remember({ publicKey: node2.publicKey, name: "rfed.link" });
    /** The node takes the packets an exchange carries, and answers it. */
    const deliver = async (request) => {
        for (const b64 of request.body.packets ?? []) rfedSink.receive(Uint8Array.from(Buffer.from(b64, "base64")));
        await node.serve(request);
    };
    const pendingExchange = () => node.requests.find((r) => !r.settled && r.path === "/v1/interfaces/exchange");
    /** Exchanges answered, and polls fired, until `until()` holds. A failure bound only, in real time (WAIT_BOUND_MS). */
    const pump = async (until, what) => {
        for (const started = Date.now(); Date.now() - started < WAIT_BOUND_MS;) {
            await page.idle(); await rfed.idle();
            await new Promise((resolve) => setTimeout(resolve, 0));
            if (until()) return;
            const pending = pendingExchange();
            if (pending) await deliver(pending);
            else if (clock.live().length) clock.fire(clock.live()[0]);
        }
        throw new Error(`never: ${what}`);
    };
    iface.start();
    await pump(() => iface.isUp, "the exchange up");
    // rfed.link comes up: its request carried, the node's proof straight
    // back, its RTT carried, and the node's end up too.
    const link = page.openLink(dest.hash);
    await pump(() => link.state === "active" && rfed.links().some((l) => l.state === "active"), "rfed.link up at both ends");
    await pump(() => !pendingExchange() && iface._queue.length === 0 && clock.live().length === 1, "the exchange idle");
    const self = {
        _rfedCarrier: () => link, _heardOn() {}, _onDistroSyncRefused() {}, _lossWatch: new Map(),
        _distroUploads: new DistroUploads({ setTimer: () => ({}), clearTimer() {}, log: quietConsole }),
    };
    install(self, { Rfed, msgpack, toHex, console: quietConsole }, [
        "_uploadForDistro(link, syncData, entry)", "_requestKeptWhenLost(link, path, data, options, heardLost)",
        "_onPacketsLost({ hashes = [], reason, unsent = [] })",
    ]);
    // As _followExchange hears them: the exchange's loss reports reach the app.
    iface.on("lost", (lost) => self._onPacketsLost(lost));
    return { clock, node, iface, page, rfed, link, self, syncs, deliver, deliverRaw: (raw) => rfedSink.receive(raw) };
}

/** Until `upload` is settled: "proved", "lost" or "never-left". A failure bound only. */
const outcomeOf = async (upload) => { await upload.outcome.catch(() => {}); return upload.settled; };

/** A Distro Sync's data: `bytes` of the sealed message and stamp (a stand-in: distro_sync.test.mjs has the real one). */
const syncData = (bytes) => Buffer.concat([Rfed.SYNC_MARK, Buffer.alloc(bytes, 0x5a)]);

test("the staging case: a Distro Sync sent while the exchange is down never left: no failure, its upload \"never left\"", async (t) => {
    captureLog(t);
    const r = await rfedRig(t);
    r.clock.fire(r.clock.armed());
    (await r.node.pending("exchange")).fail();       // the network drops; rfed.link stays up
    await eventually(() => r.iface.isDown, "down");
    const upload = r.self._uploadForDistro(r.link, syncData(100), { label: "the sent copy" });
    assert.equal(await outcomeOf(upload), "never-left", "the interface refused its packet: nothing was sent");
    assert.deepEqual(r.syncs, [], "nothing reached the node");
});

test("a Distro Sync queued behind a failed batch went into no request: its upload \"never left\"", async (t) => {
    captureLog(t);
    const r = await rfedRig(t);
    r.clock.fire(r.clock.armed());
    const poll = await r.node.pending("exchange");
    const upload = r.self._uploadForDistro(r.link, syncData(100), { label: "the sent copy" });
    await eventually(() => r.iface._queue.length > 0, "its packet is queued behind the poll");
    poll.fail();
    assert.equal(await outcomeOf(upload), "never-left");
    assert.deepEqual(r.syncs, []);
});

test("a Distro Sync that left in a batch the exchange then failed is a loss, which waits for rfed.link's next coming-up", async (t) => {
    captureLog(t);
    const r = await rfedRig(t);
    const upload = r.self._uploadForDistro(r.link, syncData(100), { label: "the sent copy" });
    const carrying = await r.node.pending("exchange");   // at once: there is work
    assert.ok(carrying.body.packets.length >= 1, "it left");
    carrying.fail();
    assert.equal(await outcomeOf(upload), "lost");
});

test("a Distro Sync whose packet the node took after all is proved by its late [true]", async (t) => {
    // The node took the batch before the exchange failed (its answer was
    // lost on the way back): the request's late answer is the truth. Until
    // the switch the request waited on after the loss report (keepWhenLost).
    captureLog(t);
    const r = await rfedRig(t);
    const upload = r.self._uploadForDistro(r.link, syncData(100), { label: "the sent copy" });
    const carrying = await r.node.pending("exchange");   // at once: there is work
    // The node takes what was carried, but its answer to the exchange never arrives.
    const taken = carrying.body.packets.map((b64) => Uint8Array.from(Buffer.from(b64, "base64")));
    carrying.fail();
    await eventually(() => upload.settled !== null, "reported lost");
    for (const raw of taken) r.deliverRaw(raw);
    await r.rfed.idle(); await r.page.idle();
    await eventually(() => upload.settled === "proved" || upload.lateProof, "the node's late [true] proves it");
    assert.ok(upload.settled === "proved" || upload.lateProof, `proved by the node's late [true] (it is "${upload.settled}")`);
});

test("a Distro Sync that goes as a request Resource while the exchange is down never left: its upload \"never left\" (James, 2026-10-10)", async (t) => {
    captureLog(t);
    const r = await rfedRig(t);
    r.clock.fire(r.clock.armed());
    (await r.node.pending("exchange")).fail();
    await eventually(() => r.iface.isDown, "down");
    const upload = r.self._uploadForDistro(r.link, syncData(2000), { label: "a long sent copy" });   // over the link MDU: a request Resource
    assert.equal(await outcomeOf(upload), "never-left", "its first advertisement never left the device");
    assert.equal(r.link.state, "active", "rfed.link kept");
});
