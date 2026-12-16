// What follows a hello the node accepted (RFed.md §3.2), in James's order
// (2026-11-05: "distro and propagation should be first"; iOS and Android
// RfedHello): the Distro, its registration and its announce, then its
// queue; on a new link, what the distro is owed; the relays; LXMF; then the
// channels, whose differences are reckoned after the Distro's queue
// (DESIGN_PRINCIPLES §5), and what waits under them. Only the differences
// are sent, what waits is pulled when the device wants it, one run goes at
// a time, and a run whose link goes stops. A pull that a switch cancels is
// said as cancelled (the truth rule).
//
// Found on Android in private staging, 2026-10-10: on a push wake the start
// re-subscribed the persisted channels while the distro pull was still to
// apply a sibling's leave, so RFed saw a subscribe and, 0.3 s later, an
// unsubscribe; a post fanned out between them reached a device whose distro
// had left the channel. This page did the same: it subscribed its stored
// channels on the node's announce, beside the distro pull. Then the stored
// channels waited for the pull (_distroFirst). In version 3 nothing is
// subscribed at a start but what the hello's answer says the node has lost,
// reckoned once the Distro's queue has been applied (_runAfterHello).
//
// Web A, the same day: "[distro] PULL failed: Error: /distro/pull: the link
// closed before a response" when reconnect() for the saved settings had
// itself closed the pull's link. That is a cancellation, said as one; a real
// failure still says failed.
//
// The shipped _takeHello, _runAfterHello, _rfedOwn, _distroAtHello,
// _distroAnnounceDue, _registerDistro, _publishDistroAnnounce,
// _pullDistroMessages, the channel requests, _leaveChannelHere, pullChannel,
// _pullListedChannel, _forgetAtNode, disconnect() and reconnect() run here
// over a scripted node (test_app_source.mjs): every request goes through
// _rfedRequest, and every answer comes as the link decodes it (lib/reticulum's
// msgpack). LXMF's /get is lib/lxmf's, which opens its own link to the
// propagation node (lxmf-tests/client.test.js "/get").

import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";

import { Identity, LinkState, ReticulumError, announceStampMaterial, isWorth, readStampExtension } from "./lib/reticulum/index.js";
import { readAnnounce } from "./lib/reticulum/announce.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { distroAppData } from "./lib/lxmf/index.js";
import { channelHash } from "./lib/rfed_channel.js";
import * as Rfed from "./lib/rfed.js";
import { ALICE, BOB, DISTRO_APP_DATA_METHODS, app, constValue, install, keptStampOf, methodBody, memoryStorage, stampEnv, withoutBackup, until, events, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const RFED_LINK_FAILED = constValue("RFED_LINK_FAILED");
const RFED_HELLO_PULL_PAGES = constValue("RFED_HELLO_PULL_PAGES");
const RFED_DISTRO_ANNOUNCE_AGAIN_MS = constValue("RFED_DISTRO_ANNOUNCE_AGAIN_MS");
const NODE = "ab".repeat(16);
const HOUR = 3600 * 1000;

const hex = (b) => Buffer.from(b).toString("hex");
/** The channels this file names, by their channel hash (lib/rfed_channel.js, asynchronous). */
const HASHES = new Map(await Promise.all(["a", "b", "c", "x", "y"].map(async (name) => [name, hex(await channelHash(name))])));
const hashOf = (name) => {
    assert.ok(HASHES.has(name), `the channel hash of #${name} is not worked out`);
    return HASHES.get(name);
};
/** A value as the link hands it over: packed by the node, decoded by lib/reticulum's msgpack. */
const asSent = (value) => msgpack.decode(msgpack.encode(value));
const NAMES = new Map([...HASHES].map(([name, hash]) => [hash, name]));
const nameOf = (bytes) => NAMES.get(hex(bytes)) ?? hex(bytes).slice(0, 8);
/** A channel by its name, or an address given as 32 hex. */
const addressOf = (key) => Buffer.from(key.length === 32 ? key : hashOf(key), "hex");
/** Another Distro's address, one this device does not hold. */
const OTHER_DISTRO = Rfed.distroAddress((await Identity.create()).hash);
const AT_NODE = `channels at ${NODE.slice(0, 4)}`;

/**
 * The hello's answer as the node sends it (RFed.md §3.2) and the link hands
 * it over, read (lib/rfed.js readHello): `channels` by name with their wake
 * flag, `distros` by address, `waiting` by channel name or address.
 */
function hello({ channels = [], distros = [], relays = [], waiting = [], lxmf = 0, vip = null } = {}) {
    const read = Rfed.readHello(asSent([true,
        channels.map(([name, wake]) => [addressOf(name), wake]),
        distros.map(([d, holds]) => [addressOf(d), holds]),
        relays.map(([w, b]) => [addressOf(w), b === null ? null : addressOf(b)]),
        waiting.map(([key, n]) => [addressOf(key), n]),
        lxmf, vip]));
    assert.equal(read.ok, true, "the hello's answer is the standard's form");
    return read;
}

/** A gate a request waits on until the test opens it. */
function gate() {
    let open;
    const opened = new Promise((resolve) => { open = resolve; });
    return { wait: () => opened, open };
}

/**
 * A page connected to its node, its rfed.link up with the node's hello
 * accepted. It holds the stored `channels` (by name) and, with `distro`, a
 * Distro (Alice), whose announce it handed in at this node an hour ago
 * saying what it says now (`announced`; null: none handed in there). With
 * `stamped` false, the Distro's network stamp is not made, that announce was
 * an earlier version's, which carried none, and a search _stampDistro()
 * starts ends when the test calls `stampFound()`. `p.pages.distro`
 * answers /distro/pull in turn and `p.pages.channels[name]` /channel/pull
 * (an Error is thrown by the request, as _rfedRequest rejects; once they
 * run out, an empty page); `answers[path]` any other request (default
 * `[true]`). `onRequest(path, value, self)` runs before each answer (a
 * gate, a stop). A Distro message "leave:<name>" or "join:<name>" is a
 * sibling's Distro Sync of a channel leave or join, applied as
 * _applyDistroChannelSync applies it (§17.12 rule 6).
 *
 * `wire` is what the page did, in order: each request (a channel by name),
 * and the steps that are not RFed requests: "channels at …" (moved to this
 * node), "outbox: …" (what the distro is owed), "lxmf: …" (LXMF's own /get).
 * `asked` reports each request as it is made; `distroPulls` each call of
 * _pullDistroMessages (`count` of them), one that joins the pull already
 * out among them: what a test waits on (until()).
 */
async function page({
    distro = true, stamped = true, channels = ["a", "b"], announced = { ageMs: HOUR }, announceName = null,
    answers = {}, onRequest = null,
} = {}) {
    const wire = [];
    const requests = [];
    const asked = events();
    const handled = [];
    const posts = [];
    const closes = [];
    const logged = { log: [], warn: [], error: [] };
    const say = (level) => (...args) => logged[level].push(args.map((a) => (a instanceof Error ? `Error: ${a.message}` : String(a))).join(" "));
    const console = { log: say("log"), warn: say("warn"), error: say("error") };
    const storage = memoryStorage();
    const me = await Identity.create();
    const distroIdentity = distro ? await Identity.fromPrivateKey(fromHex(ALICE.privateKey)) : null;
    const D = distro ? Rfed.distroAddress(distroIdentity.hash) : null;
    storage.sSet("announce_stamp", keptStampOf(BOB));
    if (distro && stamped) storage.sSet("distro_announce_stamp", keptStampOf(ALICE));
    const searches = [];
    const searchAnnounceStamp = (material, { signal }) => new Promise((resolve, reject) => {
        searches.push({ material: toHex(material), found: () => resolve({ stamp: fromHex(ALICE.stamp), tries: 1 }) });
        signal.addEventListener("abort", () => reject(new ReticulumError("cancelled", "the stamp search was cancelled")));
    });
    const DistroManager = distro
        ? { has: true, identity: distroIdentity, hash: distroIdentity.hashHex, lxmfDeliveryHash: D }
        : { has: false, identity: null, hash: null, lxmfDeliveryHash: null };
    const entry = (name) => ({ channelName: name, channelHash: hashOf(name), rfedNodeHash: NODE, isSubscribed: true });
    const store = channels.map(entry);
    const ChannelStore = {
        getAll: () => store.slice(),
        get: (name) => store.find((c) => c.channelName === name) ?? null,
        getByHash: (hash) => store.find((c) => c.channelHash === hash) ?? null,
        moveToNode: (node) => { wire.push(`channels at ${node.slice(0, 4)}`); return 0; },
        join: (name) => { const ch = entry(name); store.push(ch); return ch; },
        leave: (name) => { const i = store.findIndex((c) => c.channelName === name); if (i >= 0) store.splice(i, 1); },
    };
    const OwnNames = { announce: announceName };
    const pages = { distro: [], channels: {} };
    const label = (path, value) => {
        if (path === "/channel/subscribe") return `${path} #${nameOf(value[0])}${value[1] === false ? "" : ` wake=${value[1]}`}`;
        if (path === "/channel/unsubscribe" || path === "/channel/pull") return `${path} #${nameOf(value)}`;
        if (path === "/distro/unregister") return `${path} ${hex(value).slice(0, 8)}`;
        return path;
    };
    const answer = (path, value) => {
        if (path === "/distro/pull") return pages.distro.length ? pages.distro.shift() : [true, [], false];
        if (path === "/channel/pull") {
            const queue = pages.channels[nameOf(value)] ?? [];
            return queue.length ? queue.shift() : [true, [], false];
        }
        const given = answers[path];
        return typeof given === "function" ? given(value) : (given ?? [true]);
    };
    const link = { name: "rfed.link 1", state: LinkState.ACTIVE, close() { this.state = LinkState.CLOSED; closes.push(this.name); } };
    const self = {
        ...withoutBackup(),
        // The connection: its endpoint (lib/reticulum), which holds no links of lib/lxmf's here.
        _endpoint: { name: "connection 1", links: () => [], stop() {} },
        _lxmf: { delivery: { hash: fromHex(BOB.hash), stampMaterial: fromHex(BOB.material) } },
        _stampSearch: null, _distroAnnounceWaits: null,
        _stopReasons: new WeakMap(),
        _cfg: { rfedNodeHash: NODE, propagationNodeHash: "cd".repeat(16), propagationNodePubKey: "ef".repeat(64) },
        _rfedLinks: new Map([["link", link]]),
        _rfedLinkState: new Map([["link", "established"]]),
        _rfedReopenArmed: new Set(["link"]),
        _rfedLinkGeneration: 1,
        _rfedSubscriptionPromises: new Map(),
        _rfedUnsubscribes: new Map(),
        _rfedOpenedChannelHashes: new Set(),
        _rfedPullState: new Map(),
        _onMsg: [],
        _distroPullInFlight: null,
        _registerDistroInFlight: null,
        _rfedHello: null, _rfedHelloRun: null, _rfedHelloParked: null, _rfedForgetting: null,
        // The backup the home node names (rfed_backup_app.test.mjs): not this file's.
        _askHomeForBackup: async () => {},
        _exchangeIsDown: () => false,
        _rfedDeferUntilAnnounce: (key, what) => wire.push(`parked for the announce: ${what}`),
        _redriveRfedLink() {},
        _rfedServiceReady: new Set(["link"]),
        _rfedRequest: async (path, packed) => {
            const value = Rfed.decode(packed);
            requests.push({ path, value });
            wire.push(label(path, value));
            asked.notify();
            if (onRequest) await onRequest(path, value, self);
            const given = answer(path, value);
            if (given instanceof Error) throw given;
            return asSent(given);
        },
        _sendDistroOutbox: async (l, trigger) => { assert.equal(l, link); wire.push(`outbox: ${trigger}`); },
        _fetchPropagatedMessages: async () => { wire.push("lxmf: /get"); },
        _handleChannelPacket: (data) => {
            const bytes = Buffer.from(data);
            posts.push(`#${nameOf(bytes.subarray(0, 16))} ${bytes.subarray(16)}`);
            return true;
        },
        _handleDistroBlob: (hash, blob) => {
            const bytes = Buffer.from(blob);
            assert.equal(hex(hash), hex(bytes.subarray(0, 16)), "handed on under the address it starts with");
            const text = bytes.subarray(16).toString();
            handled.push(text);
            const [kind, name] = text.split(":");
            if (kind === "leave" && ChannelStore.get(name)) self._leaveChannelHere(ChannelStore.get(name), true);
            if (kind === "join" && !ChannelStore.get(name)) {
                const ch = ChannelStore.join(name);
                if (self._rfedCarrier()) self._ensureChannelSubscribed(ch).catch(() => {});
            }
            return true;
        },
    };
    const env = {
        ...stampEnv(), searchAnnounceStamp,
        Rfed, LinkState, Buffer, Date, ChannelStore, DistroManager, OwnNames,
        IdMgr: { has: true, id: me }, ActiveTab: { held: true },
        sGet: storage.sGet, sSet: storage.sSet, channelHash,
        RFED_LINK_FAILED, RFED_HELLO_PULL_PAGES, RFED_DISTRO_ANNOUNCE_AGAIN_MS,
        ChannelMsgStore: { remove() {} }, ChannelSenderNamesStore: { forget() {} }, ChannelPostNamesStore: { forget() {} },
        console,
    };
    install(self, env, [
        "_takeHello(link, hello, comingUp)",
        "async _runAfterHello(link, hello, comingUp)",
        "_rfedOwn()",
        "async _distroAtHello(hello, after)",
        ...DISTRO_APP_DATA_METHODS,
        "async _searchStamp(key, dest, whose)",
        "async _stampDistro()",
        "_distroAnnounceDue(distro)",
        "async _registerDistro()",
        'async _publishDistroAnnounce(why = "")',
        "async _unregisterDistroAt(distro, why)",
        "async _pullDistroMessages()",
        "async _rfedAsk(path, packedValue)",
        "_rfedRefusalClosesLink(read, what)",
        "_closeRefusedRfedLink(key, what)",
        "_ensureChannelSubscribed(channel)",
        "async _subscribeChannel(channelName, rfedNodeHash)",
        "async _unsubscribeChannel(channelName, rfedNodeHash)",
        "_leaveChannelHere(ch, synced = false)",
        "async pullChannel(channelName)",
        "async _pullListedChannel(ch)",
        "async _forgetAtNode(why, pull = true)",
        "async _pullListedHere(hello)",
        "_rfedCarrier()",
        "_rfedLinkAvailable()",
    ]);
    if (distro && announced) {
        storage.sSet("rfedDistroAnnounced", {
            node: NODE, distro: D, at: Date.now() - announced.ageMs,
            appData: announced.appData ?? hex(self._distroAppData() ?? distroAppData(announceName)), ...(announced.over ?? {}),
        });
    }
    const distroPulls = { ...events(), count: 0 };
    const pullDistro = self._pullDistroMessages;
    self._pullDistroMessages = () => { const pulling = pullDistro(); distroPulls.count++; distroPulls.notify(); return pulling; };
    /** The hello `answer` accepted on the link (`comingUp`: of a new link): the run, to await. */
    const accept = (answer, comingUp = true) => {
        self._takeHello(link, answer, comingUp);
        return self._rfedHelloRun ?? Promise.resolve();
    };
    /** A message for the Distro this page holds, as /distro/pull hands it over. */
    const message = (text) => Buffer.concat([Buffer.from(D, "hex"), Buffer.from(text)]);
    /** The run's own failure, which _takeHello says: none expected. */
    const runFailures = () => logged.error.filter((l) => l.startsWith("[retichat] The run after RFed's hello failed"));
    return {
        self, link, wire, requests, asked, distroPulls, handled, posts, closes, logged, storage, store, pages, me, distroIdentity, D, OwnNames,
        ChannelStore, console, accept, message, runFailures, searches, stampFound: () => searches.at(-1).found(),
    };
}

/** What disconnect() touches beside what page() gives, and the real
 *  disconnect() and reconnect() on `p` (connect() a stub). */
function stoppable(p) {
    Object.assign(p.self, {
        _stopWhy: null, _annTimer: null, _unhookPageLifecycle() {},
        _rfedNode: null, _rfedLxmfTerms: null, _rfedHelloAgainInFlight: null, _pendingTickets: new Map(),
        _distroUploads: { cut() {} }, _pendingTimeouts: new Map(),
        _rfedLinkPromises: new Map(), _rfedServiceWaiters: new Map(), _pathAskedAt: new Map(),
        _rfedServicePathsRequested: true, _propagationPathRequested: true, _rfedSendChain: Promise.resolve(),
        _groupPeerReady: new Set(), _groupPeerWaiters: new Map(), _groupPathsRequested: new Set(), _groupFallbacks: new Map(),
        _propagationInitialized: true, _initialized: true, _iface: null, _lxmf: null, _connType: "exchange",
        _exchangeRefusalWatch: null, exchangeBlocked: null, exchangeStopped: null, _exchangeCheck: null,
        _setStatus() {}, connect: async () => {},
    });
    install(p.self, { clearInterval() {}, clearTimeout() {}, console: p.console }, ["disconnect()", 'async reconnect(why = "reconnect()")']);
}

// ── The order ───────────────────────────────────────────────────────────────

test("the run's order on the wire: the Distro's announce, its queue, what it is owed, the relays, LXMF, then the channels", async () => {
    const wake = "77".repeat(16);
    const p = await page({ channels: ["a", "c"] });
    p.pages.distro.push([true, [p.message("one"), p.message("two")], false]);
    p.pages.channels.a = [[true, [Buffer.from("post")], false]];
    await p.accept(hello({
        channels: [["a", false], ["x", false]],
        distros: [[p.D, false]],                  // registered here, its announce not held
        relays: [[wake, null]],                   // a relay listed for this device: a browser has none
        waiting: [[p.D, 2], ["a", 1]],
        lxmf: 3,
    }));
    assert.deepEqual(p.wire, [
        AT_NODE,
        "/distro/announce",
        "/distro/pull",
        "outbox: hello",
        "/notify/unregister",
        "lxmf: /get",
        "/channel/unsubscribe #x",
        "/channel/subscribe #c",
        "/channel/pull #a",
    ]);
    assert.deepEqual(p.handled, ["one", "two"], "the Distro's messages handled before any channel request");
    assert.deepEqual(p.posts, ["#a post"], "a post handled in its channel's wire form, channel | post");
    assert.ok(p.logged.log.includes("[retichat] RFed hello: subscribe 1, unsubscribe 1, Distro register 0/unregister 0/announce 1, "
        + "relays +0/-1, pull 1 channel(s), the Distros, LXMF"));
    assert.ok(p.logged.log.includes(`[distro] 📡 RFed is now announcing the distro address (${hex(p.distroIdentity.hash).slice(0, 12)}...) — the node holds none`));
    assert.ok(p.logged.log.includes("[retichat] RFed hello: 2 Distro message(s) pulled"));
    assert.ok(p.logged.log.some((l) => l.startsWith(`[retichat] RFed hello: a relay listed for this device (${wake.slice(0, 8)}), which a browser does not have: removed`)));
    assert.deepEqual(p.runFailures(), []);
    assert.equal(p.self._rfedHelloRun, null, "the run is over");
});

test("each request after the hello is the standard's form (RFed.md §3.3)", async () => {
    const wake = "77".repeat(16), bridge = "88".repeat(16);
    const p = await page({ channels: ["a", "c"] });
    await p.accept(hello({
        channels: [["x", false]], distros: [[OTHER_DISTRO, true]], relays: [[wake, bridge]], waiting: [["c", 1]],
    }));
    const of = (path) => p.requests.filter((r) => r.path === path).map((r) => r.value);
    const [register] = of("/distro/register");
    assert.equal(register.length, 2);
    assert.equal(hex(register[0]), hex(p.distroIdentity.publicKey), "the Distro's public key");
    assert.ok(await p.distroIdentity.verify(p.me.publicKey, register[1]), "signed by the Distro over this device's own key (§5.1)");
    const [[announce, ratchet]] = of("/distro/announce");
    assert.ok(announce instanceof Uint8Array && ratchet === false, "[bin, false]: no ratchet");
    assert.equal(hex(announce.subarray(0, 64)), hex(p.distroIdentity.publicKey), "an announce of the Distro, by its own key");
    assert.deepEqual(of("/distro/unregister").map(hex), [OTHER_DISTRO], "the Distro Address, a bin of 16");
    assert.deepEqual(of("/notify/unregister").map(([w, b]) => [hex(w), hex(b)]), [[wake, bridge]]);
    assert.deepEqual(of("/channel/unsubscribe").map(hex), [hashOf("x")]);
    assert.deepEqual(of("/channel/subscribe").map(([c, w]) => [hex(c), w]), [[hashOf("a"), false], [hashOf("c"), false]],
        "wake false: a browser is never woken");
    assert.deepEqual(of("/channel/pull").map(hex), [hashOf("c")]);
    assert.deepEqual(p.runFailures(), []);
});

// ── The Distro and its announce (§5.1, §5.2) ────────────────────────────────

test("a Distro the node lists none of is registered, then its announce handed in; a registration not accepted hands in none", async () => {
    const p = await page();
    await p.accept(hello({ channels: [["a", false], ["b", false]] }), false);
    assert.deepEqual(p.wire, [AT_NODE, "/distro/register", "/distro/announce"]);
    assert.ok(p.logged.log.some((l) => l.endsWith("— registered: the node holds none")), "§5.2's first rule");
    const kept = p.storage.sGet("rfedDistroAnnounced");
    assert.equal(kept.node, NODE);
    assert.equal(kept.distro, p.D);
    assert.equal(kept.appData, p.self._distroAppData().toString("hex"), "what it said");
    assert.ok(Date.now() - kept.at < 5_000, "and when");

    const q = await page({ answers: { "/distro/register": [false, "bad_signature"] } });
    await q.accept(hello({ channels: [["a", false], ["b", false]] }), false);
    assert.deepEqual(q.wire, [AT_NODE, "/distro/register"], "the node refuses an announce for a Distro it holds no registration under");
    assert.ok(q.logged.warn.includes("[distro] RFed did not register this device under the distro (refused: bad_signature) — the next hello that lists none registers it"));
    assert.deepEqual(q.runFailures(), []);
});

test("the Distro's announce at a hello, by §5.2's rules: when the node holds none, when what it says changed, a day or more after the last one handed in at this node; none at any other hello", async () => {
    const listed = (p, holds) => hello({ channels: [["a", false], ["b", false]], distros: [[p.D, holds]] });
    const announces = (p) => p.wire.filter((w) => w === "/distro/announce").length;
    const why = (p) => p.logged.log.find((l) => l.startsWith("[distro] 📡 RFed is now announcing"))?.split(" — ")[1] ?? null;

    const none = await page();
    await none.accept(listed(none, false), false);
    assert.equal(announces(none), 1);
    assert.equal(why(none), "the node holds none");

    const changed = await page({ announceName: "Alice" });
    changed.OwnNames.announce = null;               // handed in before the name was set
    const unnamed = changed.self._distroAppData().toString("hex");
    changed.OwnNames.announce = "Alice";
    changed.storage.sSet("rfedDistroAnnounced", { ...changed.storage.sGet("rfedDistroAnnounced"), appData: unnamed });
    await changed.accept(listed(changed, true), false);
    assert.equal(announces(changed), 1);
    assert.equal(why(changed), "what it says has changed");

    const dayOld = await page({ announced: { ageMs: RFED_DISTRO_ANNOUNCE_AGAIN_MS } });
    await dayOld.accept(listed(dayOld, true), false);
    assert.equal(announces(dayOld), 1);
    assert.equal(why(dayOld), "a day or more since this device last handed one in");

    const elsewhere = await page({ announced: { ageMs: HOUR, over: { node: "cd".repeat(16) } } });
    await elsewhere.accept(listed(elsewhere, true), false);
    assert.equal(announces(elsewhere), 1, "one handed in at another node says nothing of this one");
    assert.equal(why(elsewhere), "this device has handed none in at this node");

    const never = await page({ announced: null });
    await never.accept(listed(never, true), false);
    assert.equal(why(never), "this device has handed none in at this node");

    for (const ageMs of [HOUR, RFED_DISTRO_ANNOUNCE_AGAIN_MS - 60_000]) {
        const fresh = await page({ announced: { ageMs } });
        await fresh.accept(listed(fresh, true), false);
        assert.equal(announces(fresh), 0, `handed in ${Math.round(ageMs / HOUR)} h ago, saying what it says now: none`);
        assert.ok(fresh.logged.log.includes("[distro] The node holds this device's registration under the distro and its announce: none handed in at this hello (§5.2)"));
        assert.deepEqual(fresh.wire, [AT_NODE]);
    }

    // Accepted, its time and what it says are kept: the next hello hands in none.
    const twice = await page({ announced: null });
    await twice.accept(listed(twice, true), false);
    await twice.accept(listed(twice, true), false);
    assert.equal(announces(twice), 1, "the second hello: none");

    // Not accepted, nothing is kept: the next hello hands one in again.
    const refused = await page({ announced: null, answers: { "/distro/announce": [false, "not_registered"] } });
    await refused.accept(listed(refused, true), false);
    assert.ok(refused.logged.warn.includes("[distro] RFed did not take the distro's announce (refused: not_registered)"));
    assert.equal(refused.storage.sGet("rfedDistroAnnounced"), null);
    await refused.accept(listed(refused, true), false);
    assert.equal(announces(refused), 2);
});

/** The announces of the Distro handed in, read as the network reads one
 *  (lib/reticulum): each with the network stamp at its end. */
async function handedIn(p) {
    const announces = p.requests.filter((r) => r.path === "/distro/announce").map((r) => Uint8Array.from(r.value[0]));
    return Promise.all(announces.map(async (data) => {
        const announce = await readAnnounce({ destination: fromHex(p.D), data, contextFlag: false });
        assert.equal(announce.ok, true, announce.reason);
        return { data, announce, stamp: readStampExtension(data).stamp };
    }));
}

test("the Distro's announce carries its network stamp, which its signature covers; what is kept of it has the stamp in it", async () => {
    const p = await page({ announced: null });
    await p.accept(hello({ channels: [["a", false], ["b", false]], distros: [[p.D, true]] }), false);
    const [{ data, announce, stamp }] = await handedIn(p);
    assert.ok(isWorth(announceStampMaterial(fromHex(p.D), p.distroIdentity.publicKey, Rfed.lxmfDeliveryNameHash()), stamp, 25));
    assert.equal(announce.linkCost, 0);
    assert.equal(hex(announce.appData), hex(distroAppData(null)), "before it, what the Distro says");
    assert.equal((await readAnnounce({ destination: fromHex(p.D), data: data.subarray(0, -18), contextFlag: false })).reason, "bad signature");
    assert.equal(p.storage.sGet("rfedDistroAnnounced").appData, `${hex(distroAppData(null))}c100${ALICE.stamp}0000`);
});

test("an earlier version handed in an announce without a network stamp: the next hello hands in one that has it, and the hello after that none", async () => {
    const listed = (p) => hello({ channels: [["a", false], ["b", false]], distros: [[p.D, true]] });
    const p = await page({ announced: { ageMs: HOUR, appData: hex(distroAppData(null)) } });
    await p.accept(listed(p), false);
    assert.deepEqual(p.wire, [AT_NODE, "/distro/announce"]);
    assert.equal(toHex((await handedIn(p))[0].stamp), ALICE.stamp);
    await p.accept(listed(p), false);
    assert.equal(p.requests.length, 1);

    // Its stamp not made yet at that hello: handed in once it is.
    const q = await page({ stamped: false });
    assert.equal(q.storage.sGet("rfedDistroAnnounced").appData, hex(distroAppData(null)));
    q.self._stampDistro();
    await q.accept(listed(q), false);
    assert.deepEqual(q.requests, []);
    q.stampFound();
    await until(q.storage.watch, () => q.storage.sGet("rfedDistroAnnounced").appData.endsWith(`c100${ALICE.stamp}0000`), "the announce handed in, and kept");
    assert.equal(toHex((await handedIn(q))[0].stamp), ALICE.stamp);
    await q.accept(listed(q), false);
    assert.equal(q.requests.length, 1);
});

test("no step of the run after a hello waits for the Distro's network stamp: without it no announce is handed in, and it goes when the stamp is made, if the link is still up", async () => {
    const start = async () => {
        const p = await page({ stamped: false, announced: null, channels: ["a"] });
        p.self._stampDistro();                      // as _announce() does
        assert.deepEqual(p.searches.map((s) => s.material), [ALICE.material]);
        p.pages.distro.push([true, [p.message("one")], false]);
        await p.accept(hello({ waiting: [[p.D, 1]], lxmf: 1 }));
        assert.deepEqual(p.wire, [AT_NODE, "/distro/register", "/distro/pull", "outbox: hello", "lxmf: /get", "/channel/subscribe #a"], "the whole run, and no announce");
        assert.equal(p.self._rfedHelloRun, null);
        assert.equal(p.storage.sGet("rfedDistroAnnounced"), null);
        p.wire.length = 0;
        return p;
    };
    const turn = () => new Promise((resolve) => setImmediate(resolve));

    const p = await start();
    p.stampFound();
    await until(p.storage.watch, () => p.storage.sGet("rfedDistroAnnounced"), "the announce taken");
    assert.deepEqual(p.wire, ["/distro/announce"]);
    assert.equal(p.self._distroAnnounceWaits, null);
    assert.equal(toHex((await handedIn(p))[0].stamp), ALICE.stamp);
    assert.ok(p.logged.log.some((l) => l.endsWith("registered: the node holds none")));

    // The link went before: the next one's hello finds it due.
    const q = await start();
    q.link.state = LinkState.CLOSED;
    q.stampFound();
    await turn();
    assert.deepEqual(q.storage.sGet("distro_announce_stamp"), keptStampOf(ALICE));
    assert.deepEqual(q.wire, []);
    q.link.state = LinkState.ACTIVE;
    await q.accept(hello({ channels: [["a", false]], distros: [[q.D, false]] }), false);
    assert.deepEqual(q.wire, [AT_NODE, "/distro/announce"]);

    // Stopped before: the search ends with the connection.
    const r = await start();
    stoppable(r);
    r.self.disconnect();
    r.stampFound();
    await turn();
    assert.equal(r.storage.sGet("distro_announce_stamp"), null);
    assert.deepEqual(r.wire, []);
    assert.deepEqual([r.logged.warn, r.logged.error], [[], []]);
});

test("a registration under a Distro this device no longer holds is removed, and what waits under it is not pulled", async () => {
    const p = await page({ channels: ["a"] });
    await p.accept(hello({
        channels: [["a", false]], distros: [[p.D, true], [OTHER_DISTRO, true]],
        waiting: [[OTHER_DISTRO, 3], ["y", 5]],     // under a Distro, and a channel, this device does not want
    }), false);
    assert.deepEqual(p.wire, [AT_NODE, `/distro/unregister ${OTHER_DISTRO.slice(0, 8)}`],
        "no /distro/pull, no /channel/pull: it waits out its 7 days at the node (§3.5)");
    assert.ok(p.logged.log.some((l) => l.startsWith(`[distro] ✅ Unregistered device from RFed under ${OTHER_DISTRO.slice(0, 8)}`)));

    const none = await page({ distro: false, channels: ["a"] });
    await none.accept(hello({ channels: [["a", false]], waiting: [[OTHER_DISTRO, 3]] }), false);
    assert.deepEqual(none.wire, [AT_NODE], "a page that holds no Distro pulls no Distro's queue");
});

// ── Only the differences ────────────────────────────────────────────────────

test("only the differences are sent: a channel listed with wake false is not subscribed again, one the hello lacks is, one it lists that this device left is unsubscribed", async () => {
    const p = await page({ distro: false, channels: ["a", "b", "c"] });
    await p.accept(hello({ channels: [["a", false], ["b", true], ["x", false]] }));
    assert.deepEqual(p.wire, [
        AT_NODE,
        "outbox: hello",
        "/channel/unsubscribe #x",       // listed, left on this device
        "/channel/subscribe #b",         // listed with wake true: a browser's is false
        "/channel/subscribe #c",         // the node lost it
    ], "a: listed as this device has it, nothing sent");
    assert.deepEqual(p.runFailures(), []);

    // What the hello listed as this device has it, and what the run
    // subscribed, are subscribed for this link: not asked again.
    for (const name of ["a", "b", "c"]) await p.self._ensureChannelSubscribed(p.ChannelStore.get(name));
    assert.equal(p.wire.filter((w) => w.startsWith("/channel/subscribe")).length, 2, "nothing more on the wire");
});

test("a hello that lists everything as this device has it is followed by nothing but, on a new link, what the distro is owed", async () => {
    const p = await page();
    await p.accept(hello({ channels: [["a", false], ["b", false]], distros: [[p.D, true]] }));
    assert.deepEqual(p.wire, [AT_NODE, "outbox: hello"]);
    const again = await page();
    await again.accept(hello({ channels: [["a", false], ["b", false]], distros: [[again.D, true]] }), false);
    assert.deepEqual(again.wire, [AT_NODE], "the hello said again on the link that was up: nothing");
});

test("a subscription the node refuses is said, and the run goes on; the next subscription wanted asks it again", async () => {
    const p = await page({ distro: false, channels: ["a", "b"], answers: { "/channel/subscribe": (value) => (nameOf(value[0]) === "a" ? [false, "not_allowed"] : [true]) } });
    await p.accept(hello({}), false);
    assert.deepEqual(p.wire, [AT_NODE, "/channel/subscribe #a", "/channel/subscribe #b"]);
    assert.ok(p.logged.warn.includes("[retichat] 📡 RFed hello: #a not subscribed: RFed did not subscribe this device to #a (refused: not_allowed)"));
    await p.self._ensureChannelSubscribed(p.ChannelStore.get("a")).catch(() => {});
    assert.equal(p.wire.at(-1), "/channel/subscribe #a", "its memo went with the refusal");
});

// ── The Distro's queue before the channels ──────────────────────────────────

test("a sibling's leave the Distro's queue brings is applied before the channel step: the channel it left is not subscribed", async () => {
    // The node has lost this device's subscriptions (they expired); the
    // Distro's queue holds a sibling's leave of #b.
    const p = await page();
    p.pages.distro.push([true, [p.message("leave:b")], false]);
    await p.accept(hello({ distros: [[p.D, true]], waiting: [[p.D, 1]] }), false);
    assert.deepEqual(p.wire, [
        AT_NODE,
        "/distro/pull",
        "/channel/unsubscribe #b",       // the leave, applied (_leaveChannelHere)
        "/channel/subscribe #a",         // the channel step, reckoned after it
    ]);
    assert.deepEqual(p.store.map((c) => c.channelName), ["a"], "the leave took the channel off this device at once");
    assert.ok(p.logged.log.includes("[retichat] RFed hello: 1 Distro message(s) pulled"));
    assert.deepEqual(p.runFailures(), []);
});

test("the channel step waits for every page the Distro's pull follows: a leave on the second page is applied first", async () => {
    const p = await page();
    p.pages.distro.push([true, [p.message("other")], true], [true, [p.message("leave:b")], false]);
    await p.accept(hello({ distros: [[p.D, true]], waiting: [[p.D, 2]] }), false);
    assert.deepEqual(p.wire, [AT_NODE, "/distro/pull", "/distro/pull", "/channel/unsubscribe #b", "/channel/subscribe #a"]);
    assert.ok(p.logged.log.includes("[distro] 📬 More is queued — pulling the next page"));
    assert.ok(p.logged.log.includes("[retichat] RFed hello: 2 Distro message(s) pulled"));
});

test("a sibling's join the Distro's queue brings is subscribed before the run's channel step, which finds it subscribed", async () => {
    const p = await page({ channels: ["a"] });
    p.pages.distro.push([true, [p.message("join:c")], false]);
    await p.accept(hello({ channels: [["a", false]], distros: [[p.D, true]], waiting: [[p.D, 1]] }), false);
    assert.deepEqual(p.store.map((c) => c.channelName), ["a", "c"]);
    assert.equal(p.wire[2], "/channel/subscribe #c", "subscribed at once: rfed.link is up (_applyDistroChannelSync)");
    assert.ok(!p.wire.slice(3).some((w) => w.startsWith("/channel/subscribe #a")), "a: listed, not asked");
    assert.deepEqual(p.runFailures(), []);
});

test("a Distro pull already in flight is joined, not doubled: one /distro/pull, and the channel step after its leave", async () => {
    const held = gate();
    const p = await page({ onRequest: (path) => (path === "/distro/pull" ? held.wait() : null) });
    p.pages.distro.push([true, [p.message("leave:b")], false]);
    const earlier = p.self._pullDistroMessages();     // an adopt's pull, say
    const run = p.accept(hello({ distros: [[p.D, true]], waiting: [[p.D, 1]] }), false);
    await until(p.distroPulls.watch, () => p.distroPulls.count === 2, "the run asks for the Distros' queue, whose pull is out");
    assert.deepEqual(p.wire, ["/distro/pull", AT_NODE], "the run's pull is the one out: nothing more while it is");
    held.open();
    await Promise.all([earlier, run]);
    assert.deepEqual(p.wire, ["/distro/pull", AT_NODE, "/channel/unsubscribe #b", "/channel/subscribe #a"]);
    assert.deepEqual(p.runFailures(), []);
});

test("a Distro pull that fails, or is refused, or is not answered with a page, is said, and the channel step still goes", async () => {
    const failed = await page();
    failed.pages.distro.push(new Error("/distro/pull: no response within 14000 ms (rtt=80ms)"));
    await failed.accept(hello({ distros: [[failed.D, true]], waiting: [[failed.D, 1]] }), false);
    assert.deepEqual(failed.wire, [AT_NODE, "/distro/pull", "/channel/subscribe #a", "/channel/subscribe #b"]);
    assert.deepEqual(failed.logged.error, ["[distro] PULL failed: Error: /distro/pull: no response within 14000 ms (rtt=80ms)"]);
    assert.ok(failed.logged.log.includes("[retichat] RFed hello: 0 Distro message(s) pulled"));

    const refused = await page();
    refused.pages.distro.push([false, "invalid"]);
    await refused.accept(hello({ distros: [[refused.D, true]], waiting: [[refused.D, 1]] }), false);
    assert.deepEqual(refused.wire, [AT_NODE, "/distro/pull", "/channel/subscribe #a", "/channel/subscribe #b"]);
    assert.ok(refused.logged.warn.includes("[distro] 📬 PULL not answered with a page (refused: invalid) — nothing handled"));

    const unreadable = await page();
    unreadable.pages.distro.push(true);
    await unreadable.accept(hello({ distros: [[unreadable.D, true]], waiting: [[unreadable.D, 1]] }), false);
    assert.deepEqual(unreadable.wire, [AT_NODE, "/distro/pull", "/channel/subscribe #a", "/channel/subscribe #b"]);
    assert.ok(unreadable.logged.warn.includes("[distro] 📬 PULL not answered with a page (unreadable answer: not an array) — nothing handled"));
    for (const p of [failed, refused, unreadable]) assert.deepEqual(p.runFailures(), []);
});

// ── What waits is pulled ────────────────────────────────────────────────────

test("what waits under a listed channel is pulled page after page while the node says more, up to RFED_HELLO_PULL_PAGES", async () => {
    assert.equal(RFED_HELLO_PULL_PAGES, 8);
    const p = await page({ distro: false, channels: ["a", "b"] });
    p.pages.channels.a = Array.from({ length: RFED_HELLO_PULL_PAGES + 1 }, (_, i) => [true, [Buffer.from(`a${i}`)], true]);
    p.pages.channels.b = [[true, [Buffer.from("b0")], true], [true, [Buffer.from("b1"), Buffer.from("b2")], false]];
    await p.accept(hello({ channels: [["a", false], ["b", false]], waiting: [["a", 100], ["b", 3]] }), false);
    assert.deepEqual(p.wire, [AT_NODE, ...Array(RFED_HELLO_PULL_PAGES).fill("/channel/pull #a"), "/channel/pull #b", "/channel/pull #b"]);
    assert.deepEqual(p.posts.filter((x) => x.startsWith("#b")), ["#b b0", "#b b1", "#b b2"]);
    assert.ok(p.logged.log.includes(`[retichat] 📡 RFed hello: #a pulled ${RFED_HELLO_PULL_PAGES} pages, more is queued: "Load earlier messages" pulls it`));
    assert.deepEqual(p.self._rfedPullState.get(hashOf("a")).morePending, true, "the rest is the channel's \"Load earlier messages\"");
    assert.deepEqual(p.self._rfedPullState.get(hashOf("b")).morePending, false);
});

test("a channel pull that fails is said, and the run goes on to the next", async () => {
    const p = await page({ distro: false, channels: ["a", "b"] });
    p.pages.channels.a = [new Error("/channel/pull: no response within 14000 ms")];
    await p.accept(hello({ channels: [["a", false], ["b", false]], waiting: [["a", 1], ["b", 1]] }), false);
    assert.deepEqual(p.wire, [AT_NODE, "/channel/pull #a", "/channel/pull #b"]);
    assert.ok(p.logged.warn.includes("[retichat] 📡 RFed hello: #a not pulled: /channel/pull: no response within 14000 ms"));
    assert.deepEqual(p.runFailures(), []);
});

test("LXMF held for the Device Address is fetched with LXMF's own /get; none held, nothing", async () => {
    // lib/lxmf's fetch opens its own link to the propagation node when none
    // is up (lxmf-tests/client.test.js "/get").
    const up = await page({ distro: false, channels: [] });
    await up.accept(hello({ lxmf: 2 }), false);
    assert.deepEqual(up.wire, [AT_NODE, "lxmf: /get"]);

    const none = await page({ distro: false, channels: [] });
    await none.accept(hello({ lxmf: 0 }), false);
    assert.deepEqual(none.wire, [AT_NODE]);
});

// ── One run at a time ───────────────────────────────────────────────────────

test("one run at a time: a hello accepted while one runs waits for it, the newest only, and a new link's outbox goes with it", async () => {
    const held = gate();
    const p = await page({ distro: false, channels: ["a", "b", "c"], onRequest: (path, value) => (path === "/channel/pull" && nameOf(value) === "a" ? held.wait() : null) });
    const all = [["a", false], ["b", false], ["c", false]];
    const first = hello({ channels: all, waiting: [["a", 1]] });
    const second = hello({ channels: all, waiting: [["b", 1]] });
    const third = hello({ channels: all, waiting: [["c", 1]] });
    const run = p.accept(first, true);
    await until(p.asked.watch, () => p.wire.includes("/channel/pull #a"), "the first run's pull of #a, held at the node");
    assert.deepEqual(p.wire, [AT_NODE, "outbox: hello", "/channel/pull #a"]);
    // Each is parked within _takeHello, while the first runs: nothing of
    // theirs is left to run.
    p.accept(second, true);     // a new link's hello, say
    p.accept(third, false);     // then the hello said again on it
    assert.deepEqual(p.wire, [AT_NODE, "outbox: hello", "/channel/pull #a"], "nothing runs beside the first");
    assert.equal(p.self._rfedHello.answer, third, "the newest hello is recorded at once");
    held.open();
    await run;
    assert.deepEqual(p.wire, [
        AT_NODE, "outbox: hello", "/channel/pull #a",
        AT_NODE, "outbox: hello", "/channel/pull #c",      // the newest only; a new link's outbox kept
    ], "the second hello's run never went: the newest says what the node holds");
    assert.equal(p.self._rfedHelloRun, null);
    assert.equal(p.self._rfedHelloParked, null);
    assert.deepEqual(p.runFailures(), []);
});

// ── A run whose link goes stops ─────────────────────────────────────────────

test("a run whose link goes stops there: nothing more on it, nor on the next", async () => {
    const p = await page({
        onRequest: (path, value, self) => {
            if (path !== "/distro/pull") return;
            // rfed.link closes under the pull (its close listener drops it).
            p.link.state = LinkState.CLOSED;
            self._rfedLinks.delete("link");
        },
    });
    p.pages.distro.push([true, [p.message("one")], false]);
    await p.accept(hello({ distros: [[p.D, true]], waiting: [[p.D, 1], ["a", 1]] }));
    assert.deepEqual(p.wire, [AT_NODE, "/distro/pull"], "no outbox on a link that is gone, no channel step");
    assert.deepEqual(p.handled, ["one"], "the page that came is still handled");
    assert.deepEqual(p.runFailures(), []);
});

test("a refusal no_identity or no_hello in the run closes the link, and the run stops", async () => {
    const p = await page();
    p.pages.distro.push([false, "no_hello"]);
    await p.accept(hello({ distros: [[p.D, true]], waiting: [[p.D, 1]] }));
    assert.deepEqual(p.wire, [AT_NODE, "/distro/pull"]);
    assert.deepEqual(p.closes, ["rfed.link 1"], "the next link identifies and says hello (§3.1)");
    assert.equal(p.self._rfedReopenArmed.has("link"), false, "and nothing re-opens it on a clock");
    assert.deepEqual(p.runFailures(), []);
});

test("reconnect() for the saved settings closes the pull's link: cancelled, never failed, and the stopped connection asks nothing more", async () => {
    const p = await page({
        // reconnect() → disconnect() under the request, as _saveSettings runs it.
        onRequest: async (path, value, self) => { if (path === "/distro/pull") await self.reconnect("reconnect() for the saved settings"); },
    });
    stoppable(p);
    p.pages.distro.push(new Error("/distro/pull: the link closed before a response (rtt=80ms)"));
    await p.accept(hello({ distros: [[p.D, true]], waiting: [[p.D, 1], ["a", 1]], lxmf: 2 }));
    assert.deepEqual(p.wire, [AT_NODE, "/distro/pull"], "nothing on the stopped connection: the next one says its own hello");
    assert.deepEqual(p.closes, ["rfed.link 1"], "disconnect() closed the link");
    assert.deepEqual(p.logged.error, [], "no \"PULL failed\"");
    assert.ok(p.logged.log.includes(
        "[distro] 📬 PULL cancelled by reconnect() for the saved settings: /distro/pull: the link closed before a response (rtt=80ms)"));
    assert.equal(p.self._rfedHello, null, "the stopped connection's hello is forgotten");
});

test("a stop while a page that said more was handled ends the pull there, and says so", async () => {
    const p = await page({
        onRequest: (path, value, self) => {
            self._stopReasons.set(self._endpoint, "another tab taking over");
            self._endpoint = { name: "connection 2", links: () => [] };
        },
    });
    p.pages.distro.push([true, [p.message("other")], true], [true, [], false]);
    assert.equal((await p.self._pullDistroMessages()).length, 1);
    assert.deepEqual(p.wire, ["/distro/pull"], "the next page is not pulled on the stopped connection");
    assert.ok(p.logged.log.includes("[distro] 📬 More is queued, but another tab taking over stopped the connection: the next page is not pulled on it"));
});

test("the registration and the announce, closed under by a stop, say cancelled; one not accepted says what came back", async () => {
    const stop = async (path, value, self) => {
        self._stopReasons.set(self._endpoint, "reconnect() for the saved settings");
        self._endpoint = { name: "connection 2", links: () => [] };
    };
    const closed = new Error("/distro/register: the link closed before a response (rtt=80ms)");
    const r = await page({ onRequest: stop, answers: { "/distro/register": closed } });
    assert.equal(await r.self._registerDistro(), false);
    assert.deepEqual(r.wire, ["/distro/register"], "no announce after it");
    assert.ok(r.logged.log.includes(`[distro] Registration cancelled by reconnect() for the saved settings: no answer (${closed.message})`));
    assert.deepEqual(r.logged.error, []);
    assert.deepEqual(r.logged.warn, []);

    const a = await page({ onRequest: stop });
    const before = a.storage.sGet("rfedDistroAnnounced");
    assert.equal(await a.self._publishDistroAnnounce("the node holds none"), false);
    assert.ok(a.logged.log.includes("[distro] Announce publication cancelled by reconnect() for the saved settings: accepted"),
        "answered after the stop: the stopped connection's answer decides nothing");
    assert.deepEqual(a.storage.sGet("rfedDistroAnnounced"), before, "nothing kept for the next connection");

    const refused = await page({ answers: { "/distro/announce": [false, "bad_signature"] } });
    assert.equal(await refused.self._publishDistroAnnounce("a test"), false);
    assert.deepEqual(refused.logged.warn, ["[distro] RFed did not take the distro's announce (refused: bad_signature)"]);
    assert.deepEqual(refused.logged.error, []);
});

// ── Forget me, and the stop's reason ────────────────────────────────────────

test("/forget (the user chose another node): a hello on the link, what it lists as waiting pulled, then /forget; the run in progress stops, and the hello is followed by nothing", async () => {
    // RFed.md §7.3, app-links APPS-NEW-PROTOCOL-PLAN.md §7: a node given up
    // is linked with a hello, what waits there is pulled, then /forget
    // ("Today's change of home sends /forget without the pull: the pull is
    // added"). Until stage 7 /forget went at once.
    const held = gate();
    const p = await page({ onRequest: (path) => (path === "/distro/pull" ? held.wait() : null) });
    p.pages.distro.push([true, [p.message("one")], false]);
    p.pages.channels.a = [[true, [Buffer.from("waited")], false]];
    const run = p.accept(hello({ distros: [[p.D, true]], waiting: [[p.D, 1]] }));
    await until(p.asked.watch, () => p.wire.includes("/distro/pull"), "the run's Distro pull, held at the node");
    // The hello said again on the link that is up (the shipped one runs in
    // rfed_link_recovery.test.mjs): its answer is taken, and lists what waits.
    p.self._rfedHelloAgain = async (link, trigger) => {
        p.wire.push(`hello again (${trigger})`);
        const answer = hello({ channels: [["a", false], ["b", false]], distros: [[p.D, true]], waiting: [[p.D, 1], ["a", 1]] });
        p.self._takeHello(link, answer, false);
        return answer;
    };
    const forgotten = p.self._forgetAtNode("the user chose another RFed node");
    // What the hello lists as waiting is pulled first: the Distros' queue,
    // whose pull is out (held), and which the forget joins.
    await until(p.distroPulls.watch, () => p.distroPulls.count === 2, "the forget's pull of what waits joins the one out");
    assert.ok(p.logged.log.includes("[retichat] RFed hello accepted while this device tells the node to forget it (the user chose another RFed node): nothing follows it"));
    assert.ok(!p.requests.some((r) => r.path === "/forget"), "not before what waits is pulled");
    held.open();
    await run;
    assert.equal(await forgotten, true);
    assert.equal(p.requests.at(-1).path, "/forget");
    assert.equal(p.requests.at(-1).value, null, "`/forget nil` (RFed.md §3.6)");
    assert.deepEqual(p.wire, [AT_NODE, "/distro/pull", "hello again (the user chose another RFed node)", "/channel/pull #a", "/forget"],
        "the Distros' queue the run was pulling is that pull; then the channel the hello lists as waiting; nothing registered again at a node told to forget this device");
    assert.deepEqual([p.handled, p.posts], [["one"], ["#a waited"]], "what waited is handed on before the node is told to forget");
    assert.ok(p.logged.log.includes(`[retichat] /forget at the RFed node ${NODE.slice(0, 8)} (the user chose another RFed node): forgotten`));
    assert.deepEqual(p.runFailures(), []);
});

test("/forget when the identity is removed: nothing pulled first, no hello said", async () => {
    const p = await page({});
    p.self._rfedHelloAgain = async () => assert.fail("the identity removed pulls nothing (RFed.md §7.3)");
    assert.equal(await p.self._forgetAtNode("the identity is removed", false), true);
    assert.deepEqual(p.wire, ["/forget"]);
});

test("the Settings change tells the node it gives up to forget it before it changes the node, then reconnects", () => {
    const save = methodBody("async _saveSettings()");
    assert.match(save, /const givenUp = rfedHash !== undefined && rfedHash !== \(RnsClient\._cfg\?\.rfedNodeHash \?\? ""\) \? RnsClient\._forgetAtNode\("the user chose another RFed node"\) : Promise\.resolve\(false\);/,
        "only when the node changes");
    const at = (text) => save.indexOf(text);
    assert.ok(at("const givenUp") < at("await givenUp;"));
    assert.ok(at("await givenUp;") < at("RnsClient._cfg.rfedNodeHash = rfedHash;"), "the node is changed once /forget was answered, or failed");
    assert.ok(at("RnsClient._cfg.rfedNodeHash = rfedHash;") < at('await RnsClient.reconnect("reconnect() for the saved settings");'));
});

test("the stop's reason is what reconnect() and the tab takeover say, recorded by disconnect() for the connection it stops", () => {
    assert.match(methodBody("disconnect()"),
        /^\s*\/\/[^\n]*\n(?:\s*\/\/[^\n]*\n)*\s*if \(this\._endpoint\) this\._stopReasons\?\.set\(this\._endpoint, this\._stopWhy \?\? "disconnect\(\)"\);\s*this\._stopWhy = null;/,
        "first, before any link is closed");
    // reconnect() waits for the old interfaces' last sends before it
    // connects again (2026-11-25, PostInterface.disconnect), driven for
    // real in exchange_truth.test.mjs.
    assert.match(app, /async reconnect\(why = "reconnect\(\)"\) \{ this\._stopWhy = why; await this\.disconnect\(\); await this\.connect\(\); \},/);
    assert.match(methodBody("async _saveSettings()"), /await RnsClient\.reconnect\("reconnect\(\) for the saved settings"\);/);
    // The stop's reason first, then this tab's session lets go of its own sends (LXMF_BEHAVIOUR.md §11.1: the next
    // session decides them), then the stop.
    assert.match(methodBody("_takenOver()"),
        /RnsClient\._stopWhy = "another tab taking over";[\s\S]*?RnsClient\._liveSends\.clear\(\);\s*const lastSends = RnsClient\.disconnect\(\);[\s\S]*return lastSends;/);
    // What a stopped connection's hello leaves behind: nothing runs on.
    const stop = methodBody("disconnect()");
    for (const field of ["_rfedHello", "_rfedHelloRun", "_rfedHelloParked", "_rfedForgetting", "_distroPullInFlight", "_registerDistroInFlight"]) {
        assert.match(stop, new RegExp(`this\\.${field} = null;`), `disconnect() lets go of ${field}`);
    }
});

test("the run after a hello waits on events only: nothing in it schedules", () => {
    for (const signature of [
        "_takeHello(link, hello, comingUp)", "async _runAfterHello(link, hello, comingUp)", "async _distroAtHello(hello, after)",
        "async _pullDistroMessages()", "async _pullListedChannel(ch)", "async _registerDistro()", 'async _publishDistroAnnounce(why = "")',
    ]) {
        assert.doesNotMatch(methodBody(signature), /setTimeout|setInterval/, `${signature}: an event, never a clock`);
    }
});
