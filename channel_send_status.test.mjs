/**
 * A CHANNEL POST'S STATUS REACHES ITS BUBBLE, DECIDED BY RFED'S ANSWER:
 * the app's side of lib/channel_publish.js, over a real link.
 *
 * 2026-10-01, after the retichat.com deploy, James: "Channels don't seem to
 * update their chat send indicator when a message successfully hits the
 * rfed node." Reproduced on the private staging chain (Retichat-js f56346c,
 * the code in production): a post through the composer, its record and its
 * bubble sampled every 25 ms. The record went "sent" 1.6 s after the send
 * (rfed's proof +1596 ms, its echo +1597 ms) and 0.55 s on a second post;
 * the bubble said "sending" 25 s later, both times. sendChannelMessage
 * wrote "sent" to the store and announced only channel-send-complete, an
 * event the open chat answers by adding rows that are missing.
 *
 * 2af0e9b fixed the bubble and decided on rfed's echo of the post. Its
 * review, on the same chain: a 30 KB post's echo is a Resource of its own
 * (8.8 s), so its §1 line counted that whole transfer against 5 s; a 60 KB
 * post was shown failed while rfed's echo of it was still arriving, 15 s
 * after rfed had stored it; and the connection's stop forgot a failed post,
 * so its echo could not make it "sent". The post is now the
 * `/channel/publish [channel, post, stamp | nil]` request on rfed.link
 * (RFed.md §4.2), stamped at the cost the node's announce gives, or a VIP's
 * own from its hello (_rfedPostCost), and the node's answer, `[true]` or
 * `[false, reason]` (§3.3), one packet from the same ingest, decides it
 * whatever its size. A post refused `stamp_invalid` asks the network for
 * the node's announce, whose cost may have changed.
 *
 * These run the shipped sendChannelMessage, _setChannelPostStatus,
 * _handleChannelPacket, _requestKeptWhenLost, _onPacketsLost,
 * _ensureRfedLink (with _sayHello and _onRfedLinkEstablished), _servePushes,
 * _onRfedLinkPush, _rfedLinkFor, _rfedPostCost, _askRfedAnnounce,
 * _requestPath, _rfedRefusalClosesLink and disconnect over the real
 * ChannelMsgStore, the real channel envelope (lib/rfed_channel.js), the
 * real ChannelPublishes and a real lib/reticulum link between two endpoints
 * joined in process (test_link_pair.mjs): the client's rfed.link and rfed's
 * end of it, which
 * the test drives as rfed does (the request, its answer, its Channel Fanout
 * pushed back as `/channel/delivery [channel, post]`, §4.3). All on the
 * pair's virtual clock (lib/reticulum VirtualClock): the library's timers
 * move only with pair.advance(), and the app's own clock (Date.now, and
 * ChannelPublishes' §1 watch) is put on it, so a delay on the wire is a
 * delay, however loaded the machine. channel_send_status_page.test.mjs runs
 * the real page.
 *
 * From link_mdu and request_response_rule: the post goes as the link's
 * `/channel/publish` request whatever its size (one packet, or a request
 * Resource over the link MDU: the link sizes it), with `watch: false`, since
 * lib/channel_publish.js keeps the §1 watch on its answer (one line per
 * silence). It goes with `failOnLost: false` (_requestKeptWhenLost): a lost
 * packet fails the post through _onPacketsLost, and rfed's answer, should
 * it still come, decides it.
 *
 * Run: node --test channel_send_status.test.mjs
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { Buffer } from "node:buffer";
import { createHash, hkdfSync } from "node:crypto";
import { Context, Identity, LinkState } from "./lib/reticulum/index.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { packetHash } from "./lib/reticulum/packet.js";
import { addressHexOf } from "./lib/hashes.js";
import { channelHash, channelLxmPack, channelLxmUnpack } from "./lib/rfed_channel.js";
import { StampMaker } from "./lib/lxmf/index.js";
import * as Rfed from "./lib/rfed.js";
import { ChannelPostNames, ChannelSenderNames } from "./lib/name_ledger.js";
import { sentTimeMs } from "./lib/day_markers.js";
import { ChannelPublishes, CHANNEL_PUBLISH_PATH } from "./lib/channel_publish.js";
import { DistroUploads } from "./lib/distro_upload.js";
import { app, build, constValue, fn, install, methodBody, memoryStorage, compile, withoutBackup, failOnSilentThrows } from "./test_app_source.mjs";
import { packets, rfedPair, within } from "./test_link_pair.mjs";

failOnSilentThrows();

const CHANNEL = "public.indicator";
const quiet = { log() {}, warn() {}, error() {} };
const RFED_HELLO_RENEW_MS = constValue("RFED_HELLO_RENEW_MS");
/** What _ensureRfedLink opens rfed.link with: app.js RFED_LINK_MAX_REQUEST_SIZE. */
const RFED_LINK_MAX_REQUEST_SIZE = 1_000_129;
const rttMs = fn("rttMs", "link", {});
/** Real milliseconds: a failure bound only, never a wait. */
const BOUND_MS = 60_000;
const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();

// LXMF's stamp worth, recomputed here from LXStamper's definition (the
// workblock: `rounds` HKDF-SHA256 expansions of 256 bytes over the
// material's hash, salted with SHA-256(hash | msgpack uint n); the worth:
// the leading zero bits of SHA-256(workblock | stamp)), to check a post's
// stamp as a node checks it (RFed.md §4.2; rfed.test.mjs has the same).
// Node's own HKDF (RFC 5869), not the stamper's code.
function worth(material, stamp, rounds) {
    const hash = sha256(material);
    const parts = [];
    for (let n = 0; n < rounds; n++) {
        const salt = sha256(hash, msgpack.encode(n));
        parts.push(Buffer.from(hkdfSync("sha256", hash, salt, Buffer.alloc(0), 256)));
    }
    const result = sha256(...parts, stamp);
    let zeros = 0;
    for (const byte of result) {
        if (byte === 0) { zeros += 8; continue; }
        zeros += Math.clz32(byte) - 24;
        break;
    }
    return zeros;
}

/** The packets of `raws` (one side's wire) with `context`. */
const sentWith = (raws, context) => packets(raws).filter((p) => p.context === context);

/** Settle `pair` until `probe()` holds; its clock does not move. */
async function eventually(pair, probe, what) {
    const bound = Date.now() + BOUND_MS;
    for (;;) {
        if (probe()) return;
        if (Date.now() > bound) assert.fail(`never happened: ${what}`);
        await pair.settle();
        await new Promise((resolve) => setImmediate(resolve));
    }
}

/** Move `pair`'s clock `step` seconds at a time until `probe()` holds, for at most `limit` seconds of it. */
async function advanceUntil(pair, probe, what, { step = 0.25, limit = 300 } = {}) {
    const end = pair.clock.now() + limit;
    const bound = Date.now() + 2 * BOUND_MS;
    await pair.settle();
    while (!probe()) {
        if (pair.clock.now() >= end || Date.now() > bound) assert.fail(`never happened: ${what}`);
        await pair.advance(step);
    }
}

/** The library's §1 lines in a side's log (lib/reticulum watch.js). */
const violations = (log) => log.lines.filter((l) => /^Too slow: /.test(l.message)).map((l) => l.message);

/**
 * A client that holds #public.indicator, with its rfed.link (`link`) up to
 * rfed's end, a node of a pair (test_link_pair.mjs): opened by the shipped
 * _ensureRfedLink, which identifies, says the hello (the node accepts it),
 * reports the link's round trip to the endpoint as it comes up, and serves
 * the node's pushes (_servePushes). `rfed.publishes` holds each
 * /channel/publish request rfed took (`data` as the link decoded it:
 * `[channel, post, stamp | nil]`, and the node's end of the link);
 * `rfed.answer(i, value)` answers one, resolving once the answer
 * is on the wire and the pair has settled; `rfed.push(i)` is rfed's Channel
 * Fanout of it back to this device (a `/channel/delivery [channel, post]`
 * request on the link), resolving with the device's answer (its PendingRequest
 * is `.request`). `requests` holds each request the client made on the
 * link, with the options it gave. `events` holds every event the client
 * gives the UI, with the post's stored status then. `cost` is the post cost
 * the node's announce gives (RFed.md §2), `vipCost` the position 6 of the
 * hello the node accepts (§3.2; nil when not given); `pathRequests` the
 * announces asked of the network; `linksAsked` each time the post asked for
 * rfed.link once it was up. The app's Date and ChannelPublishes' timers are
 * the pair's clock.
 */
async function client({ subscribe = async () => null, drop = null, delay = null, cost = null, vipCost = undefined } = {}) {
    const pair = await rfedPair({ drop, delay });
    const now = () => Math.round(pair.clock.now() * 1000);
    const AppDate = { now };
    const me = await Identity.create();
    const storage = memoryStorage();
    const ChannelMsgStore = build("ChannelMsgStore", { sGet: storage.sGet, sSet: storage.sSet, Date: AppDate });
    const names = { get: storage.sGet, set: storage.sSet };
    const channel = { channelName: CHANNEL, channelHash: toHex(await channelHash(CHANNEL)), isSubscribed: true };
    const ChannelStore = { get: (n) => (n === CHANNEL ? channel : null), getByHash: (h) => (h === channel.channelHash ? channel : null), touch() {} };
    const own = addressHexOf(me.publicKey, "lxmf.delivery");
    const node = pair.nodeIdentity.hashHex;
    await pair.rfed.handle(Rfed.PATH.HELLO, () => [true, [], [], [], [], 0, vipCost ?? null]);
    const pathRequests = [];
    pair.client.requestPath = async (hash) => { pathRequests.push(toHex(hash)); };

    const lines = [];
    const publishes = new ChannelPublishes({
        now, setTimer: (fn, ms) => pair.clock.after(ms / 1000, fn), clearTimer: (t) => t.cancel(),
        log: { error: (line) => lines.push(line) },
    });

    const env = {
        IdMgr: { has: true, id: me, hash: me.hashHex }, Buffer, msgpack, Rfed, StampMaker, console: quiet, Date: AppDate, addressHexOf, fromHex, toHex,
        LinkState, rttMs, RFED_LINK_MAX_REQUEST_SIZE, RFED_PERSISTENT_KEYS: constValue("RFED_PERSISTENT_KEYS"),
        RFED_LINK_IDLE: constValue("RFED_LINK_IDLE"), RFED_LINK_ESTABLISHING: constValue("RFED_LINK_ESTABLISHING"),
        RFED_LINK_ESTABLISHED: constValue("RFED_LINK_ESTABLISHED"), RFED_LINK_FAILED: constValue("RFED_LINK_FAILED"),
        // A post packed or opened (WebCrypto) is the app's own work, which
        // the pair's clock waits for before it moves (test_link_pair.mjs).
        ChannelMsgStore, ChannelStore, channelLxmPack: pair.tracked(channelLxmPack), channelLxmUnpack: pair.tracked(channelLxmUnpack), CHANNEL_PUBLISH_PATH,
        ChannelPostNamesStore: new ChannelPostNames(names), ChannelSenderNamesStore: new ChannelSenderNames(names),
        OwnNames: { channel: null }, RFED_HELLO_RENEW_MS,
        DistroManager: { has: false }, Harness: { event() {} }, ContactStore: { keep: () => null },
        ownLxmfDestinationHash: () => own, sentTimeMs, MsgStore: { get: () => [] },
    };
    const events = [];
    const linksAsked = [];
    const self = {
        ...withoutBackup(),
        _endpoint: pair.client, _pathAskedAt: new Map(), ownHash: own,
        _onMsg: [], _rfedSendChain: Promise.resolve(), _pendingTimeouts: new Map(), _lossWatch: new Map(), _liveSends: new Set(),
        _channelPublishes: publishes, channelOnScreen: () => null,
        _rfedLinks: new Map(), _rfedLinkPromises: new Map(), _rfedLinkState: new Map(), _rfedServiceReady: new Set(["link"]),
        _rfedReopenArmed: new Set(), _rfedLinkGeneration: 0, _rfedSubscriptionPromises: new Map(), _distroUploads: new DistroUploads(),
        _exchangeIsDown: () => false,
        _ensureChannelSubscribed: subscribe,
        _rfedLinkAvailable: () => true,
        _waitForRfedService: async () => assert.fail("rfed.link is known"),
        _getRfedDest: () => pair.destination,
        _rfedHelloAgain: async () => assert.fail("the hello on the link is fresh"),
        _heardOn() {}, _onRfedLinkClosed() {}, _rfedCarrier: () => null, _sendDistroOutbox() {},
        // The node's rfed.link announce as read (RFed.md §2), and the hello
        // the node accepted on the link (§3.2), recorded as _takeHello does.
        _rfedNode: { name: "the node", cost, version: Rfed.VERSION, backup: false },
        _rfedHello: null,
        _takeHello: (link, hello) => { self._rfedHello = { link, answer: hello, at: now() }; },
        _cfg: { rfedNodeHash: node },
    };
    install(self, env, [
        "sendingIdentity()",
        "async sendChannelMessage(channelName, content)",
        "async _publishChannelPost(channelName, outMsg, poster, { again = false } = {})",
        "_setChannelPostStatus(channelName, msgId, status)",
        "async _handleChannelPacket(packetData)",
        "_onPacketsLost({ hashes = [], reason, unsent = [] })",
        "_requestKeptWhenLost(link, path, data, options, heardLost)",
        "_ensureRfedLink()",
        "async _sayHello(link)",
        "_onRfedLinkEstablished(key, link, hello)",
        "_servePushes(link)",
        "_onRfedLinkPush(link, path, data)",
        "async _rfedLinkFor(path)",
        "_rfedPostCost()",
        "_askRfedAnnounce(why)",
        "_requestPath(hex, what = hex.slice(0, 12))",
        "_rfedRefusalClosesLink(read, what)",
        "_closeRefusedRfedLink(key, what)",
    ]);
    // rfed.link, up with its hello accepted.
    const link = await within(self._ensureRfedLink(), BOUND_MS, "rfed.link up, its hello accepted");
    assert.equal(link.state, LinkState.ACTIVE);
    const ensure = self._ensureRfedLink;
    self._ensureRfedLink = () => { linksAsked.push("link"); return ensure(); };
    // What the client sends from now on (the link's handshake, identify and
    // hello are behind it).
    const sentBefore = pair.wire.client.length;
    const sent = () => pair.wire.client.slice(sentBefore);
    const requests = [];
    const request = link.request.bind(link);
    link.request = (path, data, options) => {
        const pending = request(path, data, options);
        requests.push({ path, options, request: pending });
        return pending;
    };

    const record = () => ChannelMsgStore.get(CHANNEL).find((m) => m.dir === "out");
    self._onMsg.push((msg, name) => events.push({ kind: msg?.kind ?? "status", name, status: record()?.status ?? null }));

    const rfed = { publishes: [] };
    await pair.rfed.handle(CHANNEL_PUBLISH_PATH, (r) => new Promise((resolve) => rfed.publishes.push({ ...r, answer: resolve })));
    /** rfed has taken publish `i`; `step` moves the pair's clock meanwhile (a request Resource on a slow wire). */
    rfed.took = (i = 0, { step = 0 } = {}) => (step > 0
        ? advanceUntil(pair, () => rfed.publishes.length > i, `rfed takes publish ${i}`, { step })
        : eventually(pair, () => rfed.publishes.length > i, `rfed takes publish ${i}`));
    const responses = () => sentWith(pair.wire.node, Context.RESPONSE).length;
    rfed.answer = async (i = 0, value = [true]) => {
        const before = responses();
        rfed.publishes[i].answer(value);
        await eventually(pair, () => responses() > before, `rfed's answer to publish ${i} on the wire`);
        await pair.settle();
    };
    /** rfed's Channel Fanout of publish `i` to this subscriber on rfed.link,
     *  `/channel/delivery [channel, post]`: resolves with the device's answer. */
    rfed.push = (i = 0) => {
        const { link: end, data: [channel, post] } = rfed.publishes[i];
        const pushed = end.request("/channel/delivery", [channel, post]);
        const answer = pushed.response.then(({ data }) => data);
        answer.catch(() => {});
        answer.request = pushed;
        return answer;
    };
    /** The channel's wire form, `channel | post`, of publish `i`. */
    rfed.wire = (i = 0) => Buffer.concat(rfed.publishes[i].data.slice(0, 2));

    /** Settle once the post's record says `status`. */
    const recordSays = (status, label = status) => eventually(pair, () => record()?.status === status, `the record says ${label}`);
    return { pair, self, link, channel, node, rfed, events, record, recordSays, lines, own, linksAsked, pathRequests, requests, sent };
}

/** "sent", or "failed: <why>", once the post has its outcome (`.done` then). */
function outcome(promise) {
    const result = promise.then(() => "sent", (e) => `failed: ${e.message}`);
    result.done = false;
    result.then(() => { result.done = true; });
    return result;
}
/** The outcome, which must come without the pair's clock moving. */
const decided = (sending) => within(sending, BOUND_MS, "the post's outcome");
const statusEvents = (c) => c.events.map((e) => [e.kind, e.status]);
/** Each request the client made on rfed.link: path, options, how the link sent it. */
const madeRequests = (c) => c.requests.map((r) => [r.path, r.options, r.request.sentAs]);

test("a post is one /channel/publish request on rfed.link; rfed pushes it back and answers, and the bubble says sent at once", async () => {
    const c = await client();
    const sending = outcome(c.self.sendChannelMessage(CHANNEL, "hello channel"));
    await c.rfed.took(0);
    assert.deepEqual(c.linksAsked, ["link"], "on rfed.link, the device's one link at its node");
    assert.equal(sentWith(c.sent(), Context.REQUEST).length, 1, "one REQUEST packet");
    assert.deepEqual(madeRequests(c), [[CHANNEL_PUBLISH_PATH, { watch: false, failOnLost: false }, "packet"]],
        "the link's request, which fits one packet; its §1 watch is lib/channel_publish.js's, not the link's, and a loss report leaves it waiting for rfed's answer");
    const [channel, post, stamp] = c.rfed.publishes[0].data;
    assert.equal(toHex(channel), c.channel.channelHash,
        "`/channel/publish [channel, post, stamp | nil]`: the channel, the first 16 bytes of its wire form");
    assert.equal((await channelLxmUnpack(CHANNEL, Buffer.concat([channel, post])))?.content, "hello channel", "then the post, the rest of it");
    assert.equal(stamp, null, "the node's announce asks no stamp: nil");
    assert.equal(c.record().status, "sending");

    // rfed's ingest: it stores the post, fans it out (this device too), and answers.
    const echo = c.rfed.push(0);
    await c.rfed.answer(0);
    assert.equal(await decided(sending), "sent");
    assert.deepEqual(await within(echo, BOUND_MS, "the echo's answer"), [true],
        "the echo is held: the device's answer is the node's proof of delivery (RFed.md §3.4)");
    assert.equal(c.record().status, "sent");
    const sentAt = c.events.findIndex((e) => e.kind === "status");
    assert.deepEqual(c.events[sentAt], { kind: "status", name: CHANNEL, status: "sent" }, "the status event comes with the change");
    assert.deepEqual(statusEvents(c), [["channel-send-pending", "sending"], ["status", "sent"], ["channel-send-complete", "sent"]]);
    assert.equal(c.requests[0].request.state, "answered", "nothing is left waiting: the request is answered");
    assert.equal(c.self._channelPublishes.echoed(`${c.own}:${c.record().timestamp}`), false, "and the post is no longer tracked");
    assert.deepEqual(c.lines, []);
    c.link.close();
});

test("rfed's answer alone makes it sent: no echo is needed", async () => {
    const c = await client();
    const sending = outcome(c.self.sendChannelMessage(CHANNEL, "no echo"));
    await c.rfed.took(0);
    await c.rfed.answer(0, [true]);
    assert.equal(await decided(sending), "sent");
    assert.equal(c.record().status, "sent");
    assert.deepEqual(c.lines, []);
    c.link.close();
});

test("rfed's refusal fails the post at once with rfed's reason, and the bubble is told", async () => {
    const c = await client();
    const sending = outcome(c.self.sendChannelMessage(CHANNEL, "bad stamp"));
    await c.rfed.took(0);
    const before = c.pair.clock.now();
    await c.rfed.answer(0, [false, "stamp_invalid"]);
    assert.equal(await decided(sending), "failed: rfed refused it (stamp_invalid)");
    assert.equal(c.pair.clock.now(), before, "at the answer, not at a ceiling: no time passed");
    assert.equal(c.record().status, "failed");
    assert.deepEqual(statusEvents(c), [["channel-send-pending", "sending"], ["status", "failed"], ["channel-send-complete", "failed"]]);
    assert.deepEqual(c.pathRequests, [Rfed.linkAddress(c.node)],
        "stamp_invalid asks the network for the node's rfed.link announce: the cost may have changed (RFed.md §4.2)");
    await c.pair.settle();
    assert.equal(c.link.state, LinkState.ACTIVE, "the link stays");
    c.link.close();
});

test("a refusal no_hello or no_identity closes rfed.link; any other leaves it up; only stamp_invalid asks for the announce", async () => {
    for (const [reason, closes] of [["no_hello", true], ["no_identity", true], ["not_allowed", false], ["too_large", false]]) {
        const c = await client();
        const sending = outcome(c.self.sendChannelMessage(CHANNEL, `refused ${reason}`));
        await c.rfed.took(0);
        await c.rfed.answer(0, [false, reason]);
        assert.equal(await decided(sending), `failed: rfed refused it (${reason})`);
        await c.pair.settle();
        assert.equal(c.link.state === LinkState.CLOSED, closes, `${reason}: ${closes ? "the next link identifies and says hello (§3.1)" : "the link stays up"}`);
        assert.equal(c.self._rfedReopenArmed.has("link"), !closes, `${reason}: ${closes ? "its re-open disarmed" : "its re-open still armed"}`);
        assert.deepEqual(c.pathRequests, [], `${reason}: no announce asked`);
        c.link.close();
    }
});

test("a post is stamped at the cost the node's announce gives, at a VIP's own when the hello gives one, and goes with nil at 0 or none (RFed.md §4.2)", async (t) => {
    t.mock.method(console, "log", () => {});   // the stamper's own line
    const cases = [
        { label: "the announce's cost", cost: 6, vipCost: undefined, worth: 6 },
        { label: "the announce's cost, the hello giving no VIP's own (nil)", cost: 6, vipCost: null, worth: 6 },
        { label: "a VIP's own, over an announce that asks none", cost: null, vipCost: 6, worth: 6 },
        { label: "a VIP's 0: no stamp asked, whatever the announce's", cost: 8, vipCost: 0, worth: null },
        { label: "an announce that asks 0", cost: 0, vipCost: undefined, worth: null },
        { label: "no cost said", cost: null, vipCost: undefined, worth: null },
    ];
    for (const k of cases) {
        const c = await client({ cost: k.cost, vipCost: k.vipCost });
        const sending = outcome(c.self.sendChannelMessage(CHANNEL, `stamped: ${k.label}`));
        await c.rfed.took(0);
        const [channel, post, stamp] = c.rfed.publishes[0].data;
        if (k.worth === null) {
            assert.equal(stamp, null, `${k.label}: nil`);
        } else {
            assert.equal(stamp?.length, 32, `${k.label}: a stamp of 32 bytes`);
            assert.ok(worth(Buffer.concat([channel, post]), stamp, Rfed.POST_EXPAND_ROUNDS) >= k.worth,
                `${k.label}: worth ${k.worth} or more over SHA-256(channel | post), ${Rfed.POST_EXPAND_ROUNDS} rounds, as the node checks it`);
        }
        await c.rfed.answer(0);
        assert.equal(await decided(sending), "sent", k.label);
        c.link.close();
    }
});

test("a large post: its request Resource takes seconds, rfed answers as it ingests, and the bubble says sent while rfed's echo of it is still arriving; no §1 line", async () => {
    // Every Resource part takes 1.8 s on the wire, both ways: the request
    // Resource and rfed's echo of it (a /channel/delivery request Resource)
    // each take several seconds. The answer is one packet.
    const c = await client({ delay: (raw) => (packets([raw])[0].context === Context.RESOURCE_PART ? 1.8 : 0) });
    assert.equal(c.pair.client.fastConnection, true,
        "the app reported rfed.link's round trip as it came up (API.md §2.7): the library's §1 watches are on");
    const text = "long post ".repeat(800);
    const startedAt = c.pair.clock.now();
    const sending = outcome(c.self.sendChannelMessage(CHANNEL, text));
    await c.rfed.took(0, { step: 0.25 });
    const tookAt = c.pair.clock.now();
    assert.ok(tookAt - startedAt > 5, `the request Resource took ${tookAt - startedAt} s: over 5 s, and not a §1 matter (bulk transfers)`);
    assert.equal(sentWith(c.sent(), Context.REQUEST).length, 0, "no REQUEST packet: a request Resource");
    assert.deepEqual(madeRequests(c), [[CHANNEL_PUBLISH_PATH, { watch: false, failOnLost: false }, "resource"]],
        "the same request, which the link sizes: over the link MDU it goes as a request Resource");
    assert.equal((await channelLxmUnpack(CHANNEL, c.rfed.wire(0)))?.content, text);

    // rfed's ingest: the fan-out first (a Resource back to this device), then the answer.
    const echo = c.rfed.push(0);
    let echoed = null;
    echo.then((answer) => { echoed = answer; });
    await c.rfed.answer(0);
    assert.equal(await decided(sending), "sent");
    const sentAt = c.pair.clock.now();
    assert.ok(sentAt - tookAt < 1, `sent ${sentAt - tookAt} s after rfed took it`);
    assert.equal(echo.request.state, "uploading", "rfed's echo of it is still a transfer in progress");
    assert.equal(c.record().status, "sent");

    // The echo concludes later and changes nothing.
    await advanceUntil(c.pair, () => echoed !== null, "the echo's Resource ends, and the device answers it");
    assert.deepEqual(echoed, [true], "held: the device's answer to the echo");
    assert.ok(c.pair.clock.now() - sentAt > 2, "the echo came seconds after the answer");
    assert.equal(c.record().status, "sent");
    assert.deepEqual(statusEvents(c).filter(([k]) => k === "status"), [["status", "sent"]], "shown once");
    assert.deepEqual(c.lines, [], "no §1 line: the request was held when its Resource was proved, and answered at once");
    assert.deepEqual(violations(c.pair.clientLog), [], "each transfer kept moving");
    c.link.close();
});

test("an exchange that lost the request packet fails the post at once; rfed's answer, should rfed have taken it, makes it sent", async () => {
    const c = await client();
    const sending = outcome(c.self.sendChannelMessage(CHANNEL, "into a failing exchange"));
    await c.rfed.took(0);
    const request = c.sent().find((raw) => packets([raw])[0].context === Context.REQUEST);
    // PostInterface's "lost" (an exchange that failed, HTTP 502): the
    // endpoint is told first, then the app (_onPacketsLost).
    await c.pair.lose("client", [request]);
    c.self._onPacketsLost({ hashes: [toHex(await packetHash(request))], reason: "HTTP 502" });
    assert.equal(await decided(sending), "failed: its packet was lost (HTTP 502)");
    assert.equal(c.record().status, "failed", "a definite failure: not the ceiling");
    assert.deepEqual(statusEvents(c), [["channel-send-pending", "sending"], ["status", "failed"], ["channel-send-complete", "failed"]],
        "the failure is shown");
    await c.rfed.answer(0);
    assert.equal(c.record().status, "sent", "rfed's answer, should rfed have taken the batch after all, makes it sent");
    assert.deepEqual(c.events.filter((e) => e.kind === "status").map((e) => e.status), ["failed", "sent"]);
    assert.deepEqual(c.lines, []);
    c.link.close();
});

test("no answer: the §1 watch says so at 5 s, the request's own budget fails the post, and rfed's echo after that makes it sent", async () => {
    const c = await client();
    const sending = outcome(c.self.sendChannelMessage(CHANNEL, "silent node"));
    await c.rfed.took(0);
    // rfed holds it: the request packet went (the pair has no latency).
    const heldAt = c.pair.clock.now();
    const { request } = c.requests[0];
    assert.equal(request.state, "delivered");
    await c.pair.advance(5);
    assert.deepEqual(c.lines, [], "exactly 5 s is within the rule");
    await c.pair.advance(0.01);
    assert.equal(c.lines.length, 1);
    assert.match(c.lines[0], /Too slow: rfed has not answered the publish of channel post .* within 5 s of holding it \(the post is still sending\)/);
    assert.deepEqual(violations(c.pair.clientLog), [], "one line per silence: the link keeps no watch of its own on the publish");
    assert.equal(c.record().status, "sending", "the line decides nothing");

    // The request's own wait (lib/reticulum, RETICULUM_BEHAVIOUR.md §9.3),
    // from the moment rfed held the request.
    await c.pair.advance(heldAt + request.wait - c.pair.clock.now() - 0.01);
    assert.equal(c.record().status, "sending", "not before the request's own wait");
    await c.pair.advance(0.02);
    assert.equal(await decided(sending), `failed: no response to ${CHANNEL_PUBLISH_PATH} within ${request.wait.toFixed(2)} s`);
    assert.equal(c.record().status, "failed");
    assert.equal(c.lines.length, 1);

    await c.self._handleChannelPacket(c.rfed.wire(0));
    assert.equal(c.record().status, "sent", "rfed has it after all: the truth outranks the failure");
    assert.equal(c.events.at(-1).status, "sent");
    c.link.close();
});

test("a request Resource that fails fails the post on that event, and no §1 clock ran", async () => {
    const c = await client({ drop: (raw, from) => from === "client" && packets([raw])[0].context === Context.RESOURCE_ADVERTISEMENT });
    const sending = outcome(c.self.sendChannelMessage(CHANNEL, "unreachable ".repeat(100)));
    // Its advertisement never arrives: the Resource's own waits run out.
    await advanceUntil(c.pair, () => sending.done, "the post's outcome", { step: 1 });
    assert.match(await sending, /^failed: the request could not be delivered: /);
    assert.equal(c.requests[0].request.sentAs, "resource");
    assert.equal(c.record().status, "failed");
    assert.equal(c.rfed.publishes.length, 0);
    assert.deepEqual(c.lines, [], "rfed never held it");
    c.link.close();
});

test("disconnect(): the shipped stop closes rfed.link, which fails the post; rfed's echo on the next connection makes it sent", async () => {
    const c = await client();
    Object.assign(c.self, {
        _annTimer: null, _unhookPageLifecycle() {}, _rfedReopenArmed: new Set(), _pendingTickets: new Map(),
        _rfedLinkPromises: new Map(), _rfedServiceReady: new Set(["link"]), _rfedServiceWaiters: new Map(), _pathAskedAt: new Map(),
        _rfedOpenedChannelHashes: new Set(), _rfedPullState: new Map(),
        _rfedSubscriptionPromises: new Map(), _rfedUnsubscribes: new Map(),
        _groupPeerReady: new Set(), _groupPeerWaiters: new Map(),
        _groupPathsRequested: new Set(), _groupFallbacks: new Map(), _setStatus() {},
        _distroUploads: new DistroUploads(),
    });
    const disconnect = compile("disconnect()", { clearInterval() {}, clearTimeout() {}, console: quiet })(c.self);
    const sending = outcome(c.self.sendChannelMessage(CHANNEL, "posted as the tab was taken over"));
    await c.rfed.took(0);
    disconnect();
    await c.pair.settle();
    assert.equal(c.link.state, LinkState.CLOSED);
    assert.equal(await decided(sending), "failed: the link closed: closed by this end");
    assert.equal(c.record().status, "failed");
    assert.equal(c.events.at(-1).kind === "status" || c.events.at(-1).kind === "channel-send-complete", true);
    assert.ok(c.events.some((e) => e.kind === "status" && e.status === "failed"), "the failure is shown");

    // rfed had it, and the next connection's push (or pull) brings it back.
    assert.equal(await c.self._handleChannelPacket(c.rfed.wire(0)), true, "held, never shown twice");
    assert.equal(c.record().status, "sent");
    assert.equal(c.events.at(-1).status, "sent");
    assert.deepEqual(c.lines, []);
});

test("a post that fails before it is published (the subscription is refused) is failed, and the bubble is told", async () => {
    const c = await client({ subscribe: async () => { throw new Error("RFed refused subscription"); } });
    assert.equal(await decided(outcome(c.self.sendChannelMessage(CHANNEL, "refused"))), "failed: RFed refused subscription");
    assert.equal(c.record().status, "failed");
    assert.deepEqual(statusEvents(c), [["channel-send-pending", "sending"], ["status", "failed"], ["channel-send-complete", "failed"]]);
    assert.equal(c.rfed.publishes.length, 0);
    assert.deepEqual(c.linksAsked, []);
    c.link.close();
});

test("app.js changes a channel post's status only through _setChannelPostStatus, which tells the UI", () => {
    const calls = [...app.matchAll(/ChannelMsgStore\.updateStatus\(/g)].map((m) => m.index);
    const body = methodBody("_setChannelPostStatus(channelName, msgId, status)");
    const at = app.indexOf(body);
    assert.equal(calls.length, 1, "one call site");
    assert.ok(calls[0] > at && calls[0] < at + body.length, "and it is _setChannelPostStatus");
    assert.match(body, /this\._onMsg\.forEach\(fn => fn\(null, channelName\)\)/, "the status event");
});

test("the open chat brings each outgoing bubble to its record's status on every message event, patching only what differs", () => {
    const records = [
        { id: "a", dir: "out", status: "sent" },
        { id: "b", dir: "out", status: "sending" },
        { id: "c", dir: "in", status: "delivered" },
        { id: "d", dir: "out", status: "failed" },
        { id: "e", dir: "out", status: "sent" },
    ];
    const span = (status) => ({ getAttribute: (n) => (n === "data-msg-status" ? status : null) });
    const row = (id, status) => ({
        getAttribute: (n) => (n === "data-msg-id" ? id : null),
        querySelector: (q) => (q === ".msg-status" && status ? span(status) : null),
    });
    // a and b show "sending"; c has no status; d shows "failed"; e is not on screen.
    const rows = [row("a", "sending"), row("b", "sending"), row("c", null), row("d", "failed")];
    const list = { querySelectorAll: (q) => (q === ".msg-row[data-msg-id]" ? rows : []) };
    const patched = [];
    const self = {
        state: { activeHash: CHANNEL },
        _chatRecords: () => records,
        _statusIcon: (s) => ({ sending: "●", sent: "✓", failed: "✗", proved: "✓✓" })[s] ?? "",
        _updateMsgStatusDOM: (chat, id, status) => patched.push([chat, id, status]),
    };
    install(self, { document: { getElementById: (id) => (id === "msg-list" ? list : null) } }, ["_syncOpenChatStatuses()"]);
    self._syncOpenChatStatuses();
    assert.deepEqual(patched, [[CHANNEL, "a", "sent"]]);
    self.state.activeHash = null;
    self._syncOpenChatStatuses();
    assert.equal(patched.length, 1, "no open chat, nothing to do");
});
