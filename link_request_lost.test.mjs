/**
 * REGRESSION GUARD — a link attempt whose LINKREQUEST is lost fails at once,
 * and the exchange's return re-drives rfed.link; a request whose packet a
 * failed exchange took fails at once, not at its timeout.
 *
 * Review of 2026-09-30: an attempt could start while the exchange still
 * counted as up (a fetch in flight), and lose its LINKREQUEST when that
 * exchange then failed. PostInterface reports exactly that ("lost": the
 * batch of a failed or abandoned exchange, or a packet handed to a down
 * exchange), but the attempt ignored it and waited out its establishment
 * timeout. When the exchange came back within it, the doomed attempt
 * swallowed the return (_redriveRfedLink starts nothing while an attempt is
 * coming up), failed, and was parked for an rfed.link announce that comes
 * every 6 h.
 *
 * A request on an established link, the same (2026-10-13): one sent as a
 * packet was decided only by its timeout, about 14.5 s, and on the staging
 * chain a /channel/subscribe failed 14.4 s after the 503 that took its
 * packet was reported lost (RFed-rust SPEC.md, faults that no stage
 * judges).
 *
 * The rules are the libraries' now, and are tested with them, in
 * Reticulum-post's js/test: a link request reported lost fails the attempt
 * at once and an abandoned exchange fails nothing (behaviour.test.js §8.9);
 * a request reported lost fails at once, unless it is sent with failOnLost
 * false, and an abandoned exchange fails nothing (§9.3); a failed exchange,
 * or one a check abandons, reports its packets lost (post.test.js, spec
 * §14). The propagation link is lib/lxmf's (lxmf-tests/). Here is the app's
 * part: the exchange's return is not swallowed, and _rfedRequest leaves the
 * failure to the link's own rule.
 *
 * The real PostInterface (lib/post) runs against a scripted PHP node
 * (test_stage1_node.mjs) as the one interface of a real Endpoint
 * (lib/reticulum), with real links. The app test runs the real shipped
 * method bodies from app.js. The interface and the endpoint share
 * test_stage1_node.mjs's fakeTimers clock: every timer they arm is
 * captured, and fired only by hand, so no wait ends unless a test ends it.
 *
 * Run: node --test link_request_lost.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";

import * as Rfed from "./lib/rfed.js";
import { DistroUploads } from "./lib/distro_upload.js";
import { Context, Endpoint, Identity, LinkState, PacketType, UNKNOWN_HOPS, VirtualClock } from "./lib/reticulum/index.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { decodePacket } from "./lib/reticulum/packet.js";
import { PostInterface } from "./lib/post/post_interface.js";
import { captureLog, eventually, fakeTimers, microtasksRun, signingInterface, stage1Node } from "./test_stage1_node.mjs";
import { compile, constValue, fn, install, withoutBackup, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const quiet = { log() {}, warn() {}, error() {} };
const rttMs = fn("rttMs", "link", {});

/** The node's identity: its rfed.link key is known to the page (its announce). */
const RFED_NODE = await Identity.create();

/** §8.9: an initiator waits 6 s and 6 per hop for its link proof; the node's hops are not known here. */
const ESTABLISHMENT_SECONDS = 6 + 6 * UNKNOWN_HOPS;

const fromBase64 = (b64) => new Uint8Array(Buffer.from(b64, "base64"));
const toBase64 = (raw) => Buffer.from(raw).toString("base64");

/** The packets an exchange carried, decoded. */
const carried = (exchange) => (exchange.body.packets ?? []).map((b64) => decodePacket(fromBase64(b64)));

/** Every link request the node was handed. */
const linkRequests = (node) => node.requests.flatMap(carried).filter((p) => p.packetType === PacketType.LINK_REQUEST);

/** How a request ended, as one string. */
const outcome = (promise) => promise.then(() => "answered", (e) => `failed: ${e.message}`);

/**
 * The connection as connect() makes it: an Endpoint, a PostInterface to the
 * scripted node, `before(iface, endpoint)` (RnsClient follows the exchange
 * before the endpoint attaches it), then the start, served until its first
 * exchange is answered: an interface that is up. The node's rfed.link key
 * is known, so rfed.link can be opened (`rfed`).
 */
async function connection(t, { before } = {}) {
    const clock = fakeTimers(t);
    captureLog(t);
    const node = stage1Node(t);
    const endpoint = new Endpoint({ clock: clock.clock, log: () => {} });
    const iface = await signingInterface();
    t.after(() => { iface.disconnect(); });
    before?.(iface, endpoint);
    endpoint.attach(iface);
    iface.start();
    for (const path of ["challenge", "register", "exchange"]) await node.serveNext(path);
    await eventually(() => iface.isUp, "up");
    const rfed = await endpoint.remember({ publicKey: RFED_NODE.publicKey, name: "rfed.link" });
    return { clock, node, endpoint, iface, rfed };
}

// ── The app: the exchange's return is not swallowed ─────────────────────────

const APP_CONSTS = Object.fromEntries([
    "RFED_PERSISTENT_KEYS", "RFED_LINK_IDLE", "RFED_LINK_ESTABLISHING", "RFED_LINK_ESTABLISHED",
    "RFED_LINK_FAILED", "RFED_PENDING_TIMEOUT_MS",
].map((name) => [name, constValue(name)]));

const APP_METHODS = [
    "_followExchange(iface)", "_onPageResume(trigger)", "_exchangeIsDown()", "_redriveRfedLink(key, trigger)",
    "_ensureRfedLink()", "async _sayHello(link)", "_rfedPersistentBound(key)", "_rfedDeferUntilAnnounce(key, label, run)",
    "_rfedRunPending(key)", "_servePushes(link)",
];

test("the exchange's return is not swallowed by an attempt whose LINKREQUEST the failed exchange lost: it re-drives rfed.link once", async (t) => {
    const env = {
        ...APP_CONSTS, LinkState, Date, console: quiet, Rfed, rttMs, msgpack,
        IdMgr: { id: await Identity.create() }, ActiveTab: { held: true }, DistroManager: { has: true },
        ChannelStore: { getAll: () => [] }, RFED_LINK_MAX_REQUEST_SIZE: 1_000_129,
    };
    const calls = [];
    const self = {
        ...withoutBackup(),
        // rfed.link is held while a node is configured (_rfedPersistentBound).
        _cfg: { rfedNodeHash: RFED_NODE.hashHex },
        _rfedLinks: new Map(), _rfedLinkPromises: new Map(), _rfedLinkState: new Map(), _rfedPending: new Map(),
        _rfedServiceReady: new Set(["link"]), _rfedReopenArmed: new Set(), _rfedSubscriptionPromises: new Map(),
        _rfedHello: null, _distroUploads: new DistroUploads(),
        _setStatus() {}, _onExchangeRegistered() {}, _onPacketsLost() {}, _sendDistroNeverLeft() {}, _exchangeIsStopped() {},
        _onRfedLinkPush() {}, _onRfedLinkClosed() {}, _rfedCarrier: () => null, _sendDistroOutbox() {}, _heardOn() {},
        // The link is up only once the node accepts its hello (RFed.md §3.1).
        _onRfedLinkEstablished: () => { calls.push("hello accepted"); },
        _rfedHelloAgain: async () => { calls.push("hello again"); return { ok: true }; },
        _initPropagation() {},
    };
    install(self, env, APP_METHODS);
    // RnsClient.connect(): the exchange is followed before the endpoint attaches it.
    const { clock, node, endpoint, rfed } = await connection(t, {
        before: (iface, endpoint) => {
            self._endpoint = endpoint;
            self._iface = iface;
            self._followExchange(iface);
        },
    });
    self._getRfedDest = () => rfed;

    // rfed.link closed under us and is re-opened while the exchange still
    // counts as up; the exchange carrying its LINKREQUEST then fails.
    assert.equal(self._redriveRfedLink("link", "close"), true);
    const carrying = await node.pending("exchange");
    assert.equal(linkRequests(node).length, 1, "the LINKREQUEST is in this batch");
    const [doomed] = endpoint.links();
    const wait = clock.live().find((x) => x.seconds === ESTABLISHMENT_SECONDS);
    assert.ok(wait, "its establishment wait runs");
    carrying.fail();
    await eventually(() => self._rfedPending.has("link"), "the failed attempt is parked");
    assert.equal(doomed.state, LinkState.CLOSED);
    assert.equal(doomed.closeReason.code, "lost", "failed on the interface's report");
    assert.equal(self._rfedLinkState.get("link"), APP_CONSTS.RFED_LINK_FAILED, "as any attempt that does not establish");
    assert.equal(self._rfedPending.get("link").label, "rfed.link re-open", "parked as every failed re-open is");
    assert.equal(self._rfedLinkPromises.has("link"), false, "nothing is coming up any more");
    assert.equal(wait.fired, false, "no clock decided it");
    assert.equal(wait.cleared, true, "and no establishment wait is left to wait out");

    // The exchange comes back (the backoff, then a 200).
    const backoff = clock.live().find((x) => x.seconds === PostInterface.BACKOFF_FIRST_SECONDS);
    assert.ok(backoff, "the exchange backs off");
    clock.fire(backoff);
    await node.serveNext("exchange");
    await eventually(() => linkRequests(node).length === 2, "the return re-drove the link");
    const fresh = endpoint.links().at(-1);
    assert.notEqual(fresh, doomed);
    assert.equal(fresh.state, LinkState.PENDING, "one new attempt, on its way");
    assert.equal(self._rfedLinkPromises.has("link"), true);
    // Anything more the return started has been through the endpoint (its WebCrypto) and on to the
    // interface's next exchange, which asks the node on microtasks alone.
    await endpoint.idle();
    await microtasksRun();
    assert.deepEqual(endpoint.links(), [fresh], "the endpoint holds that one attempt alone");
    assert.equal(linkRequests(node).length, 2, "exactly one: the return is one event");
    assert.deepEqual(calls, [], "nothing is asked before a link is up: no hello is said on a link that is not established");
});

// ── A request on an established link ────────────────────────────────────────

/**
 * rfed.link over `endpoint`, established through the exchange as the page
 * establishes it: rfed's end (an endpoint holding the rfed.link
 * destination, whose packets the test carries) proves the LINKREQUEST an
 * exchange took, that exchange brings the proof back, and the next one
 * takes the round-trip packet to rfed.
 */
async function establishedLink(node, endpoint, rfed) {
    const end = new Endpoint({ clock: new VirtualClock(1_000_000), log: () => {} });
    const sent = [];
    let sink = null;
    end.attach({ connect: (s) => { sink = s; }, send: (raw) => { sent.push(raw.slice()); } });
    await end.addDestination(RFED_NODE, "rfed.link", { acceptLinks: true });
    const take = async (exchange) => {
        for (const b64 of exchange.body.packets ?? []) sink.receive(fromBase64(b64));
        await end.idle();
    };
    const link = endpoint.openLink(rfed.hash);
    const carrying = await node.pending("exchange");
    await take(carrying);
    await eventually(() => sent.length > 0, "rfed's link proof");
    carrying.respond(200, { delivery_packets: sent.splice(0).map(toBase64) });
    await eventually(() => link.state === LinkState.ACTIVE, "the link is up");
    const rtt = await node.pending("exchange");
    await take(rtt);
    rtt.respond(200, {});
    // Its answer carries nothing: the interface ends that exchange on microtasks alone.
    await microtasksRun();
    return link;
}

test("app.js _rfedRequest: /channel/subscribe fails at the 503 that loses its packet, not at its timeout", async (t) => {
    const { clock, node, endpoint, rfed } = await connection(t);
    const link = await establishedLink(node, endpoint, rfed);
    // The link that is up, its hello accepted (_rfedLinkFor); each request it is asked, kept.
    const requests = [];
    const request = link.request.bind(link);
    link.request = (...args) => {
        const pending = request(...args);
        requests.push(pending);
        return pending;
    };
    const self = { _rfedLinkFor: async () => link, _heardOn() {} };
    const rfedRequest = compile("async _rfedRequest(path, packedValue)", { msgpack, rttMs, Date, console: quiet })(self);

    let subscribing = null;
    outcome(rfedRequest(Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.channelSubscribe(Buffer.alloc(16, 0x5a), false)))
        .then((ended) => { subscribing = ended; });
    const carrying = await node.pending("exchange");
    assert.equal(carried(carrying).filter((p) => p.context === Context.REQUEST).length, 1, "the request went as one packet");
    const [pending] = requests;
    const budget = await eventually(() => clock.live().find((x) => x.seconds === pending.wait), "the request's wait");
    carrying.respond(503, {});
    // Its wait is on the captured clock, which no one moves: only the loss report can end it.
    await eventually(() => subscribing, "the request failed at the 503");
    assert.match(subscribing, /^failed: \/channel\/subscribe: the request packet was reported lost/);
    assert.equal(budget.fired, false, "not its timeout");
    assert.equal(budget.cleared, true, "and none is left running");
});
