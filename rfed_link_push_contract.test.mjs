/**
 * REGRESSION GUARD — RFed.md §3.4 and §3.1: the node's pushes on the
 * device's link, and the refusals that end the link's standing.
 *
 *  - "The device's `[true]` is the proof of delivery" (§3.4): a push is
 *    answered `[true]` only when this device now holds the item,
 *    `[false, "failed"]` when it could not keep it, and `[false, "invalid"]`
 *    when the data is not the standard's form, which is handed to no one.
 *    Until 2026-09-22 every /delivery and /lxmf/delivery push was
 *    acknowledged after the handler returned, including ones dropped for an
 *    unknown channel, a bad signature or a wrong destination.
 *  - The pushes are the standard's two: `/channel/delivery [channel, post]`
 *    and `/lxmf/delivery bin`, the message going by the address it starts
 *    with (the Distro's, or the device's own). Today's `/delivery` and
 *    `/notify` pushes are gone with RFed version 3: a push on them, or on any
 *    path no push has, is answered `[false, "invalid"]`, and a `/notify`
 *    wake no longer runs /distro/pull (the node pushes what arrives; a hello
 *    lists what waits, §3.2).
 *  - A request refused `no_identity` or `no_hello` closes the link it came
 *    on (§3.1), as ERROR_NO_IDENTITY (0xF0) on /channel/pull did, so the
 *    next link identifies and says hello; the close is ours, which re-opens
 *    nothing. Any other refusal leaves the link.
 *  - What the link held at the node dies with it: its hello and the
 *    subscriptions it listed or asked, which the next link's hello says
 *    again (§3.2); there is no channel stream binding any more.
 *  - A new rfed.link identifies, says its hello, and only an accepted hello
 *    makes it up and hands it on; nothing is re-bound on it
 *    (rfed_link_recovery.test.mjs runs the hello on the link).
 *
 * The client's link is the client's end of a real Link pair
 * (test_link_pair.mjs), made and listened on by the shipped _ensureRfedLink;
 * the node's end says the hello's answer and sends each push as a request,
 * and reads the device's answer as rfed does.
 *
 * Run: node --test rfed_link_push_contract.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";

import * as Rfed from "./lib/rfed.js";
import Cryptography from "./lib/rns/cryptography.js";
import Identity from "./lib/rns/identity.js";
import Link from "./lib/rns/link.js";
import MsgPack from "./lib/rns/msgpack.js";
import { DistroUploads } from "./lib/distro_upload.js";
import { linkPair } from "./test_link_pair.mjs";
import { app, constValue, fn, install, methodBody, withoutBackup } from "./test_app_source.mjs";

const HELLO_HASH = Cryptography.truncatedHash(Buffer.from(Rfed.PATH.HELLO, "utf8"));
const DISTRO = "d1".repeat(16);
const OWN = "e2".repeat(16);
const hex = (b) => Buffer.from(b).toString("hex");
const bytes = (n, k = 7) => Buffer.from(Array.from({ length: n }, (_, i) => (i * k) % 251));
const quiet = { log() {}, warn() {}, error() {} };
const rfedRequestTimeoutMs = fn("rfedRequestTimeoutMs", "link", {
    TRAFFIC_TIMEOUT_FACTOR: constValue("TRAFFIC_TIMEOUT_FACTOR"), RESPONSE_MAX_GRACE_MS: constValue("RESPONSE_MAX_GRACE_MS"),
});

/** One round of the event loop's timers (the links' events) and deliveries (the wire's). */
const round = async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
    await new Promise((resolve) => setImmediate(resolve));
};
const settle = async (rounds = 4) => { for (let i = 0; i < rounds; i++) await round(); };
/** Wait, a round at a time, for `probe` (a failure bound only). */
async function until(probe, what) {
    for (let i = 0; i < 200; i++) {
        if (probe()) return;
        await round();
    }
    assert.fail(`never happened: ${what}`);
}

/**
 * A client of the shipped _ensureRfedLink and _onRfedLinkPush, with what
 * the pushes are handed to recorded (`handed`) and answered by `keep`
 * (channel, distro, own: each returns what that handler would). `open()`
 * brings rfed.link up (the node accepts its hello) and returns the link and
 * the node's end of it.
 */
function client(keep = {}) {
    const links = [];
    const ends = [];
    const handed = [];
    let pulls = 0;
    class PairLink extends Link {
        constructor() {
            super();
            const { a, b } = linkPair();
            a.status = Link.PENDING;
            a.establish = () => {};
            b.on("request", ({ requestId, path }) => {
                if (Buffer.from(path).equals(HELLO_HASH)) b.sendResponse(requestId, [true, [], [], [], [], 0, null]);
            });
            links.push(a);
            ends.push(b);
            return a;
        }
    }
    const env = {
        Link: PairLink, IdMgr: { id: Identity.create() }, Rfed, rfedRequestTimeoutMs, Buffer, Date, console: quiet,
        Harness: { event() {} }, DistroManager: { has: true, lxmfDeliveryHash: DISTRO },
        RFED_PERSISTENT_KEYS: constValue("RFED_PERSISTENT_KEYS"), RFED_LINK_MAX_REQUEST_SIZE: 1_000_129,
        RFED_LINK_IDLE: constValue("RFED_LINK_IDLE"), RFED_LINK_ESTABLISHING: constValue("RFED_LINK_ESTABLISHING"),
        RFED_LINK_ESTABLISHED: constValue("RFED_LINK_ESTABLISHED"), RFED_LINK_FAILED: constValue("RFED_LINK_FAILED"),
    };
    const self = {
        ...withoutBackup(),
        _cfg: { rfedNodeHash: "c".repeat(32) },
        _rfedLinks: new Map(), _rfedLinkPromises: new Map(), _rfedLinkState: new Map(),
        _rfedServiceReady: new Set(["link"]), _rfedReopenArmed: new Set(), _rfedLinkGeneration: 0,
        _rfedSubscriptionPromises: new Map(), _rfedHello: null, _distroUploads: new DistroUploads(),
        _lxmfRouter: { destination: { hash: Buffer.from(OWN, "hex") } },
        _getRfedDest: () => ({}),
        _takeHello: (link, hello) => { self._rfedHello = { link, answer: hello, at: Date.now() }; },
        _onRfedLinkClosed() {}, _rfedCarrier: () => null, _sendDistroOutbox() {},
        _handleChannelPacket: (data) => { handed.push(["channel", hex(data)]); return (keep.channel ?? (() => true))(data); },
        _handleDistroBlob: (dest, message) => { handed.push(["distro", hex(dest), hex(message)]); return (keep.distro ?? (() => true))(message); },
        _onPropagatedPush: (message) => { handed.push(["own", hex(message)]); return (keep.own ?? (() => true))(message); },
        _pullDistroMessages: async () => { pulls++; return []; },
    };
    install(self, env, ["_ensureRfedLink(aspects)", "async _sayHello(link)", "_onRfedLinkEstablished(key, link, hello)",
        "_onRfedLinkPush(link, requestId, pathHash, data)"]);
    const open = async () => {
        const pending = self._ensureRfedLink(["link"]);
        const link = links.at(-1);
        link.status = Link.ACTIVE;
        link.emit("established");
        assert.equal(await pending, link);
        return { link, node: ends.at(-1) };
    };
    /** The node pushes `value` on `path` (RFed.md §3.4): resolves with the device's answer. */
    const push = (node, path, value) => node.responseFor(node.sendRequestPacked(path, MsgPack.pack(value), { timeoutMs: 20_000 }));
    return { self, open, push, handed, pulls: () => pulls };
}

const message = (dest, body = "an encrypted LXMF message") => Buffer.concat([Buffer.from(dest, "hex"), Buffer.from(body)]);

test("a /channel/delivery push is answered with what happened to the post: [true] when it is kept, [false, \"failed\"] when it is dropped", async () => {
    const verdicts = [true, false, true];
    const c = client({ channel: () => verdicts.shift() });
    const { node } = await c.open();
    const channel = Buffer.alloc(16, 0x11);
    const post = Buffer.from("a post in its wire form");
    assert.deepEqual(await c.push(node, Rfed.PATH.CHANNEL_DELIVERY, [channel, post]), [true], "kept: the proof of delivery");
    assert.deepEqual(await c.push(node, Rfed.PATH.CHANNEL_DELIVERY, [channel, post]), [false, "failed"],
        "dropped (an unknown channel, a bad signature): not delivered, and the node queues it");
    assert.deepEqual(c.handed, [["channel", hex(channel) + hex(post)], ["channel", hex(channel) + hex(post)]],
        "each handled in the channel's wire form, channel | post");

    // A push over the link MDU comes as a request Resource, and is answered the same way.
    const big = bytes(5_000);
    assert.deepEqual(await c.push(node, Rfed.PATH.CHANNEL_DELIVERY, [channel, big]), [true]);
    assert.deepEqual(c.handed.at(-1), ["channel", hex(channel) + hex(big)]);
});

test("an /lxmf/delivery push goes by the address it starts with: the Distro's, the device's own (answered once its keep settles), or neither (not kept)", async () => {
    let distroKeeps = true;
    const own = [];
    const c = client({
        distro: () => distroKeeps,
        own: () => new Promise((resolve, reject) => own.push({ resolve, reject })),
    });
    const { node } = await c.open();

    assert.deepEqual(await c.push(node, Rfed.PATH.LXMF_DELIVERY, message(DISTRO)), [true], "the Distro's, kept");
    distroKeeps = false;
    assert.deepEqual(await c.push(node, Rfed.PATH.LXMF_DELIVERY, message(DISTRO)), [false, "failed"], "the Distro's, not kept");
    assert.deepEqual(c.handed.map((h) => h.slice(0, 2)), [["distro", DISTRO], ["distro", DISTRO]],
        "handed to the Distro's path with its first 16 bytes, the Distro Address");

    // The device's own: kept once the older ratchets were tried, so it is
    // answered when its keep settles, and not before.
    let answered = null;
    const kept = c.push(node, Rfed.PATH.LXMF_DELIVERY, message(OWN)).then((a) => { answered = a; return a; });
    await until(() => own.length === 1, "handed to _onPropagatedPush");
    await settle();
    assert.equal(answered, null, "no answer before its keep settles");
    own[0].resolve(true);
    assert.deepEqual(await kept, [true]);
    const lost = c.push(node, Rfed.PATH.LXMF_DELIVERY, message(OWN, "no key opens it"));
    await until(() => own.length === 2, "the next handed to _onPropagatedPush");
    own[1].reject(new Error("no ratchet opens it"));
    assert.deepEqual(await lost, [false, "failed"], "a keep that rejects did not keep it");

    // Neither address: not kept, and handed to no one.
    const before = c.handed.length;
    assert.deepEqual(await c.push(node, Rfed.PATH.LXMF_DELIVERY, message("f3".repeat(16))), [false, "failed"]);
    assert.equal(c.handed.length, before);
});

test("a push not in the standard's form is answered [false, \"invalid\"] and handed to no one", async () => {
    const c = client();
    const { node } = await c.open();
    for (const [path, value, why] of [
        [Rfed.PATH.CHANNEL_DELIVERY, Buffer.from("a post"), "a bin, not [channel, post]"],
        [Rfed.PATH.CHANNEL_DELIVERY, [Buffer.alloc(15, 1), Buffer.from("a post")], "a channel of 15 bytes"],
        [Rfed.PATH.CHANNEL_DELIVERY, [Buffer.alloc(16, 1), "a post"], "a post that is not bin"],
        [Rfed.PATH.CHANNEL_DELIVERY, [Buffer.alloc(16, 1), Buffer.from("a post"), null], "three elements"],
        [Rfed.PATH.LXMF_DELIVERY, Buffer.from(DISTRO, "hex"), "no more than an address"],
        [Rfed.PATH.LXMF_DELIVERY, [message(DISTRO)], "an array, not a bin"],
    ]) {
        assert.deepEqual(await c.push(node, path, value), [false, "invalid"], `${path}: ${why}`);
    }
    assert.deepEqual(c.handed, [], "the app is not handed what is not the standard's");
});

test("today's pushes (/delivery, /notify) and any path no push has are answered [false, \"invalid\"]; a /notify wake pulls nothing", async () => {
    const c = client();
    const { node } = await c.open();
    for (const path of ["/delivery", "/notify", "/lxmf/deliver", Rfed.PATH.CHANNEL_PUBLISH]) {
        assert.deepEqual(await c.push(node, path, message(DISTRO)), [false, "invalid"], path);
    }
    assert.deepEqual(c.handed, []);
    assert.equal(c.pulls(), 0, "no /distro/pull on a wake: the node pushes what arrives (§3.4), and a hello lists what waits (§3.2)");
});

test("the push handlers report whether the blob was kept", () => {
    for (const name of ["_handleChannelPacket(packetData)", "_handleDistroBlob(distroHash, blob)"]) {
        const body = methodBody(name);
        assert.doesNotMatch(body, /\n\s+return;\n/, `${name}: a bare return hides the verdict`);
        assert.match(body, /return true/, `${name}: must report a kept blob`);
        assert.match(body, /return false/, `${name}: must report a dropped blob`);
    }
});

/** pullChannel and _rfedAsk on a client whose rfed.link is up, each request answered `answer`. */
async function refusing(answer) {
    const c = client();
    const { link } = await c.open();
    c.self._rfedReopenArmed.add("link");
    const asked = [];
    c.self._rfedRequest = async (path) => { asked.push(path); return answer; };
    c.self._onMsg = [];
    c.self._rfedPullState = new Map();
    const general = { channelName: "general", channelHash: "47".repeat(16), isSubscribed: true };
    install(c.self, { ChannelStore: { get: (name) => (name === "general" ? general : null) }, Rfed, Buffer, console: quiet }, [
        "async pullChannel(channelName)", "async _rfedAsk(path, packedValue)", "_rfedRefusalClosesLink(read, what)",
        "_closeRefusedRfedLink(key, what)",
    ]);
    return { c, link, asked };
}

test("a request refused no_identity or no_hello closes the link it came on, ours, so the next one identifies and says hello; any other refusal leaves it", async () => {
    for (const reason of [Rfed.REASON.NO_IDENTITY, Rfed.REASON.NO_HELLO]) {
        // A channel pull, as ERROR_NO_IDENTITY on /rfed/pull before RFed version 3.
        const pulled = await refusing([false, reason]);
        await assert.rejects(pulled.c.self.pullChannel("general"), new RegExp(`channel pull: refused: ${reason}`));
        assert.deepEqual(pulled.asked, [Rfed.PATH.CHANNEL_PULL]);
        assert.equal(pulled.link.status, Link.CLOSED, `${reason}: the link is torn down`);
        assert.equal(pulled.link.closeReason, Link.INITIATOR_CLOSED, "by this client, which re-opens nothing");
        assert.equal(pulled.c.self._rfedReopenArmed.has("link"), false, "and its re-open is disarmed: no establish, refuse, close loop");

        // Any request read as accepted or not (_rfedAsk: a subscription, the Distro's requests, /forget).
        const asked = await refusing([false, reason]);
        const read = await asked.c.self._rfedAsk(Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.channelSubscribe(Buffer.alloc(16, 2), false));
        assert.equal(Rfed.isRefused(read, reason), true, "its caller is told the refusal");
        assert.equal(asked.link.status, Link.CLOSED);
        assert.equal(asked.link.closeReason, Link.INITIATOR_CLOSED);
    }

    // Another refusal is the request's own: the link stays.
    const other = await refusing([false, Rfed.REASON.INVALID]);
    await assert.rejects(other.c.self.pullChannel("general"), /channel pull: refused: invalid/);
    assert.equal((await other.c.self._rfedAsk(Rfed.PATH.CHANNEL_UNSUBSCRIBE, Rfed.channelUnsubscribe(Buffer.alloc(16, 2)))).reason, "invalid");
    assert.equal(other.link.status, Link.ACTIVE);
    assert.equal(other.c.self._rfedReopenArmed.has("link"), true);
});

test("every request's answer is checked for the refusals that end the link", () => {
    // Where 0xF0/0xF1 closed the link before RFed version 3, a refusal
    // no_identity or no_hello closes it now (_rfedRefusalClosesLink), at
    // every place an answer is read; the hello closes its link on any
    // answer but [true, ...] (_ensureRfedLink, _rfedHelloAgain).
    const readers = ["async _rfedAsk(path, packedValue)", "async pullChannel(channelName)", "async _pullDistroMessages()",
        "_onDistroSyncRefused(entry, read)"];
    for (const signature of readers) {
        assert.match(methodBody(signature), /this\._rfedRefusalClosesLink\(/, signature);
    }
    const send = methodBody("async sendChannelMessage(channelName, content)");
    assert.match(send, /this\._rfedRefusalClosesLink\(read, CHANNEL_PUBLISH_PATH\)/, "a channel post's publish");
    const refusal = methodBody("_rfedRefusalClosesLink(read, what)");
    assert.match(refusal, /Rfed\.REASON\.NO_IDENTITY/);
    assert.match(refusal, /Rfed\.REASON\.NO_HELLO/);
    assert.match(refusal, /this\._closeRefusedRfedLink\("link"/);
    const close = methodBody("_closeRefusedRfedLink(key, what)");
    assert.match(close, /this\._rfedReopenArmed\.delete\(key\)/);
    assert.match(close, /link\.close\(\)/, "the link is torn down so the next one identifies and says hello");
    for (const body of [...readers.map(methodBody), send, methodBody("async _rfedRequest(path, packedValue)")]) {
        assert.doesNotMatch(body, /0xF0|0xF1|typeof (response|answer) === "number"/, "no byte-code answer of RFed is read any more");
    }
});

test("what the link held at the node dies with it: its hello, the subscriptions it listed or asked, and the Distro Syncs still waiting on it", () => {
    // The rfed.link close handler is the one with the janitor comment.
    const start = app.indexOf("The janitor, mirroring LXMRouter.jobs()");
    assert.notEqual(start, -1);
    const end = app.indexOf("this._rfedLinkPromises.set(key, promise);", start);
    assert.notEqual(end, -1);
    const closeHandler = app.slice(start, end);
    assert.match(closeHandler, /if \(this\._rfedHello\?\.link === link\) this\._rfedHello = null;/, "its hello, when the hello is this link's");
    // The link's own attempt only: a late close of a link disconnect()
    // dropped must not drop what the link that replaced it holds
    // (rfed_link_recovery.test.mjs runs both cases).
    assert.match(closeHandler, /if \(own\) \{[^}]*_rfedSubscriptionPromises\.clear\(\)/, "the next hello's to say again (§3.2)");
    assert.match(closeHandler, /this\._distroUploads\.cut\([^)]*, link\)/, "the Distro Syncs on that link only, decided lost");
    assert.doesNotMatch(closeHandler, /_rfedStreamPromises|stream\/open/, "there is no stream binding in RFed version 3");
});

test("a new rfed.link identifies, then says its hello, and is handed on only once the hello is accepted; nothing is re-bound on it", () => {
    const ensure = methodBody("_ensureRfedLink(aspects)");
    assert.match(ensure, /link\.identify\(IdMgr\.id\);\s*(\/\/[^\n]*\n\s*)*this\._sayHello\(link\)\.then\(\(hello\) => \{/,
        "identify first, then the hello (§3.1)");
    // In the hello's answer, in this order: not accepted, closed; else up, and handed on.
    const order = ["if (!hello.ok) {", "link.close();", "ready = true;", "this._rfedLinks.set(key, link);",
        "this._rfedLinkState.set(key, RFED_LINK_ESTABLISHED);", "resolve(link);", "this._onRfedLinkEstablished(key, link, hello);"]
        .map((statement) => [statement, ensure.indexOf(statement, ensure.indexOf("this._sayHello(link).then("))]);
    for (const [statement, at] of order) assert.notEqual(at, -1, `${statement} is not in the hello's answer`);
    assert.deepEqual(order.map(([, at]) => at), order.map(([, at]) => at).sort((x, y) => x - y),
        "up only on an accepted hello, which is handed on");
    const established = methodBody("_onRfedLinkEstablished(key, link, hello)");
    assert.match(established, /this\._takeHello\(link, hello, true\)/, "the hello's answer is taken, as a new link's");
    assert.doesNotMatch(established + ensure, /stream\/open|_rebindChannelStream|_bindRfedLinkForDistroPush|_pullChannelOnScreen/,
        "no stream re-bind and no pull of its own: the hello's run pulls what its answer lists");
});
