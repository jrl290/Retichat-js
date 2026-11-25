/**
 * REGRESSION GUARD — every request to RFed goes on the device's one link,
 * rfed.link, and waits for the node's rfed.link announce.
 *
 * RFed-spec/Link.md: one link per subscriber. Until 2026-09-23 _rfedRequest
 * raced the rfed.link announce against a legacy aspect's and took whichever
 * landed first, so on a freshly started node whose rfed.link announce
 * arrived a second later the client registered over a
 * rfed.distro.register link AND then bound rfed.link, holding two links
 * (stage_browser on the private staging chain). It must wait for rfed.link.
 *
 * In RFed version 3 the node has no other RFed address (RFed.md §2), and
 * _rfedRequest(path, packedValue) takes no aspects: every request is on
 * rfed.link (§3.3), sent once the node's announce is heard (an event, not a
 * timer) and the link's hello accepted (§3.1).
 *
 * The client's link is one end of a real Link pair (test_link_pair.mjs);
 * the node's end answers the hello and each request. The shipped methods
 * run from app.js (test_app_source.mjs).
 *
 * Run: node --test rfed_link_only.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";

import * as Rfed from "./lib/rfed.js";
import Cryptography from "./lib/rns/cryptography.js";
import Identity from "./lib/rns/identity.js";
import Link from "./lib/rns/link.js";
import MsgPack from "./lib/rns/msgpack.js";
import Packet from "./lib/rns/packet.js";
import { linkPair } from "./test_link_pair.mjs";
import { constValue, fn, install, methodBody, withoutBackup } from "./test_app_source.mjs";

const NODE = "5b".repeat(16);
const quiet = { log() {}, warn() {}, error() {} };
const PATHS = new Map(Object.values(Rfed.PATH).map((p) => [Cryptography.truncatedHash(Buffer.from(p, "utf8")).toString("hex"), p]));
const rfedRequestTimeoutMs = fn("rfedRequestTimeoutMs", "link", {
    TRAFFIC_TIMEOUT_FACTOR: constValue("TRAFFIC_TIMEOUT_FACTOR"), RESPONSE_MAX_GRACE_MS: constValue("RESPONSE_MAX_GRACE_MS"),
});

/** Wait, a macrotask round at a time, for `probe` (a failure bound only). */
async function until(probe, what) {
    for (let i = 0; i < 200; i++) {
        if (probe()) return;
        await new Promise((resolve) => setTimeout(resolve, 0));
        await new Promise((resolve) => setImmediate(resolve));
    }
    assert.fail(`never happened: ${what}`);
}

/**
 * A client whose rfed.link is the client's end of a real Link pair, and the
 * node's end: it takes the identify and the requests (`seen`, in order) and
 * answers the hello accepted, a pull with an empty page, anything else [true].
 */
function client() {
    const links = [];
    const seen = [];
    const destinations = [];
    class PairLink extends Link {
        constructor() {
            super();
            const { a, b } = linkPair();
            a.status = Link.PENDING;
            // The handshake is the test's: establish() sends nothing.
            a.establish = () => {};
            const take = b.onPacket.bind(b);
            b.onPacket = (packet) => {
                if (packet.context === Packet.LINKIDENTIFY) seen.push("identify");
                take(packet);
            };
            b.on("request", ({ requestId, path }) => {
                const name = PATHS.get(Buffer.from(path).toString("hex"));
                seen.push(name);
                b.sendResponse(requestId, name === Rfed.PATH.HELLO ? [true, [], [], [], [], 0, null]
                    : name === Rfed.PATH.CHANNEL_PULL || name === Rfed.PATH.DISTRO_PULL ? [true, [], false] : [true]);
            });
            links.push(a);
            return a;
        }
    }
    const env = {
        Link: PairLink, IdMgr: { id: Identity.create() }, ActiveTab: { held: true }, Rfed, rfedRequestTimeoutMs, Buffer, Date, console: quiet,
        RFED_PERSISTENT_KEYS: constValue("RFED_PERSISTENT_KEYS"), RFED_LINK_MAX_REQUEST_SIZE: 1_000_129,
        RFED_HELLO_RENEW_MS: constValue("RFED_HELLO_RENEW_MS"), RFED_LINK_IDLE: constValue("RFED_LINK_IDLE"),
        RFED_LINK_ESTABLISHING: constValue("RFED_LINK_ESTABLISHING"), RFED_LINK_ESTABLISHED: constValue("RFED_LINK_ESTABLISHED"),
        RFED_LINK_FAILED: constValue("RFED_LINK_FAILED"),
    };
    const self = {
        ...withoutBackup(),
        _rns: { interfaces: [{ isDown: false }] },
        _cfg: { rfedNodeHash: NODE },
        _rfedLinks: new Map(), _rfedLinkPromises: new Map(), _rfedLinkState: new Map(), _rfedPending: new Map(),
        _rfedServiceReady: new Set(), _rfedServiceWaiters: new Map(), _rfedReopenArmed: new Set(), _rfedLinkGeneration: 0,
        _rfedSubscriptionPromises: new Map(), _rfedHello: null, _distroUploads: { cut() {} },
        _getRfedDest: (aspects) => { destinations.push(aspects.join(".")); return {}; },
        _catchRfedNodeAnnounce() {}, _rfedRunPending() {},
        _takeHello: (link, hello) => { self._rfedHello = { link, answer: hello, at: Date.now() }; },
        _onRfedLinkPush() {}, _onRfedLinkClosed() {}, _rfedCarrier: () => null, _sendDistroOutbox() {},
    };
    install(self, env, [
        "async _rfedRequest(path, packedValue)", "async _rfedLinkFor(path)", "_rfedLinkAvailable()", "_waitForRfedService(aspects)",
        "_markRfedServiceReady(aspects, event)", "_redriveRfedLink(key, trigger)", "_rfedPersistentBound(key)", "_exchangeIsDown()",
        "_ensureRfedLink(aspects)", "async _sayHello(link)", "_onRfedLinkEstablished(key, link, hello)",
    ]);
    /** The node's rfed.link announce, of `node`'s identity. */
    const announce = (node = NODE) => self._markRfedServiceReady(["link"], { announce: { identity: { hash: Buffer.from(node, "hex") } } });
    return { self, links, seen, destinations, announce };
}

test("a request before the node's rfed.link announce waits for it, then goes on rfed.link after the link's hello", async () => {
    const c = client();
    const channel = Buffer.alloc(16, 0x21);
    let answer = null;
    const pull = c.self._rfedRequest(Rfed.PATH.CHANNEL_PULL, Rfed.channelPull(channel)).then((value) => { answer = value; });
    await until(() => c.self._rfedServiceWaiters.get("link")?.length === 1, "the request waiting for the announce");
    assert.equal(c.links.length, 0, "no link before the announce: an event, not a timer, sends it");
    assert.deepEqual(c.destinations, []);

    // Another node's announce is not this node's.
    c.announce("6c".repeat(16));
    assert.equal(c.self._rfedServiceWaiters.get("link")?.length, 1, "another node's rfed.link announce leaves it waiting");
    assert.equal(c.links.length, 0);

    c.announce();
    await until(() => c.links.length === 1, "the link the announce brings");
    const [link] = c.links;
    link.status = Link.ACTIVE;
    link.emit("established");
    await pull;
    assert.deepEqual(answer, [true, [], false], "the answer as the link decodes it");
    assert.deepEqual(c.destinations, ["link"], "the node's one RFed address, rfed.link (RFed.md §2), and one link");
    assert.deepEqual(c.seen, ["identify", "/hello", "/channel/pull"], "on it: the identify, the hello, then the request");

    // The next request: the same link, no other.
    assert.deepEqual(await c.self._rfedRequest(Rfed.PATH.DISTRO_PULL, Rfed.nothing()), [true, [], false]);
    assert.deepEqual(await c.self._rfedRequest(Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.channelSubscribe(channel, false)), [true]);
    assert.equal(c.links.length, 1);
    assert.deepEqual(c.destinations, ["link"]);
    assert.deepEqual(c.seen, ["identify", "/hello", "/channel/pull", "/distro/pull", "/channel/subscribe"]);
});

test("the request path decides nothing: no aspects, no map of paths, no race against another announce", () => {
    const request = methodBody("async _rfedRequest(path, packedValue)");
    const linkFor = methodBody("async _rfedLinkFor(path)");
    assert.match(linkFor, /await this\._waitForRfedService\(\["link"\]\)/, "it waits for the rfed.link announce");
    assert.match(linkFor, /await this\._ensureRfedLink\(\["link"\]\)/, "and is sent on rfed.link");
    assert.match(request, /const link = await this\._rfedLinkFor\(path\);/);
    for (const body of [request, linkFor]) {
        assert.doesNotMatch(body, /Promise\.race/, "no race against another aspect's announce");
        assert.doesNotMatch(body, /aspects|RFED_LINK_PATHS/, "no aspect and no path map: RFed version 3 has one address");
    }
});
