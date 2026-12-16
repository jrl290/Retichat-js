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
 * The client's link is a real lib/reticulum link to the node's rfed.link,
 * two endpoints joined in process (test_link_pair.mjs); the node's end
 * answers the hello and each request. The shipped methods run from app.js
 * (test_app_source.mjs).
 *
 * Run: node --test rfed_link_only.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";

import * as Rfed from "./lib/rfed.js";
import { fromHex } from "./lib/reticulum/bytes.js";
import { Identity, LinkState } from "./lib/reticulum/index.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { rfedPair, until } from "./test_link_pair.mjs";
import { constValue, fn, install, methodBody, withoutBackup, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const quiet = { log() {}, warn() {}, error() {} };
const rttMs = fn("rttMs", "link", {});

/**
 * A client whose rfed.link is a real link to the node of a pair, and the
 * node's end: it takes the identify and the requests (`seen`, in order) and
 * answers the hello accepted, a pull with an empty page, anything else [true].
 */
async function client() {
    const pair = await rfedPair();
    const node = pair.nodeIdentity.hashHex;
    const seen = [];
    const destinations = [];
    pair.rfed.on("link", (link) => link.on("identified", () => seen.push("identify")));
    for (const path of Object.values(Rfed.PATH)) {
        await pair.rfed.handle(path, () => {
            seen.push(path);
            return path === Rfed.PATH.HELLO ? [true, [], [], [], [], 0, null]
                : path === Rfed.PATH.CHANNEL_PULL || path === Rfed.PATH.DISTRO_PULL ? [true, [], false] : [true];
        });
    }
    const env = {
        IdMgr: { id: await Identity.create() }, ActiveTab: { held: true }, Rfed, rttMs, LinkState, msgpack, fromHex, Date, console: quiet,
        RFED_PERSISTENT_KEYS: constValue("RFED_PERSISTENT_KEYS"), RFED_LINK_MAX_REQUEST_SIZE: 1_000_129,
        RFED_HELLO_RENEW_MS: constValue("RFED_HELLO_RENEW_MS"), RFED_LINK_IDLE: constValue("RFED_LINK_IDLE"),
        RFED_LINK_ESTABLISHING: constValue("RFED_LINK_ESTABLISHING"), RFED_LINK_ESTABLISHED: constValue("RFED_LINK_ESTABLISHED"),
        RFED_LINK_FAILED: constValue("RFED_LINK_FAILED"), PATH_ANSWER_MS: constValue("PATH_ANSWER_MS"),
    };
    const self = {
        ...withoutBackup(),
        _endpoint: pair.client,
        _iface: { isDown: false },
        _cfg: { rfedNodeHash: node },
        _rfedLinks: new Map(), _rfedLinkPromises: new Map(), _rfedLinkState: new Map(), _rfedPending: new Map(),
        _pathAskedAt: new Map(), _rfedServiceReady: new Set(), _rfedServiceWaiters: new Map(), _rfedReopenArmed: new Set(), _rfedLinkGeneration: 0,
        _rfedSubscriptionPromises: new Map(), _rfedHello: null, _distroUploads: { cut() {} },
        _getRfedDest: () => { destinations.push("link"); return pair.destination; },
        _catchRfedNodeAnnounce() {}, _rfedRunPending() {}, _heardOn() {},
        _takeHello: (link, hello) => { self._rfedHello = { link, answer: hello, at: Date.now() }; },
        _onRfedLinkPush() {}, _onRfedLinkClosed() {}, _rfedCarrier: () => null, _sendDistroOutbox() {},
    };
    install(self, env, [
        "async _rfedRequest(path, packedValue)", "async _rfedLinkFor(path)", "_rfedLinkAvailable()", "_waitForRfedService(aspects)",
        "_requestPath(hex, what = hex.slice(0, 12))", "_requestPathAgain(hex, what)",
        "_markRfedServiceReady(aspects, event)", "_redriveRfedLink(key, trigger)", "_rfedPersistentBound(key)", "_exchangeIsDown()",
        "_ensureRfedLink()", "async _sayHello(link)", "_onRfedLinkEstablished(key, link, hello)", "_servePushes(link)",
    ]);
    /** The node's rfed.link announce, of `identity`'s hash (the node's own by default). */
    const announce = (identity = node) => self._markRfedServiceReady(["link"], { announce: { identity: { hashHex: identity } } });
    return { pair, self, links: pair.opened, seen, destinations, announce };
}

test("a request before the node's rfed.link announce waits for it, then goes on rfed.link after the link's hello", async () => {
    const c = await client();
    const channel = Buffer.alloc(16, 0x21);
    let answer = null;
    const pull = c.self._rfedRequest(Rfed.PATH.CHANNEL_PULL, Rfed.channelPull(channel)).then((value) => { answer = value; });
    await until(c.pair, () => c.self._rfedServiceWaiters.get("link")?.length === 1, "the request waiting for the announce");
    assert.equal(c.links.length, 0, "no link before the announce: an event, not a timer, sends it");
    assert.deepEqual(c.destinations, []);

    // Another node's announce is not this node's.
    c.announce("6c".repeat(16));
    assert.equal(c.self._rfedServiceWaiters.get("link")?.length, 1, "another node's rfed.link announce leaves it waiting");
    assert.equal(c.links.length, 0);

    c.announce();
    await until(c.pair, () => answer !== null, "the answer, over the link the announce brings");
    await pull;
    assert.equal(c.links.length, 1);
    assert.equal(c.links[0].state, LinkState.ACTIVE);
    assert.deepEqual(answer, [true, [], false], "the answer as the link decodes it");
    assert.deepEqual(c.destinations, ["link"], "the node's one RFed address, rfed.link (RFed.md §2), and one link");
    assert.deepEqual(c.seen, ["identify", "/hello", "/channel/pull"], "on it: the identify, the hello, then the request");

    // The next request: the same link, no other.
    const next = c.self._rfedRequest(Rfed.PATH.DISTRO_PULL, Rfed.nothing());
    await c.pair.settle();
    assert.deepEqual(await next, [true, [], false]);
    const subscribe = c.self._rfedRequest(Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.channelSubscribe(channel, false));
    await c.pair.settle();
    assert.deepEqual(await subscribe, [true]);
    assert.equal(c.links.length, 1);
    assert.equal(c.pair.links.length, 1, "the node saw one link");
    assert.deepEqual(c.destinations, ["link"]);
    assert.deepEqual(c.seen, ["identify", "/hello", "/channel/pull", "/distro/pull", "/channel/subscribe"]);
});

test("the request path decides nothing: no aspects, no map of paths, no race against another announce", () => {
    const request = methodBody("async _rfedRequest(path, packedValue)");
    const linkFor = methodBody("async _rfedLinkFor(path)");
    assert.match(linkFor, /await this\._waitForRfedService\(\["link"\]\)/, "it waits for the rfed.link announce");
    assert.match(linkFor, /await this\._ensureRfedLink\(\)/, "and is sent on rfed.link");
    assert.match(request, /const link = await this\._rfedLinkFor\(path\);/);
    for (const body of [request, linkFor]) {
        assert.doesNotMatch(body, /Promise\.race/, "no race against another aspect's announce");
        assert.doesNotMatch(body, /aspects|RFED_LINK_PATHS/, "no aspect and no path map: RFed version 3 has one address");
    }
});
